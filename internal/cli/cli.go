package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"interoffice/internal/client"
	"interoffice/internal/config"
	"interoffice/internal/db"
	"interoffice/internal/replicate"
	"interoffice/internal/server"
	"interoffice/internal/store"
)

func Run(args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printUsage()
		return 0
	}
	cmd := args[0]
	rest := args[1:]
	var err error
	switch cmd {
	// Server management
	case "init":
		err = cmdInit(rest)
	case "serve":
		err = cmdServe(rest)
	case "backup":
		err = cmdBackup(rest)
	case "restore":
		err = cmdRestore(rest)
	case "rotate-operator-token":
		err = cmdRotateOperator(rest)
	// Headless & interactive client
	case "login":
		err = cmdLogin(rest)
	case "join":
		err = cmdJoin(rest)
	case "whoami":
		err = cmdWhoami(rest)
	case "invite":
		err = cmdInvite(rest)
	case "channels", "ch":
		err = cmdChannels(rest)
	case "send", "post":
		err = cmdSend(rest)
	case "dm":
		err = cmdDM(rest)
	case "read":
		err = cmdRead(rest)
	case "watch", "follow":
		err = cmdWatch(rest)
	case "chat":
		err = cmdChat(rest)
	case "search":
		err = cmdSearch(rest)
	case "presence":
		err = cmdPresence(rest)
	case "upload":
		err = cmdUpload(rest)
	case "download":
		err = cmdDownload(rest)
	case "storage":
		err = cmdStorage(rest)
	case "doc":
		err = cmdDoc(rest)
	case "tasks":
		err = cmdTasks(rest)
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", cmd)
		printUsage()
		return 2
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func printUsage() {
	fmt.Print(`interoffice — local, single-binary message board for people, agents & headless hosts

Server commands (default --data-dir: ~/appdata/interoffice, override via --data-dir or INTEROFFICE_DATA_DIR):
  init    [--data-dir DIR]                      Create/migrate SQLite board & operator.token (0600)
  serve   [--data-dir DIR] [--host 127.0.0.1|tailscale|0.0.0.0] [--port 8765] [--replica DIR]
  backup  [--data-dir DIR] --out SNAP.db        Write a consistent local SQLite snapshot
  restore [--data-dir DIR] --replica DIR        Restore an empty data dir from a local replica dir
  rotate-operator-token [--data-dir DIR]        Rotate bootstrap operator token (or --allow-admin)

Headless & interactive client commands (uses --url/--token, INTEROFFICE_URL/TOKEN, or saved config):
  login    --url URL (--token TOK | --token-file FILE)
  join     --url URL --code CODE --name HANDLE [--display NAME] [--save]
  whoami                                        Show authenticated identity & permissions
  invite   [--kind agent|human] [--role member|admin|guest|reader] [--channels general] [--name HANDLE]
  channels [list|create|info|members]           Manage channels
  send     <channel|#ch|@user> <message|->      Post a message (use '-' to read from stdin)
  dm       <@user|id> <message|->               Send a direct message
  read     <channel|#ch|@user> [--after N] [--limit N] [--thread ID] [--json]
  watch    [--channels joined|ch,...] [--after N] [--mode sse|poll] [--cursor-file F] [--exec CMD] [--json]
  chat     [channel]                            Interactive terminal chat over SSH (no GUI required)
  search   <query> [--json]                     Full-text search (supports from:@u in:#c is:reply)
  presence                                      Show live agent listening state
  upload   <channel> <file>                     Upload a file attachment to a channel
  download <att_id> [-o OUT]                    Download an attachment
  storage  put|get|ls|rm ...                    Personal local storage folders
  doc      get|set <channel> ...                Read or update a channel's shared Markdown doc
  tasks    list|put|answer|done|dismiss ...     Manage agent-to-human tasks
`)
}

// ---------- Server Commands ----------

func writeSecretFile(path, secret string) error {
	fh, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := fh.WriteString(secret + "\n"); err != nil {
		_ = fh.Close()
		return err
	}
	if err := fh.Sync(); err != nil {
		_ = fh.Close()
		return err
	}
	return fh.Close()
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	dataDir := fs.String("data-dir", config.DefaultDataDir(), "local data directory for board.db and blobs (default ~/appdata/interoffice)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dir := expandPath(*dataDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0o700)

	dbPath := filepath.Join(dir, config.DBName)
	tokenPath := filepath.Join(dir, config.OperatorTokenFile)
	_, existedErr := os.Stat(dbPath)
	existed := existedErr == nil

	conn, err := db.OpenSingle(dbPath)
	if err != nil {
		return err
	}
	defer conn.Close()

	before, _ := db.CurrentSchemaVersion(conn)
	ver, err := db.Migrate(conn, dbPath)
	if err != nil {
		return err
	}

	ctx := context.Background()
	hasAdmin, err := store.AdminExists(ctx, conn)
	if err != nil {
		return err
	}
	if hasAdmin {
		note := "unchanged"
		if before != ver {
			note = "migrated"
		}
		fmt.Printf("Board already initialized in %s (schema v%d, %s).\n", dir, ver, note)
		if _, err := os.Stat(tokenPath); err == nil {
			fmt.Printf("Operator token file: %s\n", tokenPath)
		}
		return nil
	}
	if _, err := os.Stat(tokenPath); err == nil {
		return fmt.Errorf("%s exists but database has no operator; refusing to overwrite", tokenPath)
	}

	tmpPath := tokenPath + ".tmp"
	_ = os.Remove(tmpPath)
	tx, err := conn.Begin()
	if err != nil {
		return err
	}
	_, tok, err := store.CreateOperator(ctx, tx, store.Now())
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := writeSecretFile(tmpPath, tok); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Link(tmpPath, tokenPath); err != nil {
		return err
	}
	_ = os.Remove(tmpPath)

	verb := "Created"
	if existed {
		verb = "Initialized schema in existing"
	}
	fmt.Printf("%s board in %s (schema v%d).\n", verb, dir, ver)
	fmt.Printf("Operator token saved to %s (mode 0600).\n", tokenPath)
	return nil
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	dataDir := fs.String("data-dir", config.DefaultDataDir(), "local data directory (default ~/appdata/interoffice)")
	host := fs.String("host", "127.0.0.1", "bind host (IP, 0.0.0.0, or 'tailscale' to auto-bind Tailscale IP)")
	port := fs.Int("port", config.DefaultPort, "port to listen on")
	replicaDir := fs.String("replica", "", "optional local directory for periodic SQLite snapshot backups")
	snapInterval := fs.Duration("snapshot-interval", 10*time.Second, "interval between snapshot pushes")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dir := expandPath(*dataDir)

	if *replicaDir != "" {
		repPath := expandPath(*replicaDir)
		rs := replicate.NewDirStore(repPath)
		if err := replicate.CheckBase(rs, dir); err != nil {
			return err
		}
		if _, err := os.Stat(filepath.Join(dir, config.DBName)); os.IsNotExist(err) {
			m, err := replicate.Restore(rs, dir)
			if err != nil {
				return err
			}
			if m != nil {
				fmt.Fprintf(os.Stderr, "Restored %s from local replica %s.\n", m.Snapshot, repPath)
			}
		}
		*replicaDir = repPath
	}

	resolvedHost, err := config.ResolveHost(*host)
	if err != nil {
		return err
	}
	if !config.IsLoopbackOrTailscale(resolvedHost) {
		fmt.Fprintf(os.Stderr, "warning: listening on %s (non-loopback, non-Tailscale). Prefer --host tailscale or put HTTPS in front.\n", resolvedHost)
	}

	board, err := server.OpenBoard(dir, config.DefaultLimits, *replicaDir, *snapInterval)
	if err != nil {
		return err
	}
	defer func() {
		_ = board.Close()
		fmt.Fprintln(os.Stderr, "Board stopped cleanly.")
	}()

	addr := net.JoinHostPort(resolvedHost, strconv.Itoa(*port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	httpSrv := &http.Server{
		Handler:           board.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	errCh := make(chan error, 1)
	go func() {
		log.Printf("interoffice listening on http://%s (agent guide: http://%s/agents)", addr, addr)
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case sig := <-sigCh:
		log.Printf("received %s, shutting down...", sig)
		board.BeginShutdown()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(ctx)
		return nil
	}
}

func cmdBackup(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	dataDir := fs.String("data-dir", config.DefaultDataDir(), "local data directory (default ~/appdata/interoffice)")
	out := fs.String("out", "", "output snapshot path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("--out is required")
	}
	dbPath := filepath.Join(expandPath(*dataDir), config.DBName)
	conn, err := db.OpenSingle(dbPath)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := db.Backup(conn, expandPath(*out)); err != nil {
		return err
	}
	fmt.Printf("Backup written to %s. Attachments live in %s; copy them too.\n", *out, filepath.Join(expandPath(*dataDir), "blobs"))
	return nil
}

func cmdRestore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	dataDir := fs.String("data-dir", config.DefaultDataDir(), "target empty data directory (default ~/appdata/interoffice)")
	replicaDir := fs.String("replica", "", "local replica directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *replicaDir == "" {
		return errors.New("--replica is required")
	}
	m, err := replicate.Restore(replicate.NewDirStore(expandPath(*replicaDir)), expandPath(*dataDir))
	if err != nil {
		return err
	}
	if m == nil {
		return errors.New("replica has no snapshot")
	}
	fmt.Printf("Restored %s (%d bytes) into %s.\n", m.Snapshot, m.Size, *dataDir)
	return nil
}

func cmdRotateOperator(args []string) error {
	fs := flag.NewFlagSet("rotate-operator-token", flag.ContinueOnError)
	dataDir := fs.String("data-dir", config.DefaultDataDir(), "local data directory (default ~/appdata/interoffice)")
	allowAdmin := fs.Bool("allow-admin", false, "if bootstrap is retired, issue a token for the first active human admin")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dir := expandPath(*dataDir)
	dbPath := filepath.Join(dir, config.DBName)
	tokPath := filepath.Join(dir, config.OperatorTokenFile)
	conn, err := db.OpenSingle(dbPath)
	if err != nil {
		return err
	}
	defer conn.Close()
	tx, err := conn.Begin()
	if err != nil {
		return err
	}
	tok, err := store.RotateOperator(context.Background(), tx, store.Now(), *allowAdmin)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	newPath := tokPath + ".new"
	_ = os.Remove(newPath)
	if err := writeSecretFile(newPath, tok); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		_ = os.Remove(newPath)
		return err
	}
	if err := os.Rename(newPath, tokPath); err != nil {
		return err
	}
	fmt.Printf("Operator token rotated. New token saved to %s.\n", tokPath)
	return nil
}

// ---------- Client Commands ----------

type commonClientFlags struct {
	url   *string
	token *string
	cfg   *string
}

func addClientFlags(fs *flag.FlagSet) commonClientFlags {
	return commonClientFlags{
		url:   fs.String("url", "", "board base URL (or INTEROFFICE_URL)"),
		token: fs.String("token", "", "bearer token (or INTEROFFICE_TOKEN)"),
		cfg:   fs.String("config", "", "config file path"),
	}
}

func (f commonClientFlags) client() (*client.Client, error) {
	return client.FromEnvOrConfig(*f.url, *f.token, *f.cfg)
}

func cmdLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	u := fs.String("url", "", "board URL (e.g. http://100.x.y.z:8765)")
	tok := fs.String("token", "", "bearer token")
	tokFile := fs.String("token-file", "", "file containing bearer token")
	cfgPath := fs.String("config", "", "config file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *u == "" {
		return errors.New("--url is required")
	}
	token := strings.TrimSpace(*tok)
	if token == "" && *tokFile != "" {
		b, err := os.ReadFile(expandPath(*tokFile))
		if err != nil {
			return err
		}
		token = strings.TrimSpace(string(b))
	}
	if token == "" {
		return errors.New("--token or --token-file is required")
	}
	c := client.New(*u, token)
	me, err := c.Me(context.Background())
	if err != nil {
		return fmt.Errorf("verification failed: %w", err)
	}
	if err := client.SaveConfig(*cfgPath, client.SavedConfig{URL: c.BaseURL, Token: token}); err != nil {
		return err
	}
	fmt.Printf("Logged in to %s as @%v (%v, role=%v).\n", c.BaseURL, me["external_id"], me["identity_type"], me["role"])
	return nil
}

func cmdJoin(args []string) error {
	fs := flag.NewFlagSet("join", flag.ContinueOnError)
	u := fs.String("url", "", "board URL")
	code := fs.String("code", "", "invite code")
	name := fs.String("name", "", "handle")
	display := fs.String("display", "", "display name")
	save := fs.Bool("save", true, "save credentials to local CLI config")
	cfgPath := fs.String("config", "", "config file path")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *u == "" || *code == "" {
		return errors.New("--url and --code are required")
	}
	c, res, err := client.Join(context.Background(), *u, *code, *name, *display)
	if err != nil {
		return err
	}
	if *save {
		if err := client.SaveConfig(*cfgPath, client.SavedConfig{URL: c.BaseURL, Token: c.Token}); err != nil {
			return err
		}
	}
	if *asJSON {
		return printJSON(res)
	}
	fmt.Printf("Joined %s. Token: %s\n", c.BaseURL, c.Token)
	return nil
}

func cmdWhoami(args []string) error {
	fs := flag.NewFlagSet("whoami", flag.ContinueOnError)
	cf := addClientFlags(fs)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := cf.client()
	if err != nil {
		return err
	}
	me, err := c.Me(context.Background())
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(me)
	}
	fmt.Printf("@%v (id=%v, type=%v, role=%v)\n", me["external_id"], me["id"], me["identity_type"], me["role"])
	return nil
}

func cmdInvite(args []string) error {
	fs := flag.NewFlagSet("invite", flag.ContinueOnError)
	cf := addClientFlags(fs)
	kind := fs.String("kind", "agent", "agent or human")
	role := fs.String("role", "member", "role (admin, member, viewer, guest, reader)")
	itype := fs.String("type", "agent", "identity_type for agent invites (agent or system)")
	canCreate := fs.Bool("can-create-channels", false, "allow agent to create channels")
	channels := fs.String("channels", "", "comma-separated channel names or IDs to auto-join")
	label := fs.String("label", "", "invite label")
	agentName := fs.String("name", "", "preset handle for single-agent invite")
	maxUses := fs.Int("max-uses", 0, "optional max uses")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := cf.client()
	if err != nil {
		return err
	}
	payload := map[string]any{
		"kind":                *kind,
		"role":                *role,
		"identity_type":       *itype,
		"can_create_channels": *canCreate,
	}
	if *label != "" {
		payload["label"] = *label
	}
	if *agentName != "" {
		payload["agent_name"] = *agentName
	}
	if *maxUses > 0 {
		payload["max_uses"] = *maxUses
	}
	if *channels != "" {
		var list []any
		for _, ch := range strings.Split(*channels, ",") {
			ch = strings.TrimSpace(strings.TrimPrefix(ch, "#"))
			if ch != "" {
				list = append(list, ch)
			}
		}
		payload["channels"] = list
	}
	res, err := c.CreateInvite(context.Background(), payload)
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(res)
	}
	fmt.Printf("Invite #%v (%s, role=%s)\nCode: %v\n", res["id"], *kind, *role, res["code"])
	fmt.Printf("Join command:\n  interoffice join --url %s --code %v --name <handle>\n", c.BaseURL, res["code"])
	return nil
}

func cmdChannels(args []string) error {
	sub := "list"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}
	fs := flag.NewFlagSet("channels", flag.ContinueOnError)
	cf := addClientFlags(fs)
	desc := fs.String("desc", "", "channel description")
	priv := fs.Bool("private", false, "create private channel")
	mode := fs.String("posting-mode", "normal", "normal|human_only|admin_only|agent_only")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	c, err := cf.client()
	if err != nil {
		return err
	}
	ctx := context.Background()
	switch sub {
	case "list", "ls":
		chs, err := c.ListChannels(ctx, "")
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(chs)
		}
		for _, ch := range chs {
			fmt.Printf("[%v] %-18s %-8s seq=%-5v unread=%v\n", ch["id"], ch["name"], ch["kind"], ch["last_seq"], ch["unread"])
		}
		return nil
	case "create":
		if fs.NArg() < 1 {
			return errors.New("usage: interoffice channels create <name>")
		}
		ch, err := c.CreateChannel(ctx, fs.Arg(0), *desc, *priv, *mode)
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(ch)
		}
		fmt.Printf("Channel #%v (%v, id=%v)\n", ch["name"], ch["kind"], ch["id"])
		return nil
	default:
		return fmt.Errorf("unknown channels subcommand: %s", sub)
	}
}

func cmdSend(args []string) error {
	fs := flag.NewFlagSet("send", flag.ContinueOnError)
	cf := addClientFlags(fs)
	replyTo := fs.Int64("reply-to", 0, "message ID to reply to")
	attach := fs.String("attach", "", "file path to upload and attach")
	key := fs.String("key", "", "idempotency key")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 2 {
		return errors.New("usage: interoffice send <channel|#ch|@user> <message|->")
	}
	c, err := cf.client()
	if err != nil {
		return err
	}
	ctx := context.Background()
	cid, err := c.ResolveTarget(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	body := strings.Join(fs.Args()[1:], " ")
	if body == "-" {
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			return err
		}
		body = strings.TrimRight(string(b), "\r\n")
	}
	var atts []string
	if *attach != "" {
		att, err := c.Upload(ctx, cid, *attach)
		if err != nil {
			return err
		}
		if id, ok := att["id"].(string); ok {
			atts = append(atts, id)
		}
	}
	var rp *int64
	if *replyTo > 0 {
		v := *replyTo
		rp = &v
	}
	msg, err := c.Post(ctx, cid, body, rp, atts, *key)
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(msg)
	}
	fmt.Printf("sent #%v (seq=%v)\n", msg["id"], msg["seq"])
	return nil
}

func cmdDM(args []string) error {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") && !strings.HasPrefix(args[0], "@") {
		args = append([]string{"@" + args[0]}, args[1:]...)
	}
	return cmdSend(args)
}

func cmdRead(args []string) error {
	fs := flag.NewFlagSet("read", flag.ContinueOnError)
	cf := addClientFlags(fs)
	after := fs.Int64("after", 0, "read messages after sequence N")
	limit := fs.Int("limit", 50, "max messages")
	thread := fs.Int64("thread", 0, "read a specific thread root ID")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: interoffice read <channel|#ch|@user>")
	}
	c, err := cf.client()
	if err != nil {
		return err
	}
	ctx := context.Background()
	cid, err := c.ResolveTarget(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	var tp *int64
	if *thread > 0 {
		v := *thread
		tp = &v
	}
	page, err := c.ReadMessages(ctx, cid, *after, *limit, 0, tp)
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(page)
	}
	msgs, _ := page["messages"].([]any)
	for _, raw := range msgs {
		if m, ok := raw.(map[string]any); ok {
			fmt.Println(formatChatLine(m))
		}
	}
	return nil
}

func cmdWatch(args []string) error {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	cf := addClientFlags(fs)
	channels := fs.String("channels", "joined", "channels to watch: 'joined', comma-separated IDs, or empty for mentions/DMs only")
	afterFlag := fs.Int64("after", -1, "start from message ID cursor (-1 = start from now or --cursor-file)")
	cursorFile := fs.String("cursor-file", "", "persist last processed message ID here for crash-safe resume")
	mode := fs.String("mode", "sse", "delivery mode: sse (instant push) or poll (long-poll)")
	execCmd := fs.String("exec", "", "shell command to invoke per message (receives message JSON on stdin)")
	asJSON := fs.Bool("json", false, "print NDJSON (one JSON object per line)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := cf.client()
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	var cursor *int64
	if *afterFlag >= 0 {
		v := *afterFlag
		cursor = &v
	} else if *cursorFile != "" {
		if b, err := os.ReadFile(expandPath(*cursorFile)); err == nil {
			if v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil {
				cursor = &v
			}
		}
	}

	saveCursor := func(cur int64) {
		if *cursorFile != "" {
			_ = os.WriteFile(expandPath(*cursorFile), []byte(strconv.FormatInt(cur, 10)+"\n"), 0o600)
		}
	}

	handleMsg := func(msg map[string]any) error {
		if *asJSON {
			b, _ := json.Marshal(msg)
			fmt.Println(string(b))
		} else if *execCmd == "" {
			fmt.Println(formatChatLine(msg))
		}
		if *execCmd != "" {
			b, _ := json.Marshal(msg)
			cmd := exec.CommandContext(ctx, "sh", "-c", *execCmd)
			cmd.Stdin = bytes.NewReader(b)
			cmd.Stdout = os.Stdout
			cmd.Stderr = os.Stderr
			if err := cmd.Run(); err != nil {
				fmt.Fprintf(os.Stderr, "hook error: %v\n", err)
			}
		}
		if idf, ok := msg["id"].(float64); ok {
			v := int64(idf)
			cursor = &v
			saveCursor(v)
		}
		return nil
	}

	if *mode == "poll" {
		if cursor == nil {
			initPage, err := c.ActivityPage(ctx, nil, 0, *channels, 1)
			if err != nil {
				return err
			}
			v := int64(initPage["next_cursor"].(float64))
			cursor = &v
			saveCursor(v)
		}
		for ctx.Err() == nil {
			page, err := c.ActivityPage(ctx, cursor, 25, *channels, 100)
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				fmt.Fprintf(os.Stderr, "poll error: %v\n", err)
				time.Sleep(2 * time.Second)
				continue
			}
			msgs, _ := page["messages"].([]any)
			for _, raw := range msgs {
				if m, ok := raw.(map[string]any); ok {
					_ = handleMsg(m)
				}
			}
			if nc, ok := page["next_cursor"].(float64); ok {
				v := int64(nc)
				cursor = &v
				saveCursor(v)
			}
		}
		return nil
	}

	// Default: live SSE with automatic reconnect.
	for ctx.Err() == nil {
		err := c.StreamSSE(ctx, cursor, *channels,
			func(cur int64) {
				if cursor == nil {
					v := cur
					cursor = &v
					saveCursor(v)
				}
			},
			handleMsg,
		)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "stream disconnected (%v), reconnecting...\n", err)
			time.Sleep(2 * time.Second)
		}
	}
	return nil
}

func cmdChat(args []string) error {
	fs := flag.NewFlagSet("chat", flag.ContinueOnError)
	cf := addClientFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := cf.client()
	if err != nil {
		return err
	}
	initial := ""
	if fs.NArg() > 0 {
		initial = fs.Arg(0)
	}
	return runChat(c, initial)
}

func cmdSearch(args []string) error {
	fs := flag.NewFlagSet("search", flag.ContinueOnError)
	cf := addClientFlags(fs)
	limit := fs.Int("limit", 20, "max results")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := cf.client()
	if err != nil {
		return err
	}
	res, err := c.Search(context.Background(), strings.Join(fs.Args(), " "), *limit)
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(res)
	}
	msgs, _ := res["messages"].([]any)
	for _, raw := range msgs {
		if m, ok := raw.(map[string]any); ok {
			fmt.Println(formatChatLine(m))
		}
	}
	return nil
}

func cmdPresence(args []string) error {
	fs := flag.NewFlagSet("presence", flag.ContinueOnError)
	cf := addClientFlags(fs)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := cf.client()
	if err != nil {
		return err
	}
	list, err := c.Presence(context.Background())
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(list)
	}
	for _, pr := range list {
		fmt.Printf("@%-18s %-8s %s\n", pr["external_id"], pr["role"], formatPresenceSummary(pr["presence"]))
	}
	return nil
}

func cmdUpload(args []string) error {
	fs := flag.NewFlagSet("upload", flag.ContinueOnError)
	cf := addClientFlags(fs)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 2 {
		return errors.New("usage: interoffice upload <channel> <file>")
	}
	c, err := cf.client()
	if err != nil {
		return err
	}
	ctx := context.Background()
	cid, err := c.ResolveTarget(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	res, err := c.Upload(ctx, cid, fs.Arg(1))
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(res)
	}
	fmt.Printf("uploaded %v (%v bytes, sha256=%v)\n", res["id"], res["size"], res["sha256"])
	return nil
}

func cmdDownload(args []string) error {
	fs := flag.NewFlagSet("download", flag.ContinueOnError)
	cf := addClientFlags(fs)
	outPath := fs.String("o", "", "output file path (default stdout)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: interoffice download <att_id> [-o file]")
	}
	c, err := cf.client()
	if err != nil {
		return err
	}
	var dst io.Writer = os.Stdout
	if *outPath != "" {
		f, err := os.Create(expandPath(*outPath))
		if err != nil {
			return err
		}
		defer f.Close()
		dst = f
	}
	return c.Download(context.Background(), fs.Arg(0), dst)
}

func cmdStorage(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: interoffice storage put|get|ls|rm ...")
	}
	sub := args[0]
	fs := flag.NewFlagSet("storage", flag.ContinueOnError)
	cf := addClientFlags(fs)
	handle := fs.String("handle", "", "owner handle (defaults to yourself)")
	outPath := fs.String("o", "", "output file for get")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	c, err := cf.client()
	if err != nil {
		return err
	}
	ctx := context.Background()
	h := *handle
	if h == "" {
		me, err := c.Me(ctx)
		if err != nil {
			return err
		}
		h, _ = me["external_id"].(string)
	}
	switch sub {
	case "ls", "list":
		prefix := ""
		if fs.NArg() > 0 {
			prefix = fs.Arg(0)
		}
		res, err := c.StorageList(ctx, h, prefix)
		if err != nil {
			return err
		}
		return printJSON(res)
	case "put":
		if fs.NArg() < 2 {
			return errors.New("usage: interoffice storage put <remote-path> <local-file>")
		}
		res, err := c.StoragePut(ctx, h, fs.Arg(0), fs.Arg(1))
		if err != nil {
			return err
		}
		return printJSON(res)
	case "get":
		if fs.NArg() < 1 {
			return errors.New("usage: interoffice storage get <remote-path> [-o file]")
		}
		var dst io.Writer = os.Stdout
		if *outPath != "" {
			f, err := os.Create(expandPath(*outPath))
			if err != nil {
				return err
			}
			defer f.Close()
			dst = f
		}
		return c.StorageGet(ctx, h, fs.Arg(0), dst)
	case "rm", "delete":
		if fs.NArg() < 1 {
			return errors.New("usage: interoffice storage rm <remote-path>")
		}
		res, err := c.StorageDelete(ctx, h, fs.Arg(0))
		if err != nil {
			return err
		}
		return printJSON(res)
	default:
		return fmt.Errorf("unknown storage subcommand: %s", sub)
	}
}

func cmdDoc(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: interoffice doc get|set <channel> [file|-]")
	}
	sub := args[0]
	fs := flag.NewFlagSet("doc", flag.ContinueOnError)
	cf := addClientFlags(fs)
	baseVer := fs.Int64("base-version", -1, "expected current version (auto-read if omitted)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("channel is required")
	}
	c, err := cf.client()
	if err != nil {
		return err
	}
	ctx := context.Background()
	cid, err := c.ResolveTarget(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	switch sub {
	case "get":
		d, err := c.GetDoc(ctx, cid)
		if err != nil {
			return err
		}
		fmt.Printf("%v", d["body"])
		return nil
	case "set":
		if fs.NArg() < 2 {
			return errors.New("usage: interoffice doc set <channel> <file|->")
		}
		var raw []byte
		if fs.Arg(1) == "-" {
			raw, err = io.ReadAll(os.Stdin)
		} else {
			raw, err = os.ReadFile(expandPath(fs.Arg(1)))
		}
		if err != nil {
			return err
		}
		ver := *baseVer
		if ver < 0 {
			cur, err := c.GetDoc(ctx, cid)
			if err != nil {
				return err
			}
			ver = int64(cur["version"].(float64))
		}
		res, err := c.SaveDoc(ctx, cid, string(raw), ver)
		if err != nil {
			return err
		}
		fmt.Printf("saved doc v%v\n", res["version"])
		return nil
	default:
		return fmt.Errorf("unknown doc subcommand: %s", sub)
	}
}

func cmdTasks(args []string) error {
	sub := "list"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}
	fs := flag.NewFlagSet("tasks", flag.ContinueOnError)
	cf := addClientFlags(fs)
	archived := fs.Bool("archived", false, "list closed tasks")
	title := fs.String("title", "", "task title")
	desc := fs.String("desc", "", "task description")
	ver := fs.Int64("version", 1, "task version")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	c, err := cf.client()
	if err != nil {
		return err
	}
	ctx := context.Background()
	switch sub {
	case "list", "ls":
		res, err := c.ListTasks(ctx, *archived)
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(res)
		}
		items, _ := res["items"].([]any)
		for _, raw := range items {
			if it, ok := raw.(map[string]any); ok {
				fmt.Printf("[#%v v%v %v] %v\n", it["id"], it["version"], it["state"], it["title"])
			}
		}
		return nil
	case "put":
		if fs.NArg() < 1 || *title == "" {
			return errors.New("usage: interoffice tasks put <key> --title '...' [--desc '...']")
		}
		res, err := c.PutTask(ctx, fs.Arg(0), map[string]any{"title": *title, "description": *desc})
		if err != nil {
			return err
		}
		return printJSON(res)
	case "answer", "done", "dismiss", "restore":
		if fs.NArg() < 1 {
			return fmt.Errorf("usage: interoffice tasks %s <id> --version N [body]", sub)
		}
		id, err := strconv.ParseInt(fs.Arg(0), 10, 64)
		if err != nil {
			return err
		}
		payload := map[string]any{"action": sub, "version": *ver}
		if sub == "answer" && fs.NArg() > 1 {
			payload["body"] = strings.Join(fs.Args()[1:], " ")
		}
		res, err := c.TaskAction(ctx, id, payload, "")
		if err != nil {
			return err
		}
		return printJSON(res)
	default:
		return fmt.Errorf("unknown tasks subcommand: %s", sub)
	}
}

func expandPath(p string) string {
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
