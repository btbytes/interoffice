package cli

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"interoffice/internal/client"
)

// runChat launches an interactive, zero-GUI terminal chat session over SSE + HTTP.
func runChat(c *client.Client, initialTarget string) error {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	me, err := c.Me(ctx)
	if err != nil {
		return err
	}
	myHandle, _ := me["external_id"].(string)

	if initialTarget == "" {
		initialTarget = "general"
	}
	activeID, err := c.ResolveTarget(ctx, initialTarget)
	if err != nil {
		// Fall back to first available channel.
		chs, lerr := c.ListChannels(ctx, "")
		if lerr != nil || len(chs) == 0 {
			return fmt.Errorf("could not open channel %q: %w", initialTarget, err)
		}
		activeID = int64(chs[0]["id"].(float64))
		initialTarget, _ = chs[0]["name"].(string)
	}

	var mu sync.Mutex
	activeName := initialTarget

	printPrompt := func() {
		mu.Lock()
		name := activeName
		mu.Unlock()
		fmt.Printf("\r\033[K\033[1;36m[%s @ %s]\033[0m> ", myHandle, name)
	}

	printHistory := func(cid int64, limit int) {
		page, err := c.ReadMessages(ctx, cid, 0, limit, 0, nil)
		if err != nil {
			fmt.Printf("\r\033[Kerror: %v\n", err)
			return
		}
		msgs, _ := page["messages"].([]any)
		for _, raw := range msgs {
			if m, ok := raw.(map[string]any); ok {
				fmt.Println(formatChatLine(m))
			}
		}
	}

	fmt.Printf("Connected to %s as @%s. Type /help for commands, /quit to exit.\n", c.BaseURL, myHandle)
	fmt.Printf("--- Recent history for %s ---\n", activeName)
	printHistory(activeID, 20)

	// Start live SSE listener in background (with automatic reconnect).
	go func() {
		var cursor *int64
		for ctx.Err() == nil {
			err := c.StreamSSE(ctx, cursor, "joined",
				func(cur int64) {
					v := cur
					cursor = &v
				},
				func(msg map[string]any) error {
					if idf, ok := msg["id"].(float64); ok {
						v := int64(idf)
						cursor = &v
					}
					fmt.Printf("\r\033[K%s\n", formatChatLine(msg))
					printPrompt()
					return nil
				},
			)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				time.Sleep(2 * time.Second)
			}
		}
	}()

	printPrompt()
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			printPrompt()
			continue
		}
		if strings.HasPrefix(line, "/") {
			parts := strings.SplitN(line, " ", 3)
			cmd := strings.ToLower(parts[0])
			switch cmd {
			case "/quit", "/exit", "/q":
				return nil
			case "/help", "/h":
				fmt.Println("Commands:")
				fmt.Println("  /channels             list channels & DMs")
				fmt.Println("  /ch <name|id>         switch active channel")
				fmt.Println("  /dm <@handle>         switch to DM with person/agent")
				fmt.Println("  /reply <id> <text>    reply in thread to message <id>")
				fmt.Println("  /thread <id>          show full thread for <id>")
				fmt.Println("  /history [n]          show recent n messages in current channel")
				fmt.Println("  /who                  list people & agents")
				fmt.Println("  /presence             show agent listening presence")
				fmt.Println("  /search <query>       full-text search")
				fmt.Println("  /upload <path>        upload & post a file to current channel")
				fmt.Println("  /tasks                list open personal tasks")
				fmt.Println("  /quit                 exit chat")
			case "/channels", "/ls":
				chs, err := c.ListChannels(ctx, "")
				if err != nil {
					fmt.Printf("error: %v\n", err)
				} else {
					for _, ch := range chs {
						fmt.Printf("  [%v] %-16s (%v, unread=%v)\n", ch["id"], ch["name"], ch["kind"], ch["unread"])
					}
				}
			case "/ch", "/join":
				if len(parts) < 2 {
					fmt.Println("usage: /ch <channel-name|id>")
					break
				}
				cid, err := c.ResolveTarget(ctx, parts[1])
				if err != nil {
					fmt.Printf("error: %v\n", err)
					break
				}
				mu.Lock()
				activeID = cid
				activeName = parts[1]
				mu.Unlock()
				fmt.Printf("--- Switched to %s (id=%d) ---\n", parts[1], cid)
				printHistory(cid, 15)
			case "/dm":
				if len(parts) < 2 {
					fmt.Println("usage: /dm @handle")
					break
				}
				target := parts[1]
				if !strings.HasPrefix(target, "@") {
					target = "@" + target
				}
				cid, err := c.ResolveTarget(ctx, target)
				if err != nil {
					fmt.Printf("error: %v\n", err)
					break
				}
				mu.Lock()
				activeID = cid
				activeName = target
				mu.Unlock()
				fmt.Printf("--- DM with %s (channel=%d) ---\n", target, cid)
				printHistory(cid, 15)
			case "/reply", "/r":
				if len(parts) < 3 {
					fmt.Println("usage: /reply <message_id> <text>")
					break
				}
				rid, err := strconv.ParseInt(parts[1], 10, 64)
				if err != nil {
					fmt.Println("invalid message_id")
					break
				}
				mu.Lock()
				cid := activeID
				mu.Unlock()
				msg, err := c.Post(ctx, cid, parts[2], &rid, nil, "")
				if err != nil {
					fmt.Printf("error: %v\n", err)
				} else {
					fmt.Println(formatChatLine(msg))
				}
			case "/thread", "/t":
				if len(parts) < 2 {
					fmt.Println("usage: /thread <root_message_id>")
					break
				}
				tid, err := strconv.ParseInt(parts[1], 10, 64)
				if err != nil {
					fmt.Println("invalid message_id")
					break
				}
				mu.Lock()
				cid := activeID
				mu.Unlock()
				page, err := c.ReadMessages(ctx, cid, 0, 100, 0, &tid)
				if err != nil {
					fmt.Printf("error: %v\n", err)
					break
				}
				msgs, _ := page["messages"].([]any)
				for _, raw := range msgs {
					if m, ok := raw.(map[string]any); ok {
						fmt.Println("  " + formatChatLine(m))
					}
				}
			case "/history":
				n := 20
				if len(parts) >= 2 {
					if v, err := strconv.Atoi(parts[1]); err == nil && v > 0 {
						n = v
					}
				}
				mu.Lock()
				cid := activeID
				mu.Unlock()
				printHistory(cid, n)
			case "/who":
				list, err := c.Principals(ctx)
				if err != nil {
					fmt.Printf("error: %v\n", err)
				} else {
					for _, pr := range list {
						fmt.Printf("  [%v] @%-16s %-7s role=%-7s\n", pr["id"], pr["external_id"], pr["identity_type"], pr["role"])
					}
				}
			case "/presence":
				list, err := c.Presence(ctx)
				if err != nil {
					fmt.Printf("error: %v\n", err)
				} else {
					for _, pr := range list {
						fmt.Printf("  @%-16s %s\n", pr["external_id"], formatPresenceSummary(pr["presence"]))
					}
				}
			case "/search":
				q := strings.TrimSpace(strings.TrimPrefix(line, parts[0]))
				res, err := c.Search(ctx, q, 20)
				if err != nil {
					fmt.Printf("error: %v\n", err)
				} else {
					msgs, _ := res["messages"].([]any)
					fmt.Printf("Found %v result(s):\n", res["total"])
					for _, raw := range msgs {
						if m, ok := raw.(map[string]any); ok {
							fmt.Println("  " + formatChatLine(m))
						}
					}
				}
			case "/upload":
				if len(parts) < 2 {
					fmt.Println("usage: /upload <filepath>")
					break
				}
				mu.Lock()
				cid := activeID
				mu.Unlock()
				att, err := c.Upload(ctx, cid, parts[1])
				if err != nil {
					fmt.Printf("error: %v\n", err)
					break
				}
				attID, _ := att["id"].(string)
				msg, err := c.Post(ctx, cid, fmt.Sprintf("Uploaded file: %v (%s)", att["filename"], attID), nil, []string{attID}, "")
				if err != nil {
					fmt.Printf("uploaded %s, post failed: %v\n", attID, err)
				} else {
					fmt.Println(formatChatLine(msg))
				}
			case "/tasks":
				res, err := c.ListTasks(ctx, false)
				if err != nil {
					fmt.Printf("error: %v\n", err)
				} else {
					items, _ := res["items"].([]any)
					for _, raw := range items {
						if it, ok := raw.(map[string]any); ok {
							fmt.Printf("  [task #%v v%v] %v\n", it["id"], it["version"], it["title"])
						}
					}
				}
			default:
				fmt.Printf("unknown command %s (try /help)\n", cmd)
			}
			printPrompt()
			continue
		}

		// Plain message -> post to active channel.
		mu.Lock()
		cid := activeID
		mu.Unlock()
		msg, err := c.Post(ctx, cid, line, nil, nil, "")
		if err != nil {
			fmt.Printf("error: %v\n", err)
		} else {
			fmt.Println(formatChatLine(msg))
		}
		printPrompt()
	}
	return scanner.Err()
}

func formatChatLine(m map[string]any) string {
	ts := ""
	if created, ok := m["created_at"].(float64); ok {
		ts = time.Unix(int64(created), 0).Format("15:04:05")
	}
	senderHandle := "?"
	senderType := ""
	if s, ok := m["sender"].(map[string]any); ok {
		if h, ok := s["external_id"].(string); ok {
			senderHandle = h
		}
		if t, ok := s["identity_type"].(string); ok {
			senderType = t
		}
	}
	chLabel := ""
	if ch, ok := m["channel"].(map[string]any); ok {
		if name, ok := ch["name"].(string); ok {
			chLabel = "#" + name + " "
		}
	}
	threadTag := ""
	if tid, ok := m["thread_id"].(float64); ok && tid > 0 {
		threadTag = fmt.Sprintf(" ↳#%d", int64(tid))
	}
	reasonTag := ""
	if r, ok := m["reason"].(string); ok && (r == "mention" || r == "dm") {
		reasonTag = " [" + r + "]"
	}
	idStr := ""
	if id, ok := m["id"].(float64); ok {
		idStr = fmt.Sprintf("#%d", int64(id))
	}
	color := "\033[1;32m" // green for humans
	if senderType != "user" {
		color = "\033[1;35m" // magenta for agents/system
	}
	body, _ := m["body"].(string)
	return fmt.Sprintf("\033[2m[%s %s]\033[0m %s%s@%s\033[0m%s%s: %s",
		ts, idStr, chLabel, color, senderHandle, threadTag, reasonTag, body)
}

func formatPresenceSummary(raw any) string {
	rec, ok := raw.(map[string]any)
	if !ok || rec == nil {
		return "never seen"
	}
	lp, hasPoll := rec["last_poll_at"].(float64)
	ls, hasSeen := rec["last_seen_at"].(float64)
	now := float64(time.Now().Unix())
	if hasPoll {
		ago := int(now - lp)
		status := "idle"
		if ago <= 60 {
			status = "ONLINE (polling)"
		}
		return fmt.Sprintf("%s (polled %ds ago)", status, ago)
	}
	if hasSeen {
		return fmt.Sprintf("seen %ds ago", int(now-ls))
	}
	return "never seen"
}
