package server_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"interoffice/internal/cli"
	"interoffice/internal/client"
	"interoffice/internal/config"
	"interoffice/internal/replicate"
	"interoffice/internal/server"
)

type testBoard struct {
	t        *testing.T
	dir      string
	board    *server.Board
	srv      *httptest.Server
	opToken  string
	operator *client.Client
}

func startTestBoard(t *testing.T, replicaDir string) *testBoard {
	t.Helper()
	dir := t.TempDir()
	if code := cli.Run([]string{"init", "--data-dir", dir}); code != 0 {
		t.Fatalf("init failed with code %d", code)
	}
	tokBytes, err := os.ReadFile(filepath.Join(dir, config.OperatorTokenFile))
	if err != nil {
		t.Fatalf("read operator token: %v", err)
	}
	// Verify token file permissions (0600).
	st, err := os.Stat(filepath.Join(dir, config.OperatorTokenFile))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("expected operator.token mode 0600, got %v %v", st.Mode().Perm(), err)
	}

	b, err := server.OpenBoard(dir, config.DefaultLimits, replicaDir, 50*time.Millisecond)
	if err != nil {
		t.Fatalf("OpenBoard: %v", err)
	}
	srv := httptest.NewServer(b.Handler())
	tok := strings.TrimSpace(string(tokBytes))
	tb := &testBoard{
		t:        t,
		dir:      dir,
		board:    b,
		srv:      srv,
		opToken:  tok,
		operator: client.New(srv.URL, tok),
	}
	t.Cleanup(func() {
		srv.Close()
		_ = b.Close()
	})
	return tb
}

func TestIdempotencyAndConcurrentOrdering(t *testing.T) {
	tb := startTestBoard(t, "")
	ctx := context.Background()

	ch, err := tb.operator.CreateChannel(ctx, "ops", "Ops chatter", false, "normal")
	if err != nil {
		t.Fatalf("CreateChannel: %v", err)
	}
	cid := int64(ch["id"].(float64))

	// Same key replays; different body with same key conflicts (409).
	m1, err := tb.operator.Post(ctx, cid, "hello world", nil, nil, "req-1")
	if err != nil {
		t.Fatalf("Post 1: %v", err)
	}
	m2, err := tb.operator.Post(ctx, cid, "hello world", nil, nil, "req-1")
	if err != nil {
		t.Fatalf("Post replay: %v", err)
	}
	if m1["id"] != m2["id"] || m1["seq"] != m2["seq"] {
		t.Fatalf("replay mismatch: %v vs %v", m1, m2)
	}
	if _, err := tb.operator.Post(ctx, cid, "different body", nil, nil, "req-1"); err == nil {
		t.Fatalf("expected 409 conflict for reused Idempotency-Key")
	}

	// 4 concurrent writers x 25 posts = 100 contiguous sequences (2..101).
	var wg sync.WaitGroup
	var mu sync.Mutex
	seqs := make([]int64, 0, 100)
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				msg, err := tb.operator.Post(ctx, cid, fmt.Sprintf("w%d-m%d", worker, i), nil, nil, fmt.Sprintf("w%d-%d", worker, i))
				if err != nil {
					t.Errorf("worker %d post %d failed: %v", worker, i, err)
					return
				}
				mu.Lock()
				seqs = append(seqs, int64(msg["seq"].(float64)))
				mu.Unlock()
			}
		}(w)
	}
	wg.Wait()

	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	if len(seqs) != 100 {
		t.Fatalf("expected 100 seqs, got %d", len(seqs))
	}
	for i, s := range seqs {
		want := int64(i + 2)
		if s != want {
			t.Fatalf("sequence gap/dup at %d: got %d want %d", i, s, want)
		}
	}
}

func TestAuthRolesHandoverAndAccessControl(t *testing.T) {
	tb := startTestBoard(t, "")
	ctx := context.Background()

	// Create public & private channels.
	pub, err := tb.operator.CreateChannel(ctx, "public-room", "", false, "normal")
	if err != nil {
		t.Fatalf("create public: %v", err)
	}
	priv, err := tb.operator.CreateChannel(ctx, "secret-room", "", true, "normal")
	if err != nil {
		t.Fatalf("create private: %v", err)
	}
	pubID := int64(pub["id"].(float64))
	privID := int64(priv["id"].(float64))

	// Bootstrap operator invites a human admin -> handover retires operator.
	invAdmin, err := tb.operator.CreateInvite(ctx, map[string]any{"kind": "human", "role": "admin"})
	if err != nil {
		t.Fatalf("create human admin invite: %v", err)
	}
	alice, _, err := client.Join(ctx, tb.srv.URL, invAdmin["code"].(string), "alice", "Alice")
	if err != nil {
		t.Fatalf("alice join: %v", err)
	}
	// Operator token should now be retired (401).
	if _, err := tb.operator.Me(ctx); err == nil {
		t.Fatalf("expected retired operator token to fail")
	}

	// Alice invites a guest agent limited strictly to public-room.
	invAgent, err := alice.CreateInvite(ctx, map[string]any{
		"kind":     "agent",
		"role":     "guest",
		"channels": []any{pubID},
	})
	if err != nil {
		t.Fatalf("create agent invite: %v", err)
	}
	atlas, atlasJoin, err := client.Join(ctx, tb.srv.URL, invAgent["code"].(string), "atlas", "Atlas")
	if err != nil {
		t.Fatalf("atlas join: %v", err)
	}

	// Guest agent can read/post public-room, but gets 404 on secret-room.
	if _, err := atlas.Post(ctx, pubID, "hi from atlas", nil, nil, "a-1"); err != nil {
		t.Fatalf("atlas post public: %v", err)
	}
	if _, err := atlas.ReadMessages(ctx, privID, 0, 10, 0, nil); err == nil {
		t.Fatalf("expected guest agent to be denied secret-room")
	}

	// Re-joining same agent rotates token: old token stops working.
	atlas2, _, err := client.Join(ctx, tb.srv.URL, invAgent["code"].(string), "atlas", "Atlas")
	if err != nil {
		t.Fatalf("atlas re-join: %v", err)
	}
	if _, err := atlas.Me(ctx); err == nil {
		t.Fatalf("expected rotated old agent token to fail")
	}
	if _, err := atlas2.Me(ctx); err != nil {
		t.Fatalf("expected new agent token to work: %v", err)
	}

	// Suspending the agent immediately blocks requests.
	atlasID := int64(atlasJoin["principal"].(map[string]any)["id"].(float64))
	if err := alice.DoJSON(ctx, "POST", fmt.Sprintf("/principals/%d/suspend", atlasID), map[string]any{"reason": "maintenance"}, nil, nil); err != nil {
		t.Fatalf("suspend atlas: %v", err)
	}
	if _, err := atlas2.Me(ctx); err == nil {
		t.Fatalf("expected suspended agent to fail auth")
	}
}

func TestLongPollSSEMentionsSearchAttachmentsDocsAndTasks(t *testing.T) {
	tb := startTestBoard(t, "")
	ctx := context.Background()

	// Create human member + agent.
	invH, err := tb.operator.CreateInvite(ctx, map[string]any{"kind": "human", "role": "member"})
	if err != nil {
		t.Fatalf("create human invite: %v", err)
	}
	bob, _, err := client.Join(ctx, tb.srv.URL, invH["code"].(string), "bob", "Bob")
	if err != nil {
		t.Fatalf("bob join: %v", err)
	}
	invA, err := bob.CreateInvite(ctx, map[string]any{"kind": "agent", "role": "member"})
	if err != nil {
		t.Fatalf("create agent invite: %v", err)
	}
	bot, botJoin, err := client.Join(ctx, tb.srv.URL, invA["code"].(string), "buildbot", "BuildBot")
	if err != nil {
		t.Fatalf("bot join: %v", err)
	}
	_ = botJoin

	genID, err := bob.ResolveTarget(ctx, "general")
	if err != nil {
		t.Fatalf("resolve general: %v", err)
	}

	// Start SSE stream for buildbot before bob posts.
	sseCtx, sseCancel := context.WithCancel(ctx)
	defer sseCancel()
	readyCh := make(chan int64, 1)
	msgCh := make(chan map[string]any, 4)
	go func() {
		_ = bot.StreamSSE(sseCtx, nil, "joined",
			func(cur int64) { readyCh <- cur },
			func(msg map[string]any) error {
				msgCh <- msg
				return nil
			},
		)
	}()

	select {
	case <-readyCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for SSE ready")
	}

	// Bob mentions @buildbot in #general.
	root, err := bob.Post(ctx, genID, "Hey @buildbot please run release checks", nil, nil, "bob-1")
	if err != nil {
		t.Fatalf("bob post: %v", err)
	}
	rootID := int64(root["id"].(float64))

	select {
	case got := <-msgCh:
		if got["reason"] != "mention" {
			t.Fatalf("expected reason=mention, got %v", got["reason"])
		}
		if int64(got["id"].(float64)) != rootID {
			t.Fatalf("expected msg id %d, got %v", rootID, got["id"])
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for SSE message delivery")
	}
	sseCancel()

	// BuildBot replies in thread; Bob replies back -> suggested_responder should be true for BuildBot!
	if _, err := bot.Post(ctx, genID, "Checks passed on arm64!", &rootID, nil, "bot-1"); err != nil {
		t.Fatalf("bot reply: %v", err)
	}
	actCursorPage, err := bot.ActivityPage(ctx, nil, 0, "joined", 1)
	if err != nil {
		t.Fatalf("activity cursor: %v", err)
	}
	cur := int64(actCursorPage["next_cursor"].(float64))

	// Test long-poll wakeup in background.
	pollDone := make(chan map[string]any, 1)
	go func() {
		p, err := bot.ActivityPage(ctx, &cur, 5, "joined", 10)
		if err == nil {
			pollDone <- p
		}
	}()
	time.Sleep(60 * time.Millisecond)
	if _, err := bob.Post(ctx, genID, "Awesome, ship it!", &rootID, nil, "bob-2"); err != nil {
		t.Fatalf("bob thread reply: %v", err)
	}
	select {
	case p := <-pollDone:
		msgs := p["messages"].([]any)
		if len(msgs) != 1 {
			t.Fatalf("expected 1 activity message, got %d", len(msgs))
		}
		m := msgs[0].(map[string]any)
		if sr, _ := m["suggested_responder"].(bool); !sr {
			t.Fatalf("expected suggested_responder=true, got %v", m["suggested_responder"])
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for activity long-poll wakeup")
	}

	// FTS5 search.
	sr, err := bob.Search(ctx, "release in:#general from:@bob", 10)
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if int(sr["total"].(float64)) != 1 {
		t.Fatalf("expected 1 search result, got %v", sr["total"])
	}

	// Attachments upload + post + download.
	tmpFile := filepath.Join(t.TempDir(), "artifact.txt")
	content := []byte("headless-build-log-payload-42")
	if err := os.WriteFile(tmpFile, content, 0o600); err != nil {
		t.Fatal(err)
	}
	att, err := bot.Upload(ctx, genID, tmpFile)
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	attID := att["id"].(string)
	if _, err := bot.Post(ctx, genID, "Attached log", nil, []string{attID}, "bot-att"); err != nil {
		t.Fatalf("post with attachment: %v", err)
	}
	var dlBuf bytes.Buffer
	if err := bob.Download(ctx, attID, &dlBuf); err != nil {
		t.Fatalf("download: %v", err)
	}
	if !bytes.Equal(dlBuf.Bytes(), content) {
		t.Fatalf("downloaded bytes mismatch: %q", dlBuf.String())
	}

	// Channel Markdown doc + optimistic conflict.
	doc0, err := bob.GetDoc(ctx, genID)
	if err != nil {
		t.Fatalf("get doc: %v", err)
	}
	doc1, err := bob.SaveDoc(ctx, genID, "# Runbook\nStep 1", int64(doc0["version"].(float64)))
	if err != nil {
		t.Fatalf("save doc: %v", err)
	}
	if int64(doc1["version"].(float64)) != 1 {
		t.Fatalf("expected doc v1, got %v", doc1["version"])
	}
	if _, err := bob.SaveDoc(ctx, genID, "stale", 0); err == nil {
		t.Fatalf("expected doc_conflict on stale base_version")
	}

	// Personal Tasks: agent creates task anchored to thread -> human answers -> posts reply in thread!
	task, err := bot.PutTask(ctx, "deploy-approval", map[string]any{
		"title":     "Approve production deploy?",
		"anchor_id": rootID,
		"options":   []map[string]string{{"id": "yes", "label": "Approved for prod"}},
	})
	if err != nil {
		t.Fatalf("put task: %v", err)
	}
	taskID := int64(task["id"].(float64))
	ans, err := bob.TaskAction(ctx, taskID, map[string]any{
		"action":     "answer",
		"version":    1,
		"option_ids": []string{"yes"},
		"body":       "Go ahead!",
	}, "task-ans-1")
	if err != nil {
		t.Fatalf("answer task: %v", err)
	}
	ansMsg := ans["message"].(map[string]any)
	if !strings.Contains(ansMsg["body"].(string), "Approved for prod") {
		t.Fatalf("expected option label in posted answer message, got %v", ansMsg["body"])
	}
	if int64(ansMsg["thread_id"].(float64)) != rootID {
		t.Fatalf("expected task answer in thread %d, got %v", rootID, ansMsg["thread_id"])
	}

	// Presence check shows buildbot active.
	pres, err := bob.Presence(ctx)
	if err != nil || len(pres) == 0 {
		t.Fatalf("presence failed: %v %v", pres, err)
	}
}

func TestRestartLockAndLocalReplicaRestore(t *testing.T) {
	replicaDir := t.TempDir()
	tb := startTestBoard(t, replicaDir)
	ctx := context.Background()

	// Second OpenBoard on the same data directory must fail with ErrAlreadyRunning.
	if _, err := server.OpenBoard(tb.dir, config.DefaultLimits, "", 0); err == nil {
		t.Fatalf("expected file lock to refuse second server on same data-dir")
	}

	genID, _ := tb.operator.ResolveTarget(ctx, "general")
	if _, err := tb.operator.Post(ctx, genID, "persisted across backup", nil, nil, "persist-1"); err != nil {
		t.Fatalf("post: %v", err)
	}

	// Cleanly close board (pushes final snapshot to replicaDir).
	tb.srv.Close()
	if err := tb.board.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// Restore into a brand-new empty directory and verify the message survived!
	restoredDir := t.TempDir()
	m, err := replicate.Restore(replicate.NewDirStore(replicaDir), restoredDir)
	if err != nil || m == nil {
		t.Fatalf("restore failed: %v %v", m, err)
	}
	b2, err := server.OpenBoard(restoredDir, config.DefaultLimits, "", 0)
	if err != nil {
		t.Fatalf("open restored board: %v", err)
	}
	defer b2.Close()
	srv2 := httptest.NewServer(b2.Handler())
	defer srv2.Close()

	c2 := client.New(srv2.URL, tb.opToken)
	page, err := c2.ReadMessages(ctx, genID, 0, 50, 0, nil)
	if err != nil {
		t.Fatalf("read restored messages: %v", err)
	}
	msgs := page["messages"].([]any)
	if len(msgs) != 1 || msgs[0].(map[string]any)["body"] != "persisted across backup" {
		t.Fatalf("restored messages mismatch: %v", msgs)
	}

	// Verify /agents guide endpoint works without auth.
	resp, err := http.Get(srv2.URL + "/agents")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("/agents failed: %v %v", resp, err)
	}
	resp.Body.Close()
}

func TestWebUILoginAndDatastar(t *testing.T) {
	tb := startTestBoard(t, "")

	// 1. Unauthenticated GET / serves login page + static assets.
	resp, err := http.Get(tb.srv.URL + "/")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET /: %v %v", resp, err)
	}
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	resp.Body.Close()
	if !strings.Contains(buf.String(), "Sign in with a bearer token") {
		t.Fatalf("expected login page HTML, got: %s", buf.String()[:min(200, buf.Len())])
	}

	for _, asset := range []string{"/static/app.css", "/static/datastar.js"} {
		r, err := http.Get(tb.srv.URL + asset)
		if err != nil || r.StatusCode != 200 {
			t.Fatalf("GET %s failed: %v %v", asset, r, err)
		}
		r.Body.Close()
	}

	// 2. Login with operator token -> receives HttpOnly session cookie.
	noRedirect := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	loginResp, err := noRedirect.PostForm(tb.srv.URL+"/ui/login", map[string][]string{"token": {tb.opToken}})
	if err != nil || loginResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /ui/login: %v status=%d", err, loginResp.StatusCode)
	}
	cookies := loginResp.Cookies()
	loginResp.Body.Close()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie after login")
	}

	// 3. Authenticated GET / renders the msgboard-style templ + Datastar app shell.
	req, _ := http.NewRequest("GET", tb.srv.URL+"/", nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	appResp, err := http.DefaultClient.Do(req)
	if err != nil || appResp.StatusCode != 200 {
		t.Fatalf("authenticated GET /: %v %v", err, appResp)
	}
	buf.Reset()
	_, _ = buf.ReadFrom(appResp.Body)
	appResp.Body.Close()
	htmlBody := buf.String()
	if !strings.Contains(htmlBody, "data-init=\"@get('/ui/stream')\"") || !strings.Contains(htmlBody, "general") {
		t.Fatalf("expected Datastar app shell with general channel")
	}

	// 4. Datastar @post('/ui/channels/1/messages') sends JSON signals and gets datastar-patch-elements SSE back.
	postReq, _ := http.NewRequest("POST", tb.srv.URL+"/ui/channels/1/messages",
		strings.NewReader(`{"tabId":"t1","activeChannel":1,"viewMode":"channel","composer":"Hello from Datastar!"}`))
	postReq.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		postReq.AddCookie(c)
	}
	postResp, err := http.DefaultClient.Do(postReq)
	if err != nil || postResp.StatusCode != 200 {
		t.Fatalf("Datastar post message: %v %v", err, postResp)
	}
	buf.Reset()
	_, _ = buf.ReadFrom(postResp.Body)
	postResp.Body.Close()
	sseOut := buf.String()
	if !strings.Contains(sseOut, "event: datastar-patch-elements") || !strings.Contains(sseOut, "Hello from Datastar!") {
		t.Fatalf("expected datastar-patch-elements SSE with message, got:\n%s", sseOut)
	}
}
