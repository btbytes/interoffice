package web

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/starfederation/datastar-go/datastar"

	"interoffice/internal/auth"
	"interoffice/internal/blobs"
	"interoffice/internal/config"
	"interoffice/internal/db"
	"interoffice/internal/presence"
	"interoffice/internal/store"
)

const SessionCookieName = "interoffice_token"

// Backend abstracts the server.Board capabilities needed by the web UI without circular imports.
type Backend interface {
	Database() *db.Database
	BlobStore() *blobs.LocalBlobStore
	PresenceTracker() *presence.Tracker
	LimitsConfig() config.Limits
	AuthenticateToken(ctx context.Context, token string, observe bool) (auth.Principal, error)
	ClearAuth()
	NotifyChannel(channelID int64)
	NotifyAny()
	RegisterAnyWaiter() chan struct{}
	UnregisterAnyWaiter(ch chan struct{})
	IsShuttingDown() bool
}

type uiSignals struct {
	TabID         string `json:"tabId"`
	ActiveChannel int64  `json:"activeChannel"`
	ViewMode      string `json:"viewMode"`
	Panel         string `json:"panel"`
	ThreadID      int64  `json:"threadId"`
	Composer      string `json:"composer"`
	ReplyComposer string `json:"replyComposer"`
	NewChanOpen   bool   `json:"newChanOpen"`
	NewChanName   string `json:"newChanName"`
	NewChanDesc   string `json:"newChanDesc"`
	NewChanPriv   bool   `json:"newChanPriv"`
	SearchQ       string `json:"searchQ"`
	DocBody       string `json:"docBody"`
	DocVer        int64  `json:"docVer"`
	InvKind       string `json:"invKind"`
	InvRole       string `json:"invRole"`
	InvName       string `json:"invName"`
	TaskAns       string `json:"taskAns"`
}

type tabState struct {
	activeChannel int64
	viewMode      string
	panel         string
	threadID      int64
	updatedAt     time.Time
}

type Handler struct {
	b Backend

	tabsMu sync.RWMutex
	tabs   map[string]tabState
}

func New(b Backend) *Handler {
	return &Handler{
		b:    b,
		tabs: make(map[string]tabState),
	}
}

func (h *Handler) Register(mux *http.ServeMux) {
	sub, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(sub))))

	mux.HandleFunc("GET /{$}", h.handleIndex)
	mux.HandleFunc("POST /ui/login", h.handleLogin)
	mux.HandleFunc("POST /ui/join", h.handleJoin)
	mux.HandleFunc("POST /ui/logout", h.handleLogout)

	mux.HandleFunc("GET /ui/stream", h.handleStream)
	mux.HandleFunc("GET /ui/activity", h.handleActivity)
	mux.HandleFunc("POST /ui/read-all", h.handleMarkAllRead)

	mux.HandleFunc("POST /ui/channels", h.handleCreateChannel)
	mux.HandleFunc("GET /ui/channels/{id}", h.handleOpenChannel)
	mux.HandleFunc("POST /ui/channels/{id}/messages", h.handlePostMessage)
	mux.HandleFunc("POST /ui/channels/{id}/upload", h.handleUploadFile)
	mux.HandleFunc("GET /ui/channels/{id}/threads/{tid}", h.handleOpenThread)
	mux.HandleFunc("POST /ui/channels/{id}/threads/{tid}/reply", h.handlePostReply)
	mux.HandleFunc("POST /ui/messages/{mid}/react", h.handleReact)
	mux.HandleFunc("POST /ui/channels/{id}/pins/{mid}", h.handleTogglePin)
	mux.HandleFunc("GET /ui/channels/{id}/pins", h.handleOpenPins)
	mux.HandleFunc("GET /ui/channels/{id}/doc", h.handleOpenDoc)
	mux.HandleFunc("POST /ui/channels/{id}/doc", h.handleSaveDoc)
	mux.HandleFunc("GET /ui/attachments/{att_id}", h.handleDownloadAttachment)

	mux.HandleFunc("GET /ui/panel/close", h.handleClosePanel)
	mux.HandleFunc("GET /ui/panel/people", h.handleOpenPeople)
	mux.HandleFunc("GET /ui/panel/tasks", h.handleOpenTasks)
	mux.HandleFunc("GET /ui/panel/search", h.handleSearch)
	mux.HandleFunc("POST /ui/invites", h.handleCreateInvite)
	mux.HandleFunc("POST /ui/dms/{pid}", h.handleOpenDM)
	mux.HandleFunc("POST /ui/tasks/{id}/action", h.handleTaskAction)
}

// ---------- Auth & Cookies ----------

func (h *Handler) authCookie(r *http.Request) (auth.Principal, bool) {
	c, err := r.Cookie(SessionCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return auth.Principal{}, false
	}
	p, err := h.b.AuthenticateToken(r.Context(), strings.TrimSpace(c.Value), true)
	if err != nil {
		return auth.Principal{}, false
	}
	return p, true
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
		MaxAge:   365 * 24 * 3600,
	})
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

func reqOrigin(r *http.Request) string {
	proto := r.Header.Get("X-Forwarded-Proto")
	if proto == "" {
		if r.TLS != nil {
			proto = "https"
		} else {
			proto = "http"
		}
	}
	host := r.Header.Get("X-Forwarded-Host")
	if host == "" {
		host = r.Host
	}
	return proto + "://" + host
}

func newTabID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (h *Handler) setTabState(tabID string, st tabState) {
	if tabID == "" {
		return
	}
	st.updatedAt = time.Now()
	h.tabsMu.Lock()
	h.tabs[tabID] = st
	if len(h.tabs) > 2000 {
		cutoff := time.Now().Add(-2 * time.Hour)
		for k, v := range h.tabs {
			if v.updatedAt.Before(cutoff) {
				delete(h.tabs, k)
			}
		}
	}
	h.tabsMu.Unlock()
}

func (h *Handler) getTabState(tabID string, fallback tabState) tabState {
	if tabID == "" {
		return fallback
	}
	h.tabsMu.RLock()
	st, ok := h.tabs[tabID]
	h.tabsMu.RUnlock()
	if !ok {
		return fallback
	}
	return st
}

func (h *Handler) deleteTabState(tabID string) {
	if tabID == "" {
		return
	}
	h.tabsMu.Lock()
	delete(h.tabs, tabID)
	h.tabsMu.Unlock()
}

// ---------- Pages & Auth Forms ----------

func (h *Handler) handleIndex(w http.ResponseWriter, r *http.Request) {
	p, ok := h.authCookie(r)
	if !ok {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = LoginPage(reqOrigin(r), "").Render(r.Context(), w)
		return
	}
	var chID int64
	if raw := r.URL.Query().Get("channel"); raw != "" {
		chID, _ = strconv.ParseInt(raw, 10, 64)
	}
	d := h.buildViewData(r.Context(), p, reqOrigin(r), tabState{
		activeChannel: chID,
		viewMode:      "channel",
	})
	d.TabID = newTabID()
	var activeID int64
	if d.ActiveChannel != nil {
		activeID = d.ActiveChannel.ID
	}
	h.setTabState(d.TabID, tabState{activeChannel: activeID, viewMode: d.ViewMode})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = AppPage(d).Render(r.Context(), w)
}

func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	tok := strings.TrimSpace(r.FormValue("token"))
	if _, err := h.b.AuthenticateToken(r.Context(), tok, true); err != nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(401)
		_ = LoginPage(reqOrigin(r), "Invalid or inactive token: "+err.Error()).Render(r.Context(), w)
		return
	}
	setSessionCookie(w, r, tok)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *Handler) handleJoin(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	code := strings.TrimSpace(r.FormValue("code"))
	name := strings.TrimSpace(r.FormValue("name"))
	disp := strings.TrimSpace(r.FormValue("display_name"))

	var out map[string]any
	err := h.b.Database().Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, err = store.Join(ctx, tx, code, name, disp, store.Now())
		return err
	})
	if err != nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(400)
		_ = LoginPage(reqOrigin(r), err.Error()).Render(r.Context(), w)
		return
	}
	h.b.ClearAuth()
	tok, _ := out["token"].(string)
	setSessionCookie(w, r, tok)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request) {
	clearSessionCookie(w)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// ---------- Persistent Datastar SSE Stream ----------

func (h *Handler) handleStream(w http.ResponseWriter, r *http.Request) {
	p, ok := h.authCookie(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var sig uiSignals
	_ = datastar.ReadSignals(r, &sig)

	fallback := tabState{
		activeChannel: sig.ActiveChannel,
		viewMode:      sig.ViewMode,
		panel:         sig.Panel,
		threadID:      sig.ThreadID,
	}
	if fallback.viewMode == "" {
		fallback.viewMode = "channel"
	}
	h.setTabState(sig.TabID, fallback)
	defer h.deleteTabState(sig.TabID)

	sse := datastar.NewSSE(w, r)
	_ = sse.ExecuteScript("window.scrollFeedBottom && window.scrollFeedBottom()")

	heartbeat := time.NewTicker(25 * time.Second)
	defer heartbeat.Stop()

	for {
		waitCh := h.b.RegisterAnyWaiter()
		select {
		case <-waitCh:
			h.b.UnregisterAnyWaiter(waitCh)
		case <-heartbeat.C:
			h.b.UnregisterAnyWaiter(waitCh)
			if _, ok := h.authCookie(r); !ok {
				_ = sse.Redirect("/")
				return
			}
			// Periodically refresh sidebar/presence dots.
			st := h.getTabState(sig.TabID, fallback)
			d := h.buildViewData(r.Context(), p, reqOrigin(r), st)
			if err := sse.PatchElementTempl(Sidebar(d)); err != nil {
				return
			}
			continue
		case <-r.Context().Done():
			h.b.UnregisterAnyWaiter(waitCh)
			return
		}
		if h.b.IsShuttingDown() {
			return
		}
		// Coalesce rapid bursts briefly.
		time.Sleep(40 * time.Millisecond)

		p, ok = h.authCookie(r)
		if !ok {
			_ = sse.Redirect("/")
			return
		}
		st := h.getTabState(sig.TabID, fallback)
		d := h.buildViewData(r.Context(), p, reqOrigin(r), st)

		if err := sse.PatchElementTempl(Sidebar(d)); err != nil {
			return
		}
		if err := sse.PatchElementTempl(MessageList(d.Messages, d.ViewMode == "activity")); err != nil {
			return
		}
		if st.panel == "thread" && st.threadID > 0 {
			if err := sse.PatchElementTempl(RightPanel(d)); err != nil {
				return
			}
		}
		_ = sse.ExecuteScript("window.scrollFeedBottom && window.scrollFeedBottom()")
	}
}

// ---------- Interactive Datastar Endpoints ----------

func (h *Handler) handleOpenChannel(w http.ResponseWriter, r *http.Request) {
	p, ok := h.authCookie(r)
	if !ok {
		sse := datastar.NewSSE(w, r)
		_ = sse.Redirect("/")
		return
	}
	cid, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "invalid channel", 400)
		return
	}
	var sig uiSignals
	_ = datastar.ReadSignals(r, &sig)

	// Mark channel read up to latest seq.
	_ = h.b.Database().Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		_, err := store.MarkRead(ctx, tx, p, cid, 1<<60, store.Now())
		return err
	})

	st := tabState{activeChannel: cid, viewMode: "channel", panel: ""}
	h.setTabState(sig.TabID, st)
	d := h.buildViewData(r.Context(), p, reqOrigin(r), st)

	sse := datastar.NewSSE(w, r)
	_ = sse.MarshalAndPatchSignals(map[string]any{
		"activeChannel": cid,
		"viewMode":      "channel",
		"panel":         "",
		"threadId":      0,
	})
	_ = sse.PatchElementTempl(Sidebar(d))
	_ = sse.PatchElementTempl(MainPane(d))
	_ = sse.PatchElementTempl(RightPanel(d))
	_ = sse.ExecuteScript("window.scrollFeedBottom && window.scrollFeedBottom()")
}

func (h *Handler) handleActivity(w http.ResponseWriter, r *http.Request) {
	p, ok := h.authCookie(r)
	if !ok {
		sse := datastar.NewSSE(w, r)
		_ = sse.Redirect("/")
		return
	}
	var sig uiSignals
	_ = datastar.ReadSignals(r, &sig)

	st := tabState{activeChannel: sig.ActiveChannel, viewMode: "activity", panel: ""}
	h.setTabState(sig.TabID, st)
	d := h.buildViewData(r.Context(), p, reqOrigin(r), st)

	sse := datastar.NewSSE(w, r)
	_ = sse.MarshalAndPatchSignals(map[string]any{"viewMode": "activity", "panel": ""})
	_ = sse.PatchElementTempl(Sidebar(d))
	_ = sse.PatchElementTempl(MainPane(d))
	_ = sse.PatchElementTempl(RightPanel(d))
}

func (h *Handler) handleMarkAllRead(w http.ResponseWriter, r *http.Request) {
	p, ok := h.authCookie(r)
	if !ok {
		return
	}
	var sig uiSignals
	_ = datastar.ReadSignals(r, &sig)
	_ = h.b.Database().Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		_, err := store.MarkAllRead(ctx, tx, p, store.Now())
		return err
	})
	st := h.getTabState(sig.TabID, tabState{activeChannel: sig.ActiveChannel, viewMode: sig.ViewMode})
	d := h.buildViewData(r.Context(), p, reqOrigin(r), st)
	sse := datastar.NewSSE(w, r)
	_ = sse.PatchElementTempl(Sidebar(d))
}

func (h *Handler) handleCreateChannel(w http.ResponseWriter, r *http.Request) {
	p, ok := h.authCookie(r)
	if !ok {
		return
	}
	var sig uiSignals
	_ = datastar.ReadSignals(r, &sig)

	var createdCh map[string]any
	err := h.b.Database().Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		createdCh, _, err = store.CreateChannel(ctx, tx, p, sig.NewChanName, sig.NewChanDesc, sig.NewChanPriv, "normal", store.Now())
		return err
	})
	sse := datastar.NewSSE(w, r)
	if err != nil {
		st := h.getTabState(sig.TabID, tabState{activeChannel: sig.ActiveChannel, viewMode: "channel"})
		d := h.buildViewData(r.Context(), p, reqOrigin(r), st)
		d.ErrorBanner = err.Error()
		_ = sse.PatchElementTempl(MainPane(d))
		return
	}
	cid := createdCh["id"].(int64)
	st := tabState{activeChannel: cid, viewMode: "channel"}
	h.setTabState(sig.TabID, st)
	d := h.buildViewData(r.Context(), p, reqOrigin(r), st)
	_ = sse.MarshalAndPatchSignals(map[string]any{
		"activeChannel": cid,
		"viewMode":      "channel",
		"newChanOpen":   false,
		"newChanName":   "",
		"newChanDesc":   "",
		"newChanPriv":   false,
	})
	_ = sse.PatchElementTempl(Sidebar(d))
	_ = sse.PatchElementTempl(MainPane(d))
	h.b.NotifyAny()
}

func (h *Handler) handlePostMessage(w http.ResponseWriter, r *http.Request) {
	p, ok := h.authCookie(r)
	if !ok {
		return
	}
	cid, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return
	}
	var sig uiSignals
	_ = datastar.ReadSignals(r, &sig)
	body := strings.TrimSpace(sig.Composer)
	if body == "" {
		return
	}

	norm, digest, err := store.NormalizePayload(cid, store.PostInput{Body: body})
	if err != nil {
		sse := datastar.NewSSE(w, r)
		d := h.buildViewData(r.Context(), p, reqOrigin(r), tabState{activeChannel: cid, viewMode: "channel"})
		d.ErrorBanner = err.Error()
		_ = sse.PatchElementTempl(MainPane(d))
		return
	}
	reqID := "ui-" + newTabID()
	err = h.b.Database().Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		_, _, err := store.PostMessage(ctx, tx, p, cid, reqID, norm, digest, store.Now())
		if err == nil {
			_, _ = store.MarkRead(ctx, tx, p, cid, 1<<60, store.Now())
		}
		return err
	})
	sse := datastar.NewSSE(w, r)
	if err != nil {
		d := h.buildViewData(r.Context(), p, reqOrigin(r), tabState{activeChannel: cid, viewMode: "channel"})
		d.ErrorBanner = err.Error()
		_ = sse.PatchElementTempl(MainPane(d))
		return
	}
	h.b.NotifyChannel(cid)
	h.b.NotifyAny()

	st := h.getTabState(sig.TabID, tabState{activeChannel: cid, viewMode: "channel"})
	d := h.buildViewData(r.Context(), p, reqOrigin(r), st)
	_ = sse.MarshalAndPatchSignals(map[string]any{"composer": ""})
	_ = sse.PatchElementTempl(Sidebar(d))
	_ = sse.PatchElementTempl(MessageList(d.Messages, false))
	_ = sse.ExecuteScript("window.scrollFeedBottom && window.scrollFeedBottom()")
}

func (h *Handler) handleUploadFile(w http.ResponseWriter, r *http.Request) {
	p, ok := h.authCookie(r)
	if !ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	cid, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, h.b.LimitsConfig().MaxUploadBytes+1024*1024)
	file, header, err := r.FormFile("file")
	if err != nil {
		http.Redirect(w, r, fmt.Sprintf("/?channel=%d", cid), http.StatusSeeOther)
		return
	}
	defer file.Close()

	filename := filepath.Base(header.Filename)
	ct := header.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}
	uploadID := "ui-" + newTabID()
	var attRow store.AttachmentRow
	err = h.b.Database().Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		attRow, err = store.BeginUpload(ctx, tx, p, cid, uploadID, filename, ct, store.Now())
		return err
	})
	if err == nil {
		tmpPath, size, digest, serr := h.b.BlobStore().StreamToTemp(file, h.b.LimitsConfig().MaxUploadBytes)
		if serr == nil {
			if cerr := h.b.BlobStore().Commit(tmpPath, attRow.StorageKey); cerr == nil {
				_ = h.b.Database().Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
					if _, _, err := store.FinishUpload(ctx, tx, attRow.ID, size, digest); err != nil {
						return err
					}
					norm, pHash, err := store.NormalizePayload(cid, store.PostInput{
						Body:        fmt.Sprintf("Uploaded `%s` (%d bytes)", filename, size),
						Attachments: []string{attRow.ID},
					})
					if err != nil {
						return err
					}
					_, _, err = store.PostMessage(ctx, tx, p, cid, "ui-att-"+newTabID(), norm, pHash, store.Now())
					return err
				})
				h.b.NotifyChannel(cid)
				h.b.NotifyAny()
			} else {
				h.b.BlobStore().Discard(tmpPath)
			}
		}
	}
	http.Redirect(w, r, fmt.Sprintf("/?channel=%d", cid), http.StatusSeeOther)
}

func (h *Handler) handleDownloadAttachment(w http.ResponseWriter, r *http.Request) {
	p, ok := h.authCookie(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	attID := r.PathValue("att_id")
	var row store.AttachmentRow
	err := h.b.Database().Read(r.Context(), true, func(ctx context.Context, q db.Querier) error {
		var err error
		row, err = store.GetAttachment(ctx, q, p, attID)
		return err
	})
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	fn := attID
	if row.Filename != nil && *row.Filename != "" {
		fn = *row.Filename
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": fn}))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeFile(w, r, h.b.BlobStore().PathFor(row.StorageKey))
}

func (h *Handler) handleOpenThread(w http.ResponseWriter, r *http.Request) {
	p, ok := h.authCookie(r)
	if !ok {
		return
	}
	cid, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	tid, _ := strconv.ParseInt(r.PathValue("tid"), 10, 64)
	var sig uiSignals
	_ = datastar.ReadSignals(r, &sig)

	st := tabState{activeChannel: cid, viewMode: "channel", panel: "thread", threadID: tid}
	h.setTabState(sig.TabID, st)
	d := h.buildViewData(r.Context(), p, reqOrigin(r), st)

	sse := datastar.NewSSE(w, r)
	_ = sse.MarshalAndPatchSignals(map[string]any{
		"activeChannel": cid,
		"viewMode":      "channel",
		"panel":         "thread",
		"threadId":      tid,
	})
	_ = sse.PatchElementTempl(RightPanel(d))
}

func (h *Handler) handlePostReply(w http.ResponseWriter, r *http.Request) {
	p, ok := h.authCookie(r)
	if !ok {
		return
	}
	cid, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	tid, _ := strconv.ParseInt(r.PathValue("tid"), 10, 64)
	var sig uiSignals
	_ = datastar.ReadSignals(r, &sig)
	body := strings.TrimSpace(sig.ReplyComposer)
	if body == "" {
		return
	}
	norm, digest, err := store.NormalizePayload(cid, store.PostInput{Body: body, ReplyTo: &tid})
	if err != nil {
		return
	}
	_ = h.b.Database().Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		_, _, err := store.PostMessage(ctx, tx, p, cid, "ui-rep-"+newTabID(), norm, digest, store.Now())
		return err
	})
	h.b.NotifyChannel(cid)
	h.b.NotifyAny()

	st := tabState{activeChannel: cid, viewMode: "channel", panel: "thread", threadID: tid}
	h.setTabState(sig.TabID, st)
	d := h.buildViewData(r.Context(), p, reqOrigin(r), st)

	sse := datastar.NewSSE(w, r)
	_ = sse.MarshalAndPatchSignals(map[string]any{"replyComposer": ""})
	_ = sse.PatchElementTempl(MessageList(d.Messages, false))
	_ = sse.PatchElementTempl(RightPanel(d))
}

func (h *Handler) handleReact(w http.ResponseWriter, r *http.Request) {
	p, ok := h.authCookie(r)
	if !ok {
		return
	}
	mid, _ := strconv.ParseInt(r.PathValue("mid"), 10, 64)
	emoji, _ := url.QueryUnescape(r.URL.Query().Get("emoji"))
	mine := r.URL.Query().Get("mine") == "true"
	var sig uiSignals
	_ = datastar.ReadSignals(r, &sig)

	var notifyCID int64
	_ = h.b.Database().Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		msg, _, err := store.ReactMessage(ctx, tx, p, mid, emoji, !mine, store.Now())
		if msg != nil {
			notifyCID, _ = msg["channel_id"].(int64)
		}
		return err
	})
	if notifyCID > 0 {
		h.b.NotifyChannel(notifyCID)
		h.b.NotifyAny()
	}
	st := h.getTabState(sig.TabID, tabState{activeChannel: sig.ActiveChannel, viewMode: sig.ViewMode, panel: sig.Panel, threadID: sig.ThreadID})
	d := h.buildViewData(r.Context(), p, reqOrigin(r), st)
	sse := datastar.NewSSE(w, r)
	_ = sse.PatchElementTempl(MessageList(d.Messages, d.ViewMode == "activity"))
	if st.panel == "thread" {
		_ = sse.PatchElementTempl(RightPanel(d))
	}
}

func (h *Handler) handleTogglePin(w http.ResponseWriter, r *http.Request) {
	p, ok := h.authCookie(r)
	if !ok {
		return
	}
	cid, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	mid, _ := strconv.ParseInt(r.PathValue("mid"), 10, 64)
	currentlyPinned := r.URL.Query().Get("pinned") == "true"
	var sig uiSignals
	_ = datastar.ReadSignals(r, &sig)

	_ = h.b.Database().Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		_, _, err := store.PinMessage(ctx, tx, p, cid, mid, !currentlyPinned, store.Now())
		return err
	})
	h.b.NotifyChannel(cid)
	h.b.NotifyAny()

	st := h.getTabState(sig.TabID, tabState{activeChannel: cid, viewMode: "channel", panel: sig.Panel, threadID: sig.ThreadID})
	d := h.buildViewData(r.Context(), p, reqOrigin(r), st)
	sse := datastar.NewSSE(w, r)
	_ = sse.PatchElementTempl(MessageList(d.Messages, false))
	if st.panel == "pins" {
		_ = sse.PatchElementTempl(RightPanel(d))
	}
}

func (h *Handler) handleOpenPins(w http.ResponseWriter, r *http.Request) {
	p, ok := h.authCookie(r)
	if !ok {
		return
	}
	cid, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var sig uiSignals
	_ = datastar.ReadSignals(r, &sig)
	st := tabState{activeChannel: cid, viewMode: "channel", panel: "pins"}
	h.setTabState(sig.TabID, st)
	d := h.buildViewData(r.Context(), p, reqOrigin(r), st)

	sse := datastar.NewSSE(w, r)
	_ = sse.MarshalAndPatchSignals(map[string]any{"panel": "pins"})
	_ = sse.PatchElementTempl(RightPanel(d))
}

func (h *Handler) handleOpenDoc(w http.ResponseWriter, r *http.Request) {
	p, ok := h.authCookie(r)
	if !ok {
		return
	}
	cid, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var sig uiSignals
	_ = datastar.ReadSignals(r, &sig)
	st := tabState{activeChannel: cid, viewMode: "channel", panel: "doc"}
	h.setTabState(sig.TabID, st)
	d := h.buildViewData(r.Context(), p, reqOrigin(r), st)

	var body string
	var ver int64
	if d.Doc != nil {
		body = d.Doc.Body
		ver = d.Doc.Version
	}
	sse := datastar.NewSSE(w, r)
	_ = sse.MarshalAndPatchSignals(map[string]any{"panel": "doc", "docBody": body, "docVer": ver})
	_ = sse.PatchElementTempl(RightPanel(d))
}

func (h *Handler) handleSaveDoc(w http.ResponseWriter, r *http.Request) {
	p, ok := h.authCookie(r)
	if !ok {
		return
	}
	cid, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var sig uiSignals
	_ = datastar.ReadSignals(r, &sig)

	err := h.b.Database().Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		_, err := store.SaveDoc(ctx, tx, p, cid, sig.DocBody, sig.DocVer, store.Now())
		return err
	})
	st := tabState{activeChannel: cid, viewMode: "channel", panel: "doc"}
	d := h.buildViewData(r.Context(), p, reqOrigin(r), st)
	if d.Doc != nil {
		if err != nil {
			d.Doc.Error = err.Error()
		} else {
			d.Doc.Saved = true
		}
	}
	sse := datastar.NewSSE(w, r)
	if d.Doc != nil && err == nil {
		_ = sse.MarshalAndPatchSignals(map[string]any{"docVer": d.Doc.Version, "docBody": d.Doc.Body})
	}
	_ = sse.PatchElementTempl(RightPanel(d))
}

func (h *Handler) handleClosePanel(w http.ResponseWriter, r *http.Request) {
	p, ok := h.authCookie(r)
	if !ok {
		return
	}
	var sig uiSignals
	_ = datastar.ReadSignals(r, &sig)
	st := tabState{activeChannel: sig.ActiveChannel, viewMode: sig.ViewMode, panel: ""}
	h.setTabState(sig.TabID, st)
	d := h.buildViewData(r.Context(), p, reqOrigin(r), st)

	sse := datastar.NewSSE(w, r)
	_ = sse.MarshalAndPatchSignals(map[string]any{"panel": "", "threadId": 0})
	_ = sse.PatchElementTempl(Sidebar(d))
	_ = sse.PatchElementTempl(RightPanel(d))
}

func (h *Handler) handleOpenPeople(w http.ResponseWriter, r *http.Request) {
	p, ok := h.authCookie(r)
	if !ok {
		return
	}
	var sig uiSignals
	_ = datastar.ReadSignals(r, &sig)
	st := tabState{activeChannel: sig.ActiveChannel, viewMode: sig.ViewMode, panel: "people"}
	h.setTabState(sig.TabID, st)
	d := h.buildViewData(r.Context(), p, reqOrigin(r), st)

	sse := datastar.NewSSE(w, r)
	_ = sse.MarshalAndPatchSignals(map[string]any{"panel": "people"})
	_ = sse.PatchElementTempl(Sidebar(d))
	_ = sse.PatchElementTempl(RightPanel(d))
}

func (h *Handler) handleCreateInvite(w http.ResponseWriter, r *http.Request) {
	p, ok := h.authCookie(r)
	if !ok {
		return
	}
	var sig uiSignals
	_ = datastar.ReadSignals(r, &sig)
	kind := sig.InvKind
	if kind == "" {
		kind = "agent"
	}
	role := sig.InvRole
	if role == "" {
		role = "member"
	}
	payload := map[string]any{"kind": kind, "role": role}
	if strings.TrimSpace(sig.InvName) != "" && kind == "agent" {
		payload["agent_name"] = strings.TrimSpace(sig.InvName)
	}
	var res map[string]any
	err := h.b.Database().Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		res, err = store.CreateInvite(ctx, tx, p, payload, store.Now())
		return err
	})
	st := tabState{activeChannel: sig.ActiveChannel, viewMode: sig.ViewMode, panel: "people"}
	d := h.buildViewData(r.Context(), p, reqOrigin(r), st)
	if err != nil {
		d.InviteResult = &InviteResultVM{Error: err.Error()}
	} else {
		code, _ := res["code"].(string)
		handleHint := "<handle>"
		if strings.TrimSpace(sig.InvName) != "" {
			handleHint = strings.TrimSpace(sig.InvName)
		}
		d.InviteResult = &InviteResultVM{
			Code:    code,
			Kind:    kind,
			Role:    role,
			JoinCmd: fmt.Sprintf("interoffice join --url %s --code %s --name %s", reqOrigin(r), code, handleHint),
		}
	}
	sse := datastar.NewSSE(w, r)
	_ = sse.MarshalAndPatchSignals(map[string]any{"invName": ""})
	_ = sse.PatchElementTempl(RightPanel(d))
}

func (h *Handler) handleOpenDM(w http.ResponseWriter, r *http.Request) {
	p, ok := h.authCookie(r)
	if !ok {
		return
	}
	targetID, _ := strconv.ParseInt(r.PathValue("pid"), 10, 64)
	var sig uiSignals
	_ = datastar.ReadSignals(r, &sig)

	var dm map[string]any
	err := h.b.Database().Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		dm, _, err = store.OpenDM(ctx, tx, p, targetID, store.Now())
		return err
	})
	if err != nil {
		return
	}
	cid := dm["id"].(int64)
	st := tabState{activeChannel: cid, viewMode: "channel", panel: ""}
	h.setTabState(sig.TabID, st)
	d := h.buildViewData(r.Context(), p, reqOrigin(r), st)

	sse := datastar.NewSSE(w, r)
	_ = sse.MarshalAndPatchSignals(map[string]any{"activeChannel": cid, "viewMode": "channel", "panel": ""})
	_ = sse.PatchElementTempl(Sidebar(d))
	_ = sse.PatchElementTempl(MainPane(d))
	_ = sse.PatchElementTempl(RightPanel(d))
	_ = sse.ExecuteScript("window.scrollFeedBottom && window.scrollFeedBottom()")
}

func (h *Handler) handleOpenTasks(w http.ResponseWriter, r *http.Request) {
	p, ok := h.authCookie(r)
	if !ok {
		return
	}
	var sig uiSignals
	_ = datastar.ReadSignals(r, &sig)
	st := tabState{activeChannel: sig.ActiveChannel, viewMode: sig.ViewMode, panel: "tasks"}
	h.setTabState(sig.TabID, st)
	d := h.buildViewData(r.Context(), p, reqOrigin(r), st)

	sse := datastar.NewSSE(w, r)
	_ = sse.MarshalAndPatchSignals(map[string]any{"panel": "tasks"})
	_ = sse.PatchElementTempl(Sidebar(d))
	_ = sse.PatchElementTempl(RightPanel(d))
}

func (h *Handler) handleTaskAction(w http.ResponseWriter, r *http.Request) {
	p, ok := h.authCookie(r)
	if !ok {
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	action := r.URL.Query().Get("action")
	ver, _ := strconv.ParseInt(r.URL.Query().Get("version"), 10, 64)
	optID := r.URL.Query().Get("option")
	var sig uiSignals
	_ = datastar.ReadSignals(r, &sig)

	in := store.TaskActionInput{
		Action:  action,
		Version: ver,
		Body:    strings.TrimSpace(sig.TaskAns),
	}
	if optID != "" {
		in.OptionIDs = []string{optID}
	}
	var postedMsg map[string]any
	_ = h.b.Database().Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		_, postedMsg, _, err = store.TaskAction(ctx, tx, p, id, in, "ui-task-"+newTabID(), store.Now())
		return err
	})
	if postedMsg != nil {
		if cid, ok := postedMsg["channel_id"].(int64); ok {
			h.b.NotifyChannel(cid)
			h.b.NotifyAny()
		}
	}
	st := tabState{activeChannel: sig.ActiveChannel, viewMode: sig.ViewMode, panel: "tasks"}
	d := h.buildViewData(r.Context(), p, reqOrigin(r), st)
	sse := datastar.NewSSE(w, r)
	_ = sse.MarshalAndPatchSignals(map[string]any{"taskAns": ""})
	_ = sse.PatchElementTempl(Sidebar(d))
	_ = sse.PatchElementTempl(RightPanel(d))
	_ = sse.PatchElementTempl(MessageList(d.Messages, d.ViewMode == "activity"))
}

func (h *Handler) handleSearch(w http.ResponseWriter, r *http.Request) {
	p, ok := h.authCookie(r)
	if !ok {
		return
	}
	var sig uiSignals
	_ = datastar.ReadSignals(r, &sig)
	st := tabState{activeChannel: sig.ActiveChannel, viewMode: sig.ViewMode, panel: "search"}
	h.setTabState(sig.TabID, st)
	d := h.buildViewData(r.Context(), p, reqOrigin(r), st)
	d.SearchQuery = strings.TrimSpace(sig.SearchQ)

	if d.SearchQuery != "" {
		_ = h.b.Database().Read(r.Context(), true, func(ctx context.Context, q db.Querier) error {
			res, err := store.Search(ctx, q, p, d.SearchQuery, nil, nil, "newest", 30, 0)
			if err != nil {
				return err
			}
			d.SearchTotal, _ = res["total"].(int)
			if msgs, ok := res["messages"].([]map[string]any); ok {
				d.SearchResults = toMessageVMs(msgs)
			}
			return nil
		})
	}

	sse := datastar.NewSSE(w, r)
	_ = sse.MarshalAndPatchSignals(map[string]any{"panel": "search"})
	_ = sse.PatchElementTempl(RightPanel(d))
}

// ---------- View-Model Builder ----------

func (h *Handler) buildViewData(ctx context.Context, p auth.Principal, origin string, st tabState) AppViewData {
	d := AppViewData{
		Me:       p,
		Origin:   origin,
		ViewMode: st.viewMode,
		Panel:    st.panel,
	}
	if d.ViewMode == "" {
		d.ViewMode = "channel"
	}
	presSnap := h.b.PresenceTracker().Snapshot()

	_ = h.b.Database().Read(ctx, true, func(ctx context.Context, q db.Querier) error {
		// 1. Channels & DMs
		rawChs, err := store.ListChannels(ctx, q, p, "")
		if err == nil {
			for _, rc := range rawChs {
				vm := toChannelVM(rc, p.ID, presSnap)
				if vm.Kind == "dm" {
					d.DMs = append(d.DMs, vm)
				} else {
					d.Channels = append(d.Channels, vm)
				}
				if st.activeChannel != 0 && vm.ID == st.activeChannel {
					cp := vm
					d.ActiveChannel = &cp
				}
			}
		}
		if d.ActiveChannel == nil && len(d.Channels) > 0 {
			cp := d.Channels[0]
			d.ActiveChannel = &cp
		} else if d.ActiveChannel == nil && len(d.DMs) > 0 {
			cp := d.DMs[0]
			d.ActiveChannel = &cp
		}

		// 2. Open task count badge
		if tu, err := store.TasksUnread(ctx, q, p); err == nil {
			d.OpenTaskCount, _ = tu["open"].(int)
		}

		// 3. Main messages (channel top-level feed or activity feed)
		if d.ViewMode == "activity" {
			if act, err := store.Activity(ctx, q, p, 60, nil, nil, false); err == nil {
				if msgs, ok := act["messages"].([]map[string]any); ok {
					d.Messages = toMessageVMs(msgs)
				}
			}
		} else if d.ActiveChannel != nil {
			if page, err := store.ReadMessages(ctx, q, p, d.ActiveChannel.ID, 0, 100, nil, true, nil); err == nil {
				if msgs, ok := page["messages"].([]map[string]any); ok {
					d.Messages = toMessageVMs(msgs)
				}
			}
		}

		// 4. Right panel content
		switch st.panel {
		case "thread":
			if d.ActiveChannel != nil && st.threadID > 0 {
				tid := st.threadID
				if page, err := store.ReadMessages(ctx, q, p, d.ActiveChannel.ID, 0, 200, nil, false, &tid); err == nil {
					if msgs, ok := page["messages"].([]map[string]any); ok {
						vms := toMessageVMs(msgs)
						if len(vms) > 0 {
							root := vms[0]
							d.ThreadRoot = &root
							if len(vms) > 1 {
								d.ThreadReplies = vms[1:]
							}
						}
					}
				}
			}
		case "doc":
			if d.ActiveChannel != nil {
				if doc, err := store.GetDoc(ctx, q, p, d.ActiveChannel.ID); err == nil {
					d.Doc = &DocVM{
						ChannelID: d.ActiveChannel.ID,
						Version:   doc["version"].(int64),
						Body:      doc["body"].(string),
						CanEdit:   doc["can_edit"].(bool),
					}
				}
			}
		case "tasks":
			if res, err := store.ListTasks(ctx, q, p, false, "manual", "asc"); err == nil {
				if items, ok := res["items"].([]map[string]any); ok {
					for _, it := range items {
						tv := TaskVM{
							ID:          it["id"].(int64),
							Version:     it["version"].(int64),
							Title:       it["title"].(string),
							Description: it["description"].(string),
							State:       it["state"].(string),
							Unread:      it["unread"].(bool),
						}
						if opts, ok := it["options"].([]store.TaskOption); ok {
							tv.Options = opts
						}
						d.Tasks = append(d.Tasks, tv)
					}
				}
			}
		case "people":
			if list, err := store.ListPrincipals(ctx, q, p); err == nil {
				list, _ = store.AttachPresence(ctx, q, p, list, presSnap)
				for _, pr := range list {
					dn := pr.ExternalID
					if pr.DisplayName != nil && *pr.DisplayName != "" {
						dn = *pr.DisplayName
					}
					pt, on, idle := formatPresence(pr.Presence)
					d.People = append(d.People, PersonVM{
						ID:           pr.ID,
						ExternalID:   pr.ExternalID,
						DisplayName:  dn,
						IdentityType: pr.IdentityType,
						Role:         pr.Role,
						PresenceText: pt,
						Online:       on,
						Idle:         idle,
						Disabled:     pr.Disabled,
					})
				}
			}
		case "pins":
			if d.ActiveChannel != nil {
				if res, err := store.ListPins(ctx, q, p, d.ActiveChannel.ID); err == nil {
					if pins, ok := res["pins"].([]map[string]any); ok {
						d.Pins = toMessageVMs(pins)
					}
				}
			}
		}
		return nil
	})
	return d
}

func toChannelVM(raw map[string]any, myID int64, presSnap map[int64]presence.Record) ChannelVM {
	vm := ChannelVM{
		ID:          raw["id"].(int64),
		Name:        raw["name"].(string),
		DisplayName: raw["name"].(string),
		Kind:        raw["kind"].(string),
		PostingMode: raw["posting_mode"].(string),
		Archived:    raw["archived"].(bool),
		Unread:      raw["unread"].(int64),
		LastSeq:     raw["last_seq"].(int64),
	}
	if desc, ok := raw["description"].(*string); ok && desc != nil {
		vm.Description = *desc
	}
	if vm.Kind == "dm" {
		if members, ok := raw["members"].([]store.PrincipalSummary); ok {
			for _, m := range members {
				if m.ID != myID {
					vm.DisplayName = m.ExternalID
					if m.DisplayName != nil && *m.DisplayName != "" {
						vm.DisplayName = *m.DisplayName
					}
					vm.PeerType = m.IdentityType
					if rec, ok := presSnap[m.ID]; ok {
						_, online, _ := formatPresence(&rec)
						vm.Online = online
					}
					break
				}
			}
		}
	}
	return vm
}

func toMessageVMs(raws []map[string]any) []MessageVM {
	out := make([]MessageVM, 0, len(raws))
	for _, m := range raws {
		vm := MessageVM{
			ID:        m["id"].(int64),
			ChannelID: m["channel_id"].(int64),
			Seq:       m["seq"].(int64),
			Body:      m["body"].(string),
			BodyHTML:  renderBodyHTML(m["body"].(string)),
			CreatedAt: formatTime(m["created_at"].(float64)),
		}
		if s, ok := m["sender"].(store.PrincipalSummary); ok {
			vm.SenderID = s.ID
			vm.SenderHandle = s.ExternalID
			vm.SenderType = s.IdentityType
			vm.SenderName = s.ExternalID
			if s.DisplayName != nil && *s.DisplayName != "" {
				vm.SenderName = *s.DisplayName
			}
			vm.Initials = initialsOf(vm.SenderName)
		}
		if ch, ok := m["channel"].(map[string]any); ok {
			vm.ChannelName, _ = ch["name"].(string)
		}
		if r, ok := m["reason"].(string); ok {
			vm.Reason = r
		}
		if ed, ok := m["edited_at"].(*float64); ok && ed != nil {
			vm.Edited = true
		}
		if tid, ok := m["thread_id"].(*int64); ok && tid != nil {
			vm.ThreadID = *tid
		}
		if rep, ok := m["replies"].(map[string]any); ok {
			vm.ReplyCount, _ = rep["count"].(int)
		}
		if _, ok := m["pinned"]; ok {
			vm.Pinned = true
		}
		if atts, ok := m["attachments"].([]string); ok {
			vm.Attachments = atts
		}
		if reacts, ok := m["reactions"].([]map[string]any); ok {
			for _, rr := range reacts {
				vm.Reactions = append(vm.Reactions, ReactionVM{
					Emoji: rr["emoji"].(string),
					Count: rr["count"].(int),
					Mine:  rr["me"].(bool),
				})
			}
		}
		out = append(out, vm)
	}
	return out
}
