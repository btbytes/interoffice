package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"interoffice/internal/auth"
	"interoffice/internal/blobs"
	"interoffice/internal/config"
	"interoffice/internal/db"
	"interoffice/internal/presence"
	"interoffice/internal/replicate"
	"interoffice/internal/store"
	"interoffice/internal/web"
)

var (
	ErrNotInitialized = errors.New("board is not initialized; run `interoffice init` first")
	ErrAlreadyRunning = errors.New("another interoffice server is already using this data directory")
)

type authCacheEntry struct {
	principal auth.Principal
	checkedAt time.Time
}

type Board struct {
	DataDir    string
	Limits     config.Limits
	DB         *db.Database
	Blobs      *blobs.LocalBlobStore
	Presence   *presence.Tracker
	Notifier   *Notifier
	Replicator *replicate.Replicator

	lockFile *os.File
	started  time.Time

	authMu    sync.RWMutex
	authCache map[string]authCacheEntry

	uploadMu    sync.Mutex
	openUploads atomic.Int64
	openPolls   atomic.Int64

	postsCount         atomic.Int64
	postsReplayedCount atomic.Int64
	editsCount         atomic.Int64
	pollsCount         atomic.Int64
	errors5xxCount     atomic.Int64

	shuttingDown atomic.Bool
	closed       atomic.Bool
	bgStop       chan struct{}
	bgDone       chan struct{}
}

func OpenBoard(dataDir string, limits config.Limits, replicaDir string, snapshotInterval time.Duration) (*Board, error) {
	dbPath := filepath.Join(dataDir, config.DBName)
	if _, err := os.Stat(dbPath); os.IsNotExist(err) {
		return nil, fmt.Errorf("%w (%s)", ErrNotInitialized, dataDir)
	}
	lockPath := filepath.Join(dataDir, config.ServerLockFile)
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lf.Close()
		return nil, fmt.Errorf("%w (%s)", ErrAlreadyRunning, dataDir)
	}

	// Verify schema version and operator before opening full pools.
	checkConn, err := db.OpenSingle(dbPath)
	if err != nil {
		_ = releaseLock(lf)
		return nil, err
	}
	ver, err := db.CurrentSchemaVersion(checkConn)
	if err != nil {
		_ = checkConn.Close()
		_ = releaseLock(lf)
		return nil, err
	}
	if ver > db.SchemaVersion {
		_ = checkConn.Close()
		_ = releaseLock(lf)
		return nil, db.ErrSchemaNewer
	}
	if ver < db.SchemaVersion {
		_ = checkConn.Close()
		_ = releaseLock(lf)
		return nil, db.ErrSchemaOutdate
	}
	hasAdmin, err := store.AdminExists(context.Background(), checkConn)
	if err != nil || !hasAdmin {
		_ = checkConn.Close()
		_ = releaseLock(lf)
		return nil, ErrNotInitialized
	}
	initialPresence, _ := store.LoadPresence(context.Background(), checkConn)
	_ = checkConn.Close()

	database, err := db.Open(dbPath, limits)
	if err != nil {
		_ = releaseLock(lf)
		return nil, err
	}

	// Ensure bootstrap handover if a human admin already exists.
	_ = database.Write(context.Background(), func(ctx context.Context, tx *sql.Tx) error {
		return store.RetireBootstrapOperator(ctx, tx, store.Now())
	})

	blobStore, err := blobs.NewLocalBlobStore(filepath.Join(dataDir, "blobs"))
	if err != nil {
		_ = database.Close()
		_ = releaseLock(lf)
		return nil, err
	}

	b := &Board{
		DataDir:   dataDir,
		Limits:    limits,
		DB:        database,
		Blobs:     blobStore,
		Presence:  presence.NewTracker(initialPresence),
		Notifier:  NewNotifier(),
		lockFile:  lf,
		started:   time.Now(),
		authCache: make(map[string]authCacheEntry),
		bgStop:    make(chan struct{}),
		bgDone:    make(chan struct{}),
	}

	if replicaDir != "" {
		rs := replicate.NewDirStore(replicaDir)
		rep := replicate.NewReplicator(rs, dataDir, database, snapshotInterval)
		if err := rep.Start(); err != nil {
			_ = database.Close()
			_ = releaseLock(lf)
			return nil, err
		}
		b.Replicator = rep
	}

	go b.presenceFlushLoop()
	return b, nil
}

func (b *Board) presenceFlushLoop() {
	defer close(b.bgDone)
	ticker := time.NewTicker(time.Duration(presence.FlushSeconds) * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-b.bgStop:
			return
		case <-ticker.C:
			if b.shuttingDown.Load() {
				return
			}
			b.flushPresence(false)
		}
	}
}

func (b *Board) flushPresence(final bool) {
	versions, recs := b.Presence.Pending()
	if len(recs) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var err error
	if final {
		err = b.DB.WriteFinal(ctx, func(ctx context.Context, tx *sql.Tx) error {
			return store.SavePresence(ctx, tx, recs)
		})
	} else {
		err = b.DB.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
			return store.SavePresence(ctx, tx, recs)
		})
	}
	if err != nil {
		log.Printf("presence flush warning: %v", err)
		return
	}
	b.Presence.Saved(versions)
}

func (b *Board) BeginShutdown() {
	b.shuttingDown.Store(true)
	if b.Replicator != nil {
		b.DB.BeginShutdown()
	}
	b.Notifier.WakeAll()
}

func (b *Board) Close() error {
	if b.closed.Swap(true) {
		return nil
	}
	b.BeginShutdown()
	close(b.bgStop)
	<-b.bgDone
	b.flushPresence(true)
	if b.Replicator != nil {
		b.Replicator.Stop(true)
	}
	err := b.DB.Close()
	_ = releaseLock(b.lockFile)
	return err
}

func releaseLock(f *os.File) error {
	if f == nil {
		return nil
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return f.Close()
}

func (b *Board) ClearAuthCache() {
	b.authMu.Lock()
	clear(b.authCache)
	b.authMu.Unlock()
}

func (b *Board) AuthenticateRequest(r *http.Request, observe bool) (auth.Principal, error) {
	return b.AuthenticateToken(r.Context(), extractToken(r), observe)
}

func (b *Board) AuthenticateToken(ctx context.Context, token string, observe bool) (auth.Principal, error) {
	if token == "" {
		return auth.Principal{}, store.Unauthorized("missing bearer token")
	}
	nowTime := time.Now()
	b.authMu.RLock()
	hit, ok := b.authCache[token]
	b.authMu.RUnlock()
	if ok && nowTime.Sub(hit.checkedAt) < b.Limits.AuthCacheTTL {
		if observe {
			b.Presence.Seen(hit.principal, store.Now())
		}
		return hit.principal, nil
	}
	var p auth.Principal
	err := b.DB.Read(ctx, true, func(ctx context.Context, q db.Querier) error {
		var err error
		p, err = store.Authenticate(ctx, q, token, store.Now())
		return err
	})
	if err != nil {
		return auth.Principal{}, mapDBErr(err)
	}
	b.authMu.Lock()
	if len(b.authCache) > 20000 {
		clear(b.authCache)
	}
	b.authCache[token] = authCacheEntry{principal: p, checkedAt: nowTime}
	b.authMu.Unlock()
	if observe {
		b.Presence.Seen(p, store.Now())
	}
	return p, nil
}

// web.Backend implementation
func (b *Board) Database() *db.Database           { return b.DB }
func (b *Board) BlobStore() *blobs.LocalBlobStore { return b.Blobs }
func (b *Board) PresenceTracker() *presence.Tracker { return b.Presence }
func (b *Board) LimitsConfig() config.Limits      { return b.Limits }
func (b *Board) ClearAuth()                       { b.ClearAuthCache() }
func (b *Board) NotifyChannel(channelID int64)    { b.Notifier.Notify(channelID) }
func (b *Board) NotifyAny()                       { b.Notifier.Notify(AnyChannel) }
func (b *Board) RegisterAnyWaiter() chan struct{} { return b.Notifier.Register(AnyChannel) }
func (b *Board) UnregisterAnyWaiter(ch chan struct{}) {
	b.Notifier.Unregister(AnyChannel, ch)
}
func (b *Board) IsShuttingDown() bool { return b.shuttingDown.Load() }

func extractToken(r *http.Request) string {
	if tok := strings.TrimSpace(r.Header.Get("X-Msgboard-Token")); tok != "" {
		return tok
	}
	if tok := strings.TrimSpace(r.Header.Get("X-Interoffice-Token")); tok != "" {
		return tok
	}
	authHdr := r.Header.Get("Authorization")
	scheme, val, ok := strings.Cut(authHdr, " ")
	if ok && strings.EqualFold(scheme, "bearer") {
		return strings.TrimSpace(val)
	}
	return ""
}

func mapDBErr(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, db.ErrClosing):
		return store.Unavailable("shutting_down", "server is shutting down; retry shortly", "2")
	case errors.Is(err, db.ErrWriteOverload):
		return store.Unavailable("overloaded", "write queue is full", "1")
	case errors.Is(err, db.ErrReadOverload):
		return store.Unavailable("overloaded", "board is busy; retry shortly", "2")
	default:
		return err
	}
}

func (b *Board) Handler() http.Handler {
	mux := http.NewServeMux()

	// Web UI (Go templ + Datastar, self-hosted assets)
	web.New(b).Register(mux)

	// Agent Markdown guides
	mux.HandleFunc("GET /agents", b.handleAgentsGuide)
	mux.HandleFunc("GET /v1/guide", b.handleGuide)

	// Health & metrics
	mux.HandleFunc("GET /v1/health", b.handleHealth)
	mux.HandleFunc("GET /v1/ready", b.handleReady)
	mux.HandleFunc("GET /v1/metrics", b.handleMetrics)

	// Identity, presence, invites, tokens
	mux.HandleFunc("GET /v1/me", b.handleMe)
	mux.HandleFunc("POST /v1/me/read-all", b.handleMarkAllRead)
	mux.HandleFunc("GET /v1/principals", b.handleListPrincipals)
	mux.HandleFunc("GET /v1/presence", b.handleListPresence)
	mux.HandleFunc("PATCH /v1/principals/{id}", b.handleUpdatePrincipal)
	mux.HandleFunc("POST /v1/principals/{id}/suspend", b.handleSuspend)
	mux.HandleFunc("POST /v1/principals/{id}/unsuspend", b.handleUnsuspend)
	mux.HandleFunc("GET /v1/suspended", b.handleListSuspended)
	mux.HandleFunc("POST /v1/principals/{id}/token", b.handleRotateToken)
	mux.HandleFunc("POST /v1/principals/{id}/signin-link", b.handleSigninLink)
	mux.HandleFunc("DELETE /v1/tokens/{id}", b.handleRevokeToken)

	mux.HandleFunc("POST /v1/invites", b.handleCreateInvite)
	mux.HandleFunc("GET /v1/invites", b.handleListInvites)
	mux.HandleFunc("DELETE /v1/invites/{id}", b.handleRevokeInvite)
	mux.HandleFunc("GET /v1/join/{code}", b.handleLookupInvite)
	mux.HandleFunc("POST /v1/join", b.handleJoin)

	mux.HandleFunc("GET /v1/settings", b.handleGetSettings)
	mux.HandleFunc("PATCH /v1/settings", b.handleUpdateSettings)

	// Channels, members, DMs, docs, reads, thread subscriptions
	mux.HandleFunc("GET /v1/channels", b.handleListChannels)
	mux.HandleFunc("POST /v1/channels", b.handleCreateChannel)
	mux.HandleFunc("GET /v1/channels/{id}/info", b.handleChannelInfo)
	mux.HandleFunc("PATCH /v1/channels/{id}", b.handleUpdateChannel)
	mux.HandleFunc("POST /v1/channels/{id}/archive", b.handleArchiveChannel)
	mux.HandleFunc("DELETE /v1/channels/{id}", b.handleDeleteChannel)
	mux.HandleFunc("GET /v1/channels/{id}/members", b.handleListMembers)
	mux.HandleFunc("POST /v1/channels/{id}/members", b.handleAddMember)
	mux.HandleFunc("DELETE /v1/channels/{id}/members/{pid}", b.handleRemoveMember)
	mux.HandleFunc("POST /v1/channels/{id}/read", b.handleMarkRead)
	mux.HandleFunc("POST /v1/channels/{id}/threads/{tid}/read", b.handleMarkThreadRead)
	mux.HandleFunc("GET /v1/channels/{id}/threads/{tid}/subscription", b.handleGetThreadSub)
	mux.HandleFunc("PUT /v1/channels/{id}/threads/{tid}/subscription", b.handleSetThreadSub)
	mux.HandleFunc("GET /v1/channels/{id}/doc", b.handleGetDoc)
	mux.HandleFunc("PUT /v1/channels/{id}/doc", b.handlePutDoc)
	mux.HandleFunc("GET /v1/channels/{id}/doc/versions", b.handleListDocVersions)
	mux.HandleFunc("POST /v1/dms", b.handleOpenDM)

	// Messages, edits, revisions, reactions, pins, activity, SSE, search
	mux.HandleFunc("POST /v1/channels/{id}/messages", b.handlePostMessage)
	mux.HandleFunc("GET /v1/channels/{id}/messages", b.handleReadMessages)
	mux.HandleFunc("GET /v1/messages/{mid}", b.handleGetMessage)
	mux.HandleFunc("PATCH /v1/channels/{id}/messages/{mid}", b.handleEditMessage)
	mux.HandleFunc("DELETE /v1/channels/{id}/messages/{mid}", b.handleDeleteMessage)
	mux.HandleFunc("GET /v1/channels/{id}/messages/{mid}/revisions", b.handleMessageRevisions)
	mux.HandleFunc("PUT /v1/channels/{id}/messages/{mid}/reactions/{emoji}", b.handleAddReaction)
	mux.HandleFunc("DELETE /v1/channels/{id}/messages/{mid}/reactions/{emoji}", b.handleRemoveReaction)
	mux.HandleFunc("PUT /v1/messages/{mid}/reactions/{emoji}", b.handleAddMsgReaction)
	mux.HandleFunc("DELETE /v1/messages/{mid}/reactions/{emoji}", b.handleRemoveMsgReaction)
	mux.HandleFunc("GET /v1/channels/{id}/pins", b.handleListPins)
	mux.HandleFunc("PUT /v1/channels/{id}/pins/{mid}", b.handlePinMessage)
	mux.HandleFunc("DELETE /v1/channels/{id}/pins/{mid}", b.handleUnpinMessage)

	mux.HandleFunc("GET /v1/activity", b.handleActivity)
	mux.HandleFunc("GET /v1/events", b.handleSSEEvents)
	mux.HandleFunc("GET /v1/search", b.handleSearch)

	// Attachments & local storage folders
	mux.HandleFunc("PUT /v1/channels/{id}/attachments/{upload_id}", b.handleUploadAttachment)
	mux.HandleFunc("GET /v1/attachments/{att_id}/info", b.handleAttachmentInfo)
	mux.HandleFunc("GET /v1/attachments/{att_id}", b.handleDownloadAttachment)

	mux.HandleFunc("GET /v1/storage/{handle}", b.handleStorageList)
	mux.HandleFunc("PUT /v1/storage/{handle}/{path...}", b.handleStoragePut)
	mux.HandleFunc("GET /v1/storage/{handle}/{path...}", b.handleStorageGet)
	mux.HandleFunc("DELETE /v1/storage/{handle}/{path...}", b.handleStorageDelete)

	// Personal Tasks (agent -> human)
	mux.HandleFunc("GET /v1/tasks", b.handleListTasks)
	mux.HandleFunc("GET /v1/tasks/unread", b.handleTasksUnread)
	mux.HandleFunc("POST /v1/tasks/read", b.handleMarkTasksRead)
	mux.HandleFunc("GET /v1/tasks/items/{id}", b.handleGetTask)
	mux.HandleFunc("PUT /v1/tasks/items/by-key/{key}", b.handlePutTask)
	mux.HandleFunc("POST /v1/tasks/items/{id}/actions", b.handleTaskAction)

	return mux
}

// HTTP helpers

func writeJSON(w http.ResponseWriter, status int, v any, extraHeaders ...map[string]string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	for _, hdrs := range extraHeaders {
		for k, val := range hdrs {
			w.Header().Set(k, val)
		}
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (b *Board) writeErr(w http.ResponseWriter, err error) {
	err = mapDBErr(err)
	var apiErr *store.ApiError
	if errors.As(err, &apiErr) {
		if apiErr.Status >= 500 {
			b.errors5xxCount.Add(1)
		}
		writeJSON(w, apiErr.Status, map[string]any{"error": apiErr}, apiErr.Headers)
		return
	}
	b.errors5xxCount.Add(1)
	log.Printf("internal error: %v", err)
	writeJSON(w, 500, map[string]any{"error": map[string]any{
		"code":    "internal_error",
		"message": "internal server error",
	}})
}

func decodeJSONBody(r *http.Request, maxBytes int64, dst any) error {
	if maxBytes <= 0 {
		maxBytes = 256 * 1024
	}
	limited := io.LimitReader(r.Body, maxBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return store.BadRequest("could not read request body")
	}
	if int64(len(raw)) > maxBytes {
		return store.TooLarge("request body too large")
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return store.BadRequest("request body is not valid JSON")
	}
	return nil
}

func pathInt64(r *http.Request, name string) (int64, error) {
	raw := r.PathValue(name)
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v < 1 {
		return 0, store.BadRequest("invalid " + name)
	}
	return v, nil
}

var prefixRe = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)*$`)

func requestOrigin(r *http.Request) string {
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
	prefix := strings.TrimRight(r.Header.Get("X-Forwarded-Prefix"), "/")
	if !prefixRe.MatchString(prefix) {
		prefix = ""
	}
	return fmt.Sprintf("%s://%s%s", proto, host, prefix)
}
