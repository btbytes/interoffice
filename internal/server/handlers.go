package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"interoffice/internal/auth"
	"interoffice/internal/blobs"
	"interoffice/internal/config"
	"interoffice/internal/db"
	"interoffice/internal/store"
)

func (b *Board) handleAgentsGuide(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	_, _ = w.Write([]byte(RenderGuide(requestOrigin(r), "")))
}

func (b *Board) handleGuide(w http.ResponseWriter, r *http.Request) {
	if _, err := b.AuthenticateRequest(r, true); err != nil {
		b.writeErr(w, err)
		return
	}
	var guidelines string
	_ = b.DB.Read(r.Context(), true, func(ctx context.Context, q db.Querier) error {
		s, err := store.GetSettings(ctx, q)
		if err == nil {
			guidelines, _ = s["guidelines"].(string)
		}
		return err
	})
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	_, _ = w.Write([]byte(RenderGuide(requestOrigin(r), guidelines)))
}

func (b *Board) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"status": "ok"})
}

func (b *Board) handleReady(w http.ResponseWriter, r *http.Request) {
	err := b.DB.Read(r.Context(), false, func(ctx context.Context, q db.Querier) error {
		var one int
		return q.QueryRowContext(ctx, "SELECT 1").Scan(&one)
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"status": "ready", "shutting_down": b.shuttingDown.Load()})
}

func (b *Board) handleMetrics(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	if !p.IsAdmin() {
		b.writeErr(w, store.Forbidden("admin only"))
		return
	}
	dbPath := filepath.Join(b.DataDir, config.DBName)
	var dbBytes, walBytes int64
	if st, err := os.Stat(dbPath); err == nil {
		dbBytes = st.Size()
	}
	if st, err := os.Stat(dbPath + "-wal"); err == nil {
		walBytes = st.Size()
	}
	var repStatus any
	if b.Replicator != nil {
		repStatus = b.Replicator.Status()
	}
	writeJSON(w, 200, map[string]any{
		"posts":          b.postsCount.Load(),
		"posts_replayed": b.postsReplayedCount.Load(),
		"edits":          b.editsCount.Load(),
		"polls":          b.pollsCount.Load(),
		"errors_5xx":     b.errors5xxCount.Load(),
		"open_polls":     b.openPolls.Load(),
		"open_uploads":   b.openUploads.Load(),
		"pending_writes": b.DB.PendingWrites(),
		"queued_reads":   b.DB.QueuedReads(),
		"shed_reads":     b.DB.ShedReads(),
		"db_bytes":       dbBytes,
		"wal_bytes":      walBytes,
		"uptime_seconds": time.Since(b.started).Seconds(),
		"replication":    repStatus,
	})
}

func (b *Board) handleMe(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err = b.DB.Read(r.Context(), true, func(ctx context.Context, q db.Querier) error {
		var err error
		out, err = store.Me(ctx, q, p)
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	if !p.IsHuman() {
		snap := b.Presence.Snapshot()
		if rec, ok := snap[p.ID]; ok {
			out["presence"] = rec
		}
	}
	writeJSON(w, 200, out)
}

func (b *Board) handleMarkAllRead(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, err = store.MarkAllRead(ctx, tx, p, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (b *Board) handleListPrincipals(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var items []store.PrincipalSummary
	err = b.DB.Read(r.Context(), true, func(ctx context.Context, q db.Querier) error {
		var err error
		items, err = store.ListPrincipals(ctx, q, p)
		if err != nil {
			return err
		}
		items, err = store.AttachPresence(ctx, q, p, items, b.Presence.Snapshot())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"principals": items})
}

func (b *Board) handleListPresence(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var items []store.PrincipalSummary
	err = b.DB.Read(r.Context(), true, func(ctx context.Context, q db.Querier) error {
		var err error
		items, err = store.ListPresence(ctx, q, p, b.Presence.Snapshot())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"principals": items})
}

func (b *Board) handleUpdatePrincipal(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	id, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	body := map[string]any{}
	if err := decodeJSONBody(r, 64*1024, &body); err != nil {
		b.writeErr(w, err)
		return
	}
	var out store.PrincipalSummary
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, err = store.UpdatePrincipal(ctx, tx, p, id, body, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	b.ClearAuthCache()
	writeJSON(w, 200, out)
}

func (b *Board) handleSuspend(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	id, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	_ = decodeJSONBody(r, 4096, &body)
	var out map[string]any
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, err = store.Suspend(ctx, tx, p, id, body.Reason, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	b.ClearAuthCache()
	writeJSON(w, 200, out)
}

func (b *Board) handleUnsuspend(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	id, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, err = store.Unsuspend(ctx, tx, p, id, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	b.ClearAuthCache()
	writeJSON(w, 200, out)
}

func (b *Board) handleListSuspended(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var list []map[string]any
	err = b.DB.Read(r.Context(), true, func(ctx context.Context, q db.Querier) error {
		var err error
		list, err = store.ListSuspended(ctx, q, p)
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"suspended": list})
}

func (b *Board) handleRotateToken(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	id, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, err = store.RotateAgentToken(ctx, tx, p, id, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	b.ClearAuthCache()
	writeJSON(w, 201, out, map[string]string{"Cache-Control": "no-store"})
}

func (b *Board) handleSigninLink(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	id, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, err = store.CreateSigninLink(ctx, tx, p, id, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 201, out, map[string]string{"Cache-Control": "no-store"})
}

func (b *Board) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	tokID := r.PathValue("id")
	var out map[string]any
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, err = store.RevokeToken(ctx, tx, p, tokID, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	b.ClearAuthCache()
	b.Notifier.WakeAll() // wake held polls so revoked token fails promptly
	writeJSON(w, 200, out)
}

func (b *Board) handleCreateInvite(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	body := map[string]any{}
	if err := decodeJSONBody(r, 16*1024, &body); err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, err = store.CreateInvite(ctx, tx, p, body, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 201, out, map[string]string{"Cache-Control": "no-store"})
}

func (b *Board) handleListInvites(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var list []map[string]any
	err = b.DB.Read(r.Context(), true, func(ctx context.Context, q db.Querier) error {
		var err error
		list, err = store.ListInvites(ctx, q, p, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"invites": list})
}

func (b *Board) handleRevokeInvite(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	id, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, err = store.RevokeInvite(ctx, tx, p, id, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (b *Board) handleLookupInvite(w http.ResponseWriter, r *http.Request) {
	code := r.PathValue("code")
	var out map[string]any
	err := b.DB.Read(r.Context(), true, func(ctx context.Context, q db.Querier) error {
		var err error
		out, err = store.LookupInvite(ctx, q, code, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (b *Board) handleJoin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code        string `json:"code"`
		Name        string `json:"name"`
		DisplayName string `json:"display_name"`
	}
	if err := decodeJSONBody(r, 4096, &body); err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err := b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, err = store.Join(ctx, tx, body.Code, body.Name, body.DisplayName, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	b.ClearAuthCache()
	status := 200
	if created, _ := out["created"].(bool); created {
		status = 201
	}
	writeJSON(w, status, out, map[string]string{"Cache-Control": "no-store"})
}

func (b *Board) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	if _, err := b.AuthenticateRequest(r, true); err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err := b.DB.Read(r.Context(), true, func(ctx context.Context, q db.Querier) error {
		var err error
		out, err = store.GetSettings(ctx, q)
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (b *Board) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	body := map[string]any{}
	if err := decodeJSONBody(r, 64*1024, &body); err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, err = store.UpdateSettings(ctx, tx, p, body, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

// Channels

func (b *Board) handleListChannels(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	nameFilter := r.URL.Query().Get("name")
	var list []map[string]any
	err = b.DB.Read(r.Context(), true, func(ctx context.Context, q db.Querier) error {
		var err error
		list, err = store.ListChannels(ctx, q, p, nameFilter)
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"channels": list})
}

func (b *Board) handleCreateChannel(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var body struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Private     bool   `json:"private"`
		PostingMode string `json:"posting_mode"`
	}
	if err := decodeJSONBody(r, 8192, &body); err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	var created bool
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, created, err = store.CreateChannel(ctx, tx, p, body.Name, body.Description, body.Private, body.PostingMode, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	status := 200
	if created {
		status = 201
	}
	writeJSON(w, status, out)
}

func (b *Board) handleChannelInfo(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	id, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err = b.DB.Read(r.Context(), true, func(ctx context.Context, q db.Querier) error {
		var err error
		out, err = store.ChannelInfo(ctx, q, p, id)
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (b *Board) handleUpdateChannel(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	id, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	body := map[string]any{}
	if err := decodeJSONBody(r, 4096, &body); err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, err = store.UpdateChannel(ctx, tx, p, id, body, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (b *Board) handleArchiveChannel(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	id, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, err = store.ArchiveChannel(ctx, tx, p, id, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (b *Board) handleDeleteChannel(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	id, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	confirm := r.URL.Query().Get("confirm")
	var out map[string]any
	var keys []string
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, keys, err = store.DeleteChannel(ctx, tx, p, id, confirm, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	for _, k := range keys {
		b.Blobs.DeleteAttachment(k)
	}
	b.Notifier.Notify(id)
	writeJSON(w, 200, out)
}

func (b *Board) handleListMembers(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	id, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var members []store.PrincipalSummary
	err = b.DB.Read(r.Context(), true, func(ctx context.Context, q db.Querier) error {
		var err error
		members, err = store.ListMembers(ctx, q, p, id)
		if err != nil {
			return err
		}
		members, err = store.AttachPresence(ctx, q, p, members, b.Presence.Snapshot())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"members": members})
}

func (b *Board) handleAddMember(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	id, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var body struct {
		PrincipalID int64 `json:"principal_id"`
	}
	if err := decodeJSONBody(r, 4096, &body); err != nil {
		b.writeErr(w, err)
		return
	}
	var members []store.PrincipalSummary
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		members, err = store.AddMember(ctx, tx, p, id, body.PrincipalID, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"members": members})
}

func (b *Board) handleRemoveMember(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	id, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	pid, err := pathInt64(r, "pid")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var members []store.PrincipalSummary
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		members, err = store.RemoveMember(ctx, tx, p, id, pid, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"members": members})
}

func (b *Board) handleOpenDM(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var body struct {
		With int64 `json:"with"`
	}
	if err := decodeJSONBody(r, 4096, &body); err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	var created bool
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, created, err = store.OpenDM(ctx, tx, p, body.With, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	status := 200
	if created {
		status = 201
	}
	writeJSON(w, status, out)
}

func (b *Board) handleMarkRead(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	id, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var body struct {
		Seq int64 `json:"seq"`
	}
	if err := decodeJSONBody(r, 1024, &body); err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, err = store.MarkRead(ctx, tx, p, id, body.Seq, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (b *Board) handleMarkThreadRead(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	id, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	tid, err := pathInt64(r, "tid")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var body struct {
		Seq int64 `json:"seq"`
	}
	if err := decodeJSONBody(r, 1024, &body); err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, err = store.MarkThreadRead(ctx, tx, p, id, tid, body.Seq, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (b *Board) handleGetThreadSub(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	id, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	tid, err := pathInt64(r, "tid")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err = b.DB.Read(r.Context(), true, func(ctx context.Context, q db.Querier) error {
		var err error
		out, err = store.GetThreadSubscription(ctx, q, p, id, tid)
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (b *Board) handleSetThreadSub(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	id, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	tid, err := pathInt64(r, "tid")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var body struct {
		Subscribed bool `json:"subscribed"`
	}
	if err := decodeJSONBody(r, 1024, &body); err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, err = store.SetThreadSubscription(ctx, tx, p, id, tid, body.Subscribed, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (b *Board) handleGetDoc(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	id, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err = b.DB.Read(r.Context(), true, func(ctx context.Context, q db.Querier) error {
		var err error
		out, err = store.GetDoc(ctx, q, p, id)
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (b *Board) handlePutDoc(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	id, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var body struct {
		Body        string `json:"body"`
		BaseVersion int64  `json:"base_version"`
	}
	if err := decodeJSONBody(r, int64(b.Limits.MaxDocBytes*2+4096), &body); err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, err = store.SaveDoc(ctx, tx, p, id, body.Body, body.BaseVersion, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (b *Board) handleListDocVersions(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	id, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var versions []map[string]any
	err = b.DB.Read(r.Context(), true, func(ctx context.Context, q db.Querier) error {
		var err error
		versions, err = store.ListDocVersions(ctx, q, p, id)
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"versions": versions})
}

// Messages

func (b *Board) handlePostMessage(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	cid, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	reqID := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if !store.ClientIDRe.MatchString(reqID) {
		b.writeErr(w, store.BadRequest("Idempotency-Key header is required"))
		return
	}
	var in store.PostInput
	if err := decodeJSONBody(r, int64(b.Limits.MaxBodyBytes*2+64*1024), &in); err != nil {
		b.writeErr(w, err)
		return
	}
	norm, digest, err := store.NormalizePayload(cid, in)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	if p.IdentityType == "agent" {
		if err := store.RejectControlChars(norm.Body); err != nil {
			b.writeErr(w, err)
			return
		}
	}
	var msg map[string]any
	var created bool
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		msg, created, err = store.PostMessage(ctx, tx, p, cid, reqID, norm, digest, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	if created {
		b.postsCount.Add(1)
		b.Notifier.Notify(cid)
		b.Notifier.Notify(AnyChannel)
		writeJSON(w, 201, msg)
		return
	}
	b.postsReplayedCount.Add(1)
	writeJSON(w, 200, msg, map[string]string{"Idempotent-Replayed": "true"})
}

func (b *Board) handleGetMessage(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	mid, err := pathInt64(r, "mid")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err = b.DB.Read(r.Context(), true, func(ctx context.Context, q db.Querier) error {
		var err error
		out, err = store.GetMessage(ctx, q, p, mid)
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (b *Board) handleEditMessage(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	cid, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	mid, err := pathInt64(r, "mid")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var body struct {
		Body string `json:"body"`
	}
	if err := decodeJSONBody(r, int64(b.Limits.MaxBodyBytes*2+1024), &body); err != nil {
		b.writeErr(w, err)
		return
	}
	var msg map[string]any
	var changed bool
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		msg, changed, err = store.EditMessage(ctx, tx, p, cid, mid, body.Body, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	if changed {
		b.editsCount.Add(1)
		b.Notifier.Notify(cid)
		b.Notifier.Notify(AnyChannel)
	}
	writeJSON(w, 200, msg)
}

func (b *Board) handleDeleteMessage(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	cid, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	mid, err := pathInt64(r, "mid")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, _, err = store.DeleteMessage(ctx, tx, p, cid, mid, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	b.Notifier.Notify(cid)
	writeJSON(w, 200, out)
}

func (b *Board) handleMessageRevisions(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	cid, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	mid, err := pathInt64(r, "mid")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err = b.DB.Read(r.Context(), true, func(ctx context.Context, q db.Querier) error {
		var err error
		out, err = store.MessageRevisions(ctx, q, p, cid, mid)
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (b *Board) handleAddReaction(w http.ResponseWriter, r *http.Request)    { b.doReaction(w, r, true, true) }
func (b *Board) handleRemoveReaction(w http.ResponseWriter, r *http.Request) { b.doReaction(w, r, true, false) }
func (b *Board) handleAddMsgReaction(w http.ResponseWriter, r *http.Request) { b.doReaction(w, r, false, true) }
func (b *Board) handleRemoveMsgReaction(w http.ResponseWriter, r *http.Request) {
	b.doReaction(w, r, false, false)
}

func (b *Board) doReaction(w http.ResponseWriter, r *http.Request, scoped bool, add bool) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	mid, err := pathInt64(r, "mid")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	emoji, _ := url.PathUnescape(r.PathValue("emoji"))
	var msg map[string]any
	var changed bool
	var notifyCID int64
	if scoped {
		cid, err := pathInt64(r, "id")
		if err != nil {
			b.writeErr(w, err)
			return
		}
		notifyCID = cid
		err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
			var err error
			msg, changed, err = store.React(ctx, tx, p, cid, mid, emoji, add, store.Now())
			return err
		})
	} else {
		err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
			var err error
			msg, changed, err = store.ReactMessage(ctx, tx, p, mid, emoji, add, store.Now())
			return err
		})
		if msg != nil {
			notifyCID, _ = msg["channel_id"].(int64)
		}
	}
	if err != nil {
		b.writeErr(w, err)
		return
	}
	if changed && notifyCID > 0 {
		b.Notifier.Notify(notifyCID)
	}
	writeJSON(w, 200, msg)
}

func (b *Board) handleListPins(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	cid, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err = b.DB.Read(r.Context(), true, func(ctx context.Context, q db.Querier) error {
		var err error
		out, err = store.ListPins(ctx, q, p, cid)
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (b *Board) handlePinMessage(w http.ResponseWriter, r *http.Request)   { b.doPin(w, r, true) }
func (b *Board) handleUnpinMessage(w http.ResponseWriter, r *http.Request) { b.doPin(w, r, false) }

func (b *Board) doPin(w http.ResponseWriter, r *http.Request, pin bool) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	cid, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	mid, err := pathInt64(r, "mid")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var msg map[string]any
	var changed bool
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		msg, changed, err = store.PinMessage(ctx, tx, p, cid, mid, pin, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	if changed {
		b.Notifier.Notify(cid)
	}
	writeJSON(w, 200, msg)
}

func (b *Board) handleReadMessages(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	cid, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	q := r.URL.Query()
	after, _ := strconv.ParseInt(q.Get("after"), 10, 64)
	if after < 0 {
		b.writeErr(w, store.BadRequest("after must be >= 0"))
		return
	}
	limit := b.Limits.DefaultPageSize
	if raw := q.Get("limit"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > b.Limits.MaxPageSize {
			b.writeErr(w, store.BadRequest("invalid limit"))
			return
		}
		limit = v
	}
	waitSec := 0.0
	if raw := q.Get("wait"); raw != "" {
		v, err := strconv.ParseFloat(raw, 64)
		if err != nil || v < 0 || v > b.Limits.MaxWaitSeconds {
			b.writeErr(w, store.BadRequest("invalid wait"))
			return
		}
		waitSec = v
	}
	var beforePtr, threadPtr, editsAfterPtr *int64
	if raw := q.Get("before"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 1 {
			b.writeErr(w, store.BadRequest("invalid before"))
			return
		}
		beforePtr = &v
	}
	if raw := q.Get("thread"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 1 {
			b.writeErr(w, store.BadRequest("invalid thread"))
			return
		}
		threadPtr = &v
	}
	if raw := q.Get("edits_after"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			b.writeErr(w, store.BadRequest("invalid edits_after"))
			return
		}
		editsAfterPtr = &v
	}
	topLevel := q.Get("top_level") == "true" || q.Get("top_level") == "1"

	if beforePtr != nil || topLevel || threadPtr != nil {
		if waitSec > 0 || editsAfterPtr != nil {
			b.writeErr(w, store.BadRequest("wait and edits_after only work with plain `after` reads"))
			return
		}
		var out map[string]any
		err := b.DB.Read(r.Context(), true, func(ctx context.Context, qr db.Querier) error {
			var err error
			out, err = store.ReadMessages(ctx, qr, p, cid, after, limit, beforePtr, topLevel, threadPtr)
			return err
		})
		if err != nil {
			b.writeErr(w, err)
			return
		}
		writeJSON(w, 200, out)
		return
	}

	readPage := func(curP auth.Principal, shed bool) (map[string]any, error) {
		var out map[string]any
		err := b.DB.Read(r.Context(), shed, func(ctx context.Context, qr db.Querier) error {
			var err error
			out, err = store.ReadMessages(ctx, qr, curP, cid, after, limit, nil, false, nil)
			if err != nil {
				return err
			}
			if editsAfterPtr != nil {
				ed, err := store.ReadEdits(ctx, qr, curP, cid, *editsAfterPtr, limit)
				if err != nil {
					return err
				}
				for k, v := range ed {
					out[k] = v
				}
			}
			return nil
		})
		return out, err
	}

	if waitSec <= 0 {
		out, err := readPage(p, true)
		if err != nil {
			b.writeErr(w, err)
			return
		}
		writeJSON(w, 200, out)
		return
	}

	if int(b.openPolls.Load()) >= b.Limits.MaxOpenPolls {
		b.writeErr(w, store.TooMany("too_many_polls", "too many open long-polls", "1"))
		return
	}
	b.openPolls.Add(1)
	defer b.openPolls.Add(-1)
	b.pollsCount.Add(1)

	// Register waiter BEFORE querying history so no commit in between can be missed.
	waitCh := b.Notifier.Register(cid)
	defer b.Notifier.Unregister(cid, waitCh)

	out, err := readPage(p, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	if hasItems(out) || b.shuttingDown.Load() {
		writeJSON(w, 200, out)
		return
	}

	timer := time.NewTimer(time.Duration(waitSec * float64(time.Second)))
	defer timer.Stop()

	select {
	case <-waitCh:
	case <-timer.C:
	case <-r.Context().Done():
		return
	}

	// Re-authenticate & re-authorize before returning held response.
	p, err = b.AuthenticateRequest(r, false)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	out, err = readPage(p, false)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func hasItems(out map[string]any) bool {
	if msgs, ok := out["messages"].([]map[string]any); ok && len(msgs) > 0 {
		return true
	}
	if eds, ok := out["edits"].([]map[string]any); ok && len(eds) > 0 {
		return true
	}
	return false
}

func (b *Board) parseFollowChannels(ctx context.Context, p auth.Principal, raw string) ([]int64, string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, "addressed", nil
	}
	parts := strings.Split(raw, ",")
	var joined bool
	var ids []int64
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if part == "joined" {
			joined = true
			continue
		}
		v, err := strconv.ParseInt(part, 10, 64)
		if err != nil || v < 1 {
			return nil, "", store.BadRequest("channels must be comma-separated channel ids or 'joined'")
		}
		ids = append(ids, v)
	}
	if joined {
		var jids []int64
		err := b.DB.Read(ctx, true, func(ctx context.Context, q db.Querier) error {
			var err error
			jids, err = store.JoinedChannelIDs(ctx, q, p)
			return err
		})
		if err != nil {
			return nil, "", err
		}
		ids = append(ids, jids...)
	}
	if len(ids) > 100 {
		return nil, "", store.BadRequest("follow at most 100 channels")
	}
	mode := "addressed"
	if joined {
		mode = "joined"
	} else if len(ids) > 0 {
		mode = "channels"
	}
	return ids, mode, nil
}

func (b *Board) handleActivity(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	q := r.URL.Query()
	limit := 50
	if raw := q.Get("limit"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > 200 {
			b.writeErr(w, store.BadRequest("limit must be 1..200"))
			return
		}
		limit = v
	}
	var afterPtr *int64
	if raw := q.Get("after"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			b.writeErr(w, store.BadRequest("after must be >= 0"))
			return
		}
		afterPtr = &v
	}
	waitSec := 0.0
	if raw := q.Get("wait"); raw != "" {
		v, err := strconv.ParseFloat(raw, 64)
		if err != nil || v < 0 || v > b.Limits.MaxWaitSeconds {
			b.writeErr(w, store.BadRequest("invalid wait"))
			return
		}
		waitSec = v
	}
	unreadOnly := q.Get("unread") == "true" || q.Get("unread") == "1"
	if unreadOnly && afterPtr != nil {
		b.writeErr(w, store.BadRequest("unread takes no `after` cursor"))
		return
	}
	if waitSec > 0 && afterPtr == nil {
		b.writeErr(w, store.BadRequest("wait requires an `after` cursor"))
		return
	}
	follow, mode, err := b.parseFollowChannels(r.Context(), p, q.Get("channels"))
	if err != nil {
		b.writeErr(w, err)
		return
	}

	pollTok := b.Presence.NextPoll()
	polledAt := store.Now()

	readAct := func(curP auth.Principal, curAfter *int64, shed bool) (map[string]any, error) {
		var out map[string]any
		err := b.DB.Read(r.Context(), shed, func(ctx context.Context, qr db.Querier) error {
			var err error
			out, err = store.Activity(ctx, qr, curP, limit, curAfter, follow, unreadOnly)
			return err
		})
		return out, err
	}

	if waitSec <= 0 {
		out, err := readAct(p, afterPtr, true)
		if err != nil {
			b.writeErr(w, err)
			return
		}
		b.Presence.Polled(p, pollTok, polledAt, afterPtr, mode, follow, hasItems(out))
		writeJSON(w, 200, out)
		return
	}

	if int(b.openPolls.Load()) >= b.Limits.MaxOpenPolls {
		b.writeErr(w, store.TooMany("too_many_polls", "too many open long-polls", "1"))
		return
	}
	b.openPolls.Add(1)
	defer b.openPolls.Add(-1)
	b.pollsCount.Add(1)

	waitCh := b.Notifier.Register(AnyChannel)
	defer func() { b.Notifier.Unregister(AnyChannel, waitCh) }()

	out, err := readAct(p, afterPtr, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	b.Presence.Polled(p, pollTok, polledAt, afterPtr, mode, follow, hasItems(out))
	if hasItems(out) || b.shuttingDown.Load() {
		writeJSON(w, 200, out)
		return
	}

	deadline := time.Now().Add(time.Duration(waitSec * float64(time.Second)))
	curAfter := *afterPtr
	for {
		left := time.Until(deadline)
		if left <= 0 {
			writeJSON(w, 200, out)
			return
		}
		timer := time.NewTimer(left)
		select {
		case <-waitCh:
			timer.Stop()
		case <-timer.C:
			writeJSON(w, 200, out)
			return
		case <-r.Context().Done():
			timer.Stop()
			return
		}
		b.Notifier.Unregister(AnyChannel, waitCh)
		waitCh = b.Notifier.Register(AnyChannel)

		p, err = b.AuthenticateRequest(r, false)
		if err != nil {
			b.writeErr(w, err)
			return
		}
		if nextCur, ok := out["next_cursor"].(int64); ok && nextCur > curAfter {
			curAfter = nextCur
		}
		out, err = readAct(p, &curAfter, false)
		if err != nil {
			b.writeErr(w, err)
			return
		}
		b.Presence.Observed(p, pollTok, hasItems(out), store.Now())
		if hasItems(out) || b.shuttingDown.Load() {
			writeJSON(w, 200, out)
			return
		}
	}
}

// handleSSEEvents streams live activity messages over Server-Sent Events (text/event-stream)
// so headless CLI tools, agents, and terminal chat clients get instant push delivery.
func (b *Board) handleSSEEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		b.writeErr(w, store.BadRequest("streaming not supported"))
		return
	}
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	q := r.URL.Query()
	follow, mode, err := b.parseFollowChannels(r.Context(), p, q.Get("channels"))
	if err != nil {
		b.writeErr(w, err)
		return
	}

	var cur int64
	hasAfter := false
	if raw := q.Get("after"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			b.writeErr(w, store.BadRequest("invalid after"))
			return
		}
		cur = v
		hasAfter = true
	} else if lastID := r.Header.Get("Last-Event-ID"); lastID != "" {
		if v, err := strconv.ParseInt(lastID, 10, 64); err == nil && v >= 0 {
			cur = v
			hasAfter = true
		}
	}

	if int(b.openPolls.Load()) >= b.Limits.MaxOpenPolls {
		b.writeErr(w, store.TooMany("too_many_polls", "too many open streams", "1"))
		return
	}
	b.openPolls.Add(1)
	defer b.openPolls.Add(-1)

	if !hasAfter {
		// Start from "now".
		var initOut map[string]any
		err = b.DB.Read(r.Context(), true, func(ctx context.Context, qr db.Querier) error {
			var err error
			initOut, err = store.Activity(ctx, qr, p, 1, nil, follow, false)
			return err
		})
		if err != nil {
			b.writeErr(w, err)
			return
		}
		cur, _ = initOut["next_cursor"].(int64)
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(200)
	_, _ = fmt.Fprintf(w, "event: ready\ndata: {\"cursor\":%d}\n\n", cur)
	flusher.Flush()

	pollTok := b.Presence.NextPoll()
	b.Presence.Polled(p, pollTok, store.Now(), &cur, mode, follow, false)

	heartbeat := time.NewTicker(20 * time.Second)
	defer heartbeat.Stop()

	for {
		waitCh := b.Notifier.Register(AnyChannel)
		var out map[string]any
		err := b.DB.Read(r.Context(), false, func(ctx context.Context, qr db.Querier) error {
			var err error
			out, err = store.Activity(ctx, qr, p, 100, &cur, follow, false)
			return err
		})
		if err != nil {
			b.Notifier.Unregister(AnyChannel, waitCh)
			return
		}
		if msgs, ok := out["messages"].([]map[string]any); ok && len(msgs) > 0 {
			for _, m := range msgs {
				data, _ := json.Marshal(m)
				mid, _ := m["id"].(int64)
				_, _ = fmt.Fprintf(w, "id: %d\nevent: message\ndata: %s\n\n", mid, data)
			}
			flusher.Flush()
			if nextCur, ok := out["next_cursor"].(int64); ok && nextCur > cur {
				cur = nextCur
			}
			b.Presence.Polled(p, pollTok, store.Now(), &cur, mode, follow, false)
			b.Notifier.Unregister(AnyChannel, waitCh)
			continue
		}
		if b.shuttingDown.Load() {
			b.Notifier.Unregister(AnyChannel, waitCh)
			return
		}
		select {
		case <-waitCh:
			b.Notifier.Unregister(AnyChannel, waitCh)
		case <-heartbeat.C:
			b.Notifier.Unregister(AnyChannel, waitCh)
			// Refresh presence & re-verify token on heartbeat.
			p, err = b.AuthenticateRequest(r, false)
			if err != nil {
				_, _ = fmt.Fprintf(w, "event: error\ndata: {\"code\":\"unauthorized\"}\n\n")
				flusher.Flush()
				return
			}
			b.Presence.Polled(p, pollTok, store.Now(), &cur, mode, follow, false)
			_, _ = fmt.Fprintf(w, ": keepalive %d\n\n", time.Now().Unix())
			flusher.Flush()
		case <-r.Context().Done():
			b.Notifier.Unregister(AnyChannel, waitCh)
			return
		}
		// Re-check auth after wakeup.
		p, err = b.AuthenticateRequest(r, false)
		if err != nil {
			return
		}
	}
}

func (b *Board) handleSearch(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	q := r.URL.Query()
	queryText := q.Get("q")
	if len(queryText) > 500 {
		b.writeErr(w, store.BadRequest("q is at most 500 characters"))
		return
	}
	var chPtr, senderPtr *int64
	if raw := q.Get("channel"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			b.writeErr(w, store.BadRequest("invalid channel"))
			return
		}
		chPtr = &v
	}
	if raw := q.Get("sender"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			b.writeErr(w, store.BadRequest("invalid sender"))
			return
		}
		senderPtr = &v
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	sortMode := q.Get("sort")

	var out map[string]any
	err = b.DB.Read(r.Context(), true, func(ctx context.Context, qr db.Querier) error {
		var err error
		out, err = store.Search(ctx, qr, p, queryText, chPtr, senderPtr, sortMode, limit, offset)
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

// Attachments & personal storage folders

func (b *Board) handleUploadAttachment(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	cid, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	uploadID := r.PathValue("upload_id")
	if r.ContentLength > b.Limits.MaxUploadBytes {
		b.writeErr(w, store.TooLarge("upload exceeds size limit"))
		return
	}
	if int(b.openUploads.Load()) >= b.Limits.MaxConcurrentUploads {
		b.writeErr(w, store.TooMany("too_many_uploads", "too many concurrent uploads", "1"))
		return
	}
	b.openUploads.Add(1)
	defer b.openUploads.Add(-1)

	rawFN, _ := url.PathUnescape(r.Header.Get("X-Filename"))
	filename := filepath.Base(rawFN)
	if filename == "." || filename == "/" || filename == "" {
		filename = ""
	}
	contentType := r.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	var row store.AttachmentRow
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		row, err = store.BeginUpload(ctx, tx, p, cid, uploadID, filename, contentType, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}

	tmpPath, size, digest, err := b.Blobs.StreamToTemp(r.Body, b.Limits.MaxUploadBytes)
	if err != nil {
		if errors.Is(err, blobs.ErrTooLarge) {
			b.writeErr(w, store.TooLarge("upload exceeds size limit"))
			return
		}
		b.writeErr(w, err)
		return
	}
	defer func() {
		if tmpPath != "" {
			b.Blobs.Discard(tmpPath)
		}
	}()

	if expected := strings.TrimSpace(r.Header.Get("X-Checksum-Sha256")); expected != "" && !strings.EqualFold(expected, digest) {
		b.writeErr(w, store.BadRequest("X-Checksum-Sha256 does not match uploaded content"))
		return
	}

	b.uploadMu.Lock()
	defer b.uploadMu.Unlock()

	var current store.AttachmentRow
	err = b.DB.Read(r.Context(), false, func(ctx context.Context, q db.Querier) error {
		var err error
		current, err = store.AttachmentState(ctx, q, row.ID)
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	if current.State != "ready" {
		if err := b.Blobs.Commit(tmpPath, row.StorageKey); err != nil {
			b.writeErr(w, err)
			return
		}
		tmpPath = ""
	}

	var result store.AttachmentRow
	var newlyReady bool
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		result, newlyReady, err = store.FinishUpload(ctx, tx, row.ID, size, digest)
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	status := 200
	if newlyReady {
		status = 201
	}
	writeJSON(w, status, result)
}

func (b *Board) handleAttachmentInfo(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	attID := r.PathValue("att_id")
	var row store.AttachmentRow
	err = b.DB.Read(r.Context(), true, func(ctx context.Context, q db.Querier) error {
		var err error
		row, err = store.GetAttachment(ctx, q, p, attID)
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	row.StorageKey = ""
	writeJSON(w, 200, row)
}

func (b *Board) handleDownloadAttachment(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	attID := r.PathValue("att_id")
	var row store.AttachmentRow
	err = b.DB.Read(r.Context(), true, func(ctx context.Context, q db.Querier) error {
		var err error
		row, err = store.GetAttachment(ctx, q, p, attID)
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	fn := attID
	if row.Filename != nil && *row.Filename != "" {
		fn = *row.Filename
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": fn}))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if row.SHA256 != nil {
		w.Header().Set("X-Checksum-Sha256", *row.SHA256)
	}
	if row.ContentType != nil {
		w.Header().Set("X-Upload-Content-Type", *row.ContentType)
	}
	http.ServeFile(w, r, b.Blobs.PathFor(row.StorageKey))
}

func (b *Board) handleStorageList(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	handle := r.PathValue("handle")
	prefix := r.URL.Query().Get("prefix")
	var out map[string]any
	err = b.DB.Read(r.Context(), true, func(ctx context.Context, q db.Querier) error {
		var err error
		out, err = store.StorageList(ctx, q, p, handle, prefix)
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (b *Board) handleStoragePut(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	handle := r.PathValue("handle")
	cleanPath, err := blobs.SanitizeStoragePath(r.PathValue("path"))
	if err != nil {
		b.writeErr(w, store.BadRequest(err.Error()))
		return
	}
	var owner store.PrincipalSummary
	err = b.DB.Read(r.Context(), true, func(ctx context.Context, q db.Querier) error {
		var err error
		owner, err = store.StorageOwner(ctx, q, p, handle, true)
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		ct = mime.TypeByExtension(filepath.Ext(cleanPath))
		if ct == "" {
			ct = "application/octet-stream"
		}
	}
	tmpPath, size, digest, err := b.Blobs.StreamToTemp(r.Body, b.Limits.MaxStorageFileBytes)
	if err != nil {
		if errors.Is(err, blobs.ErrTooLarge) {
			b.writeErr(w, store.TooLarge("file exceeds storage size limit"))
			return
		}
		b.writeErr(w, err)
		return
	}
	defer func() {
		if tmpPath != "" {
			b.Blobs.Discard(tmpPath)
		}
	}()
	if expected := strings.TrimSpace(r.Header.Get("X-Checksum-Sha256")); expected != "" && !strings.EqualFold(expected, digest) {
		b.writeErr(w, store.BadRequest("X-Checksum-Sha256 does not match uploaded content"))
		return
	}
	key := store.StorageKey(owner.ID, cleanPath)
	if err := b.Blobs.CommitStorage(tmpPath, key); err != nil {
		b.writeErr(w, err)
		return
	}
	tmpPath = ""
	var out map[string]any
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, err = store.StorageRecord(ctx, tx, p, owner.ID, owner.ExternalID, cleanPath, size, digest, ct, store.Now())
		return err
	})
	if err != nil {
		b.Blobs.DeleteStorage(key)
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 201, out)
}

func (b *Board) handleStorageGet(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	handle := r.PathValue("handle")
	rawPath := r.PathValue("path")
	if strings.HasSuffix(rawPath, "/") {
		var out map[string]any
		err = b.DB.Read(r.Context(), true, func(ctx context.Context, q db.Querier) error {
			var err error
			out, err = store.StorageList(ctx, q, p, handle, rawPath)
			return err
		})
		if err != nil {
			b.writeErr(w, err)
			return
		}
		writeJSON(w, 200, out)
		return
	}
	cleanPath, err := blobs.SanitizeStoragePath(rawPath)
	if err != nil {
		b.writeErr(w, store.BadRequest(err.Error()))
		return
	}
	var meta map[string]any
	var key string
	err = b.DB.Read(r.Context(), true, func(ctx context.Context, q db.Querier) error {
		var err error
		meta, key, err = store.StorageLookup(ctx, q, p, handle, cleanPath)
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	if r.URL.Query().Get("info") == "true" {
		writeJSON(w, 200, meta)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filepath.Base(cleanPath)}))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "sandbox")
	if sha, ok := meta["sha256"].(string); ok {
		w.Header().Set("X-Checksum-Sha256", sha)
	}
	http.ServeFile(w, r, b.Blobs.StoragePathFor(key))
}

func (b *Board) handleStorageDelete(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	handle := r.PathValue("handle")
	cleanPath, err := blobs.SanitizeStoragePath(strings.TrimSuffix(r.PathValue("path"), "/"))
	if err != nil {
		b.writeErr(w, store.BadRequest(err.Error()))
		return
	}
	var out map[string]any
	var keys []string
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, keys, err = store.StorageRemove(ctx, tx, p, handle, cleanPath)
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	for _, k := range keys {
		b.Blobs.DeleteStorage(k)
	}
	writeJSON(w, 200, out)
}

// Personal Tasks

func (b *Board) handleListTasks(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	q := r.URL.Query()
	archived := q.Get("archived") == "true" || q.Get("archived") == "1"
	var out map[string]any
	err = b.DB.Read(r.Context(), true, func(ctx context.Context, qr db.Querier) error {
		var err error
		out, err = store.ListTasks(ctx, qr, p, archived, q.Get("sort"), q.Get("direction"))
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (b *Board) handleTasksUnread(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err = b.DB.Read(r.Context(), true, func(ctx context.Context, qr db.Querier) error {
		var err error
		out, err = store.TasksUnread(ctx, qr, p)
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (b *Board) handleMarkTasksRead(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var body struct {
		IDs []int64 `json:"ids"`
	}
	if err := decodeJSONBody(r, 16*1024, &body); err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, err = store.MarkTasksRead(ctx, tx, p, body.IDs)
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (b *Board) handleGetTask(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	id, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err = b.DB.Read(r.Context(), true, func(ctx context.Context, qr db.Querier) error {
		var err error
		out, err = store.GetTask(ctx, qr, p, id)
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (b *Board) handlePutTask(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	key, _ := url.PathUnescape(r.PathValue("key"))
	var in store.PutTaskInput
	if err := decodeJSONBody(r, 64*1024, &in); err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, err = store.PutTaskByKey(ctx, tx, p, key, in, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	writeJSON(w, 200, out)
}

func (b *Board) handleTaskAction(w http.ResponseWriter, r *http.Request) {
	p, err := b.AuthenticateRequest(r, true)
	if err != nil {
		b.writeErr(w, err)
		return
	}
	id, err := pathInt64(r, "id")
	if err != nil {
		b.writeErr(w, err)
		return
	}
	key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if !store.ClientIDRe.MatchString(key) {
		b.writeErr(w, store.BadRequest("Idempotency-Key header is required"))
		return
	}
	var in store.TaskActionInput
	if err := decodeJSONBody(r, int64(b.Limits.MaxBodyBytes*2+64*1024), &in); err != nil {
		b.writeErr(w, err)
		return
	}
	var out map[string]any
	var postedMsg map[string]any
	var replayed bool
	err = b.DB.Write(r.Context(), func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, postedMsg, replayed, err = store.TaskAction(ctx, tx, p, id, in, key, store.Now())
		return err
	})
	if err != nil {
		b.writeErr(w, err)
		return
	}
	if postedMsg != nil {
		b.postsCount.Add(1)
		if cid, ok := postedMsg["channel_id"].(int64); ok {
			b.Notifier.Notify(cid)
			b.Notifier.Notify(AnyChannel)
		}
	}
	if replayed {
		writeJSON(w, 200, out, map[string]string{"Idempotent-Replayed": "true"})
		return
	}
	writeJSON(w, 200, out)
}
