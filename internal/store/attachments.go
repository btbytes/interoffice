package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strings"

	"interoffice/internal/auth"
	"interoffice/internal/config"
	"interoffice/internal/db"
)

type AttachmentRow struct {
	ID          string  `json:"id"`
	ChannelID   int64   `json:"channel_id"`
	UploaderID  int64   `json:"uploader_id"`
	UploadID    string  `json:"upload_id"`
	StorageKey  string  `json:"storage_key,omitempty"`
	Filename    *string `json:"filename"`
	ContentType *string `json:"content_type"`
	Size        *int64  `json:"size"`
	SHA256      *string `json:"sha256"`
	State       string  `json:"state"`
	Published   bool    `json:"published"`
	CreatedAt   float64 `json:"created_at"`
}

func BeginUpload(ctx context.Context, tx *sql.Tx, p auth.Principal, channelID int64, uploadID, filename, contentType string, now float64) (AttachmentRow, error) {
	if _, err := requireWritableChannel(ctx, tx, p, channelID); err != nil {
		return AttachmentRow{}, err
	}
	if !ClientIDRe.MatchString(uploadID) {
		return AttachmentRow{}, BadRequest("invalid upload_id")
	}

	var existing AttachmentRow
	var fn, ct, sha sql.NullString
	var sz sql.NullInt64
	var pub int
	err := tx.QueryRowContext(ctx, `
		SELECT id, channel_id, uploader_id, upload_id, storage_key, filename, content_type, size, sha256, state, published, created_at
		FROM attachments WHERE uploader_id = ? AND upload_id = ?`, p.ID, uploadID).Scan(
		&existing.ID, &existing.ChannelID, &existing.UploaderID, &existing.UploadID, &existing.StorageKey,
		&fn, &ct, &sz, &sha, &existing.State, &pub, &existing.CreatedAt)
	if err == nil {
		if existing.ChannelID != channelID {
			return AttachmentRow{}, Conflict("upload_conflict", "upload_id was already used in another channel")
		}
		existing.Filename = nullStrPtr(fn)
		existing.ContentType = nullStrPtr(ct)
		existing.Size = nullInt64Ptr(sz)
		existing.SHA256 = nullStrPtr(sha)
		existing.Published = pub != 0
		return existing, nil
	}
	if err != sql.ErrNoRows {
		return AttachmentRow{}, err
	}

	buf := make([]byte, 12)
	_, _ = rand.Read(buf)
	hexID := hex.EncodeToString(buf)
	attID := "att_" + hexID
	storageKey := hexID[:2] + "/" + attID

	_, err = tx.ExecContext(ctx, `
		INSERT INTO attachments (id, channel_id, uploader_id, upload_id, storage_key, filename, content_type, state, published, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', 0, ?)`,
		attID, channelID, p.ID, uploadID, storageKey, nullableStr(filename), nullableStr(contentType), now)
	if err != nil {
		return AttachmentRow{}, err
	}
	return AttachmentRow{
		ID:          attID,
		ChannelID:   channelID,
		UploaderID:  p.ID,
		UploadID:    uploadID,
		StorageKey:  storageKey,
		Filename:    nullableStr(filename),
		ContentType: nullableStr(contentType),
		State:       "pending",
		CreatedAt:   now,
	}, nil
}

func AttachmentState(ctx context.Context, q db.Querier, attID string) (AttachmentRow, error) {
	var row AttachmentRow
	var fn, ct, sha sql.NullString
	var sz sql.NullInt64
	var pub int
	err := q.QueryRowContext(ctx, `
		SELECT id, channel_id, uploader_id, upload_id, storage_key, filename, content_type, size, sha256, state, published, created_at
		FROM attachments WHERE id = ?`, attID).Scan(
		&row.ID, &row.ChannelID, &row.UploaderID, &row.UploadID, &row.StorageKey,
		&fn, &ct, &sz, &sha, &row.State, &pub, &row.CreatedAt)
	if err == sql.ErrNoRows {
		return row, NotFound("no such attachment")
	}
	row.Filename = nullStrPtr(fn)
	row.ContentType = nullStrPtr(ct)
	row.Size = nullInt64Ptr(sz)
	row.SHA256 = nullStrPtr(sha)
	row.Published = pub != 0
	return row, err
}

func FinishUpload(ctx context.Context, tx *sql.Tx, attID string, size int64, sha256Hex string) (AttachmentRow, bool, error) {
	row, err := AttachmentState(ctx, tx, attID)
	if err != nil {
		return AttachmentRow{}, false, err
	}
	if row.State == "ready" {
		if row.SHA256 == nil || *row.SHA256 != sha256Hex || row.Size == nil || *row.Size != size {
			return AttachmentRow{}, false, Conflict("upload_conflict", "upload_id already finalized with different content")
		}
		row.StorageKey = ""
		return row, false, nil
	}
	_, err = tx.ExecContext(ctx, `UPDATE attachments SET size = ?, sha256 = ?, state = 'ready' WHERE id = ?`, size, sha256Hex, attID)
	if err != nil {
		return AttachmentRow{}, false, err
	}
	row.Size = &size
	row.SHA256 = &sha256Hex
	row.State = "ready"
	row.StorageKey = ""
	return row, true, nil
}

func GetAttachment(ctx context.Context, q db.Querier, p auth.Principal, attID string) (AttachmentRow, error) {
	row, err := AttachmentState(ctx, q, attID)
	if err != nil {
		return AttachmentRow{}, err
	}
	if row.State != "ready" {
		return AttachmentRow{}, NotFound("attachment not ready")
	}
	if !row.Published {
		if !p.IsAdmin() && p.ID != row.UploaderID {
			return AttachmentRow{}, NotFound("no such attachment")
		}
		return row, nil
	}
	if !CanReadChannel(ctx, q, p, row.ChannelID) {
		return AttachmentRow{}, NotFound("no such attachment")
	}
	return row, nil
}

// Personal storage folders (stored locally under <data-dir>/blobs/storage/<owner_id>/<path>).

func StorageKey(ownerID int64, path string) string {
	return fmt.Sprintf("%d/%s", ownerID, path)
}

func StorageOwner(ctx context.Context, q db.Querier, actor auth.Principal, handle string, write bool) (PrincipalSummary, error) {
	var id int64
	err := q.QueryRowContext(ctx, `SELECT id FROM principals WHERE lower(external_id) = lower(?)`, handle).Scan(&id)
	if err == sql.ErrNoRows {
		return PrincipalSummary{}, NotFound("no such user")
	}
	if err != nil {
		return PrincipalSummary{}, err
	}
	pm, err := loadPrincipalMap(ctx, q, []int64{id})
	if err != nil {
		return PrincipalSummary{}, err
	}
	owner := pm[id]
	if write {
		isSelf := actor.ID == owner.ID
		isOwner := owner.OwnerID != nil && *owner.OwnerID == actor.ID
		if !actor.IsAdmin() && !isSelf && !isOwner {
			return PrincipalSummary{}, Forbidden("not allowed to write to this storage folder")
		}
	}
	return owner, nil
}

func StorageCheckQuota(ctx context.Context, q db.Querier, ownerID int64, path string, newSize int64) error {
	if newSize > config.DefaultLimits.MaxStorageFileBytes {
		return TooLarge("file exceeds maximum storage file size")
	}
	var used int64
	_ = q.QueryRowContext(ctx, `SELECT COALESCE(SUM(size), 0) FROM storage_files WHERE owner_id = ? AND path != ?`, ownerID, path).Scan(&used)
	if used+newSize > config.DefaultLimits.MaxStorageBytes {
		return TooLarge("storage quota exceeded")
	}
	return nil
}

func StorageRecord(ctx context.Context, tx *sql.Tx, actor auth.Principal, ownerID int64, handle, path string, size int64, sha256Hex, contentType string, now float64) (map[string]any, error) {
	if err := StorageCheckQuota(ctx, tx, ownerID, path, size); err != nil {
		return nil, err
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO storage_files (owner_id, path, size, sha256, content_type, updated_at, updated_by)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(owner_id, path) DO UPDATE SET
			size = excluded.size,
			sha256 = excluded.sha256,
			content_type = excluded.content_type,
			updated_at = excluded.updated_at,
			updated_by = excluded.updated_by`,
		ownerID, path, size, sha256Hex, nullableStr(contentType), now, actor.ID)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"path":         path,
		"size":         size,
		"sha256":       sha256Hex,
		"content_type": contentType,
		"updated_at":   now,
		"url":          fmt.Sprintf("/v1/storage/%s/%s", handle, path),
	}, nil
}

func StorageList(ctx context.Context, q db.Querier, actor auth.Principal, handle, prefix string) (map[string]any, error) {
	owner, err := StorageOwner(ctx, q, actor, handle, false)
	if err != nil {
		return nil, err
	}
	prefix = strings.TrimPrefix(prefix, "/")
	rows, err := q.QueryContext(ctx, `
		SELECT path, size, sha256, content_type, updated_at
		FROM storage_files
		WHERE owner_id = ? AND path LIKE ?
		ORDER BY path ASC`, owner.ID, prefix+"%")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	files := make([]map[string]any, 0)
	var used int64
	for rows.Next() {
		var p, sha string
		var sz int64
		var ct sql.NullString
		var at float64
		if err := rows.Scan(&p, &sz, &sha, &ct, &at); err != nil {
			return nil, err
		}
		used += sz
		files = append(files, map[string]any{
			"path":         p,
			"size":         sz,
			"sha256":       sha,
			"content_type": nullStrPtr(ct),
			"updated_at":   at,
			"url":          fmt.Sprintf("/v1/storage/%s/%s", owner.ExternalID, p),
		})
	}
	return map[string]any{
		"handle":      owner.ExternalID,
		"files":       files,
		"used_bytes":  used,
		"quota_bytes": config.DefaultLimits.MaxStorageBytes,
	}, rows.Err()
}

func StorageLookup(ctx context.Context, q db.Querier, actor auth.Principal, handle, path string) (map[string]any, string, error) {
	owner, err := StorageOwner(ctx, q, actor, handle, false)
	if err != nil {
		return nil, "", err
	}
	var sz int64
	var sha string
	var ct sql.NullString
	var at float64
	err = q.QueryRowContext(ctx, `
		SELECT size, sha256, content_type, updated_at FROM storage_files WHERE owner_id = ? AND path = ?`,
		owner.ID, path).Scan(&sz, &sha, &ct, &at)
	if err == sql.ErrNoRows {
		return nil, "", NotFound("no such file")
	}
	if err != nil {
		return nil, "", err
	}
	return map[string]any{
		"path":         path,
		"size":         sz,
		"sha256":       sha,
		"content_type": nullStrPtr(ct),
		"updated_at":   at,
	}, StorageKey(owner.ID, path), nil
}

func StorageRemove(ctx context.Context, tx *sql.Tx, actor auth.Principal, handle, path string) (map[string]any, []string, error) {
	owner, err := StorageOwner(ctx, tx, actor, handle, true)
	if err != nil {
		return nil, nil, err
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT path FROM storage_files WHERE owner_id = ? AND (path = ? OR path LIKE ?)`,
		owner.ID, path, path+"/%")
	if err != nil {
		return nil, nil, err
	}
	var paths []string
	var keys []string
	for rows.Next() {
		var p string
		if rows.Scan(&p) == nil {
			paths = append(paths, p)
			keys = append(keys, StorageKey(owner.ID, p))
		}
	}
	rows.Close()
	if len(paths) == 0 {
		return nil, nil, NotFound("no such file or folder")
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM storage_files WHERE owner_id = ? AND (path = ? OR path LIKE ?)`,
		owner.ID, path, path+"/%")
	if err != nil {
		return nil, nil, err
	}
	return map[string]any{"deleted": len(paths), "paths": paths}, keys, nil
}
