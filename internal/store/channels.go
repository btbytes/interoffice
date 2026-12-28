package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"interoffice/internal/auth"
	"interoffice/internal/config"
	"interoffice/internal/db"
)

type ChannelRow struct {
	ID          int64
	Name        string
	Description sql.NullString
	Kind        string // public | private | dm
	PostingMode string // normal | human_only | admin_only | agent_only
	CreatedBy   int64
	CreatedAt   float64
	Archived    bool
	NextSeq     int64
	EditRev     int64
	DocVersion  int64
}

func loadChannel(ctx context.Context, q db.Querier, channelID int64) (ChannelRow, error) {
	var c ChannelRow
	var arch int
	err := q.QueryRowContext(ctx, `
		SELECT id, name, description, kind, posting_mode, created_by, created_at, archived, next_seq, edit_rev, doc_version
		FROM channels WHERE id = ?`, channelID).Scan(
		&c.ID, &c.Name, &c.Description, &c.Kind, &c.PostingMode,
		&c.CreatedBy, &c.CreatedAt, &arch, &c.NextSeq, &c.EditRev, &c.DocVersion)
	if err == sql.ErrNoRows {
		return c, NotFound("no such channel")
	}
	c.Archived = arch != 0
	return c, err
}

func isChannelMember(ctx context.Context, q db.Querier, channelID, principalID int64) bool {
	var n int
	if err := q.QueryRowContext(ctx,
		`SELECT COUNT(1) FROM channel_members WHERE channel_id = ? AND principal_id = ?`,
		channelID, principalID).Scan(&n); err == nil && n > 0 {
		return true
	}
	if err := q.QueryRowContext(ctx,
		`SELECT COUNT(1) FROM dm_agents WHERE channel_id = ? AND agent_id = ?`,
		channelID, principalID).Scan(&n); err == nil && n > 0 {
		return true
	}
	return false
}

func CanReadChannel(ctx context.Context, q db.Querier, p auth.Principal, channelID int64) bool {
	c, err := loadChannel(ctx, q, channelID)
	if err != nil {
		return false
	}
	return canReadChannelRow(ctx, q, p, c)
}

func canReadChannelRow(ctx context.Context, q db.Querier, p auth.Principal, c ChannelRow) bool {
	if p.SeesEverything() {
		return true
	}
	switch c.Kind {
	case "public":
		if p.Role == "guest" {
			return isChannelMember(ctx, q, c.ID, p.ID)
		}
		return true
	case "private":
		return isChannelMember(ctx, q, c.ID, p.ID)
	case "dm":
		if isChannelMember(ctx, q, c.ID, p.ID) {
			return true
		}
		// Humans can see DMs involving agents they own.
		if p.IsHuman() {
			var n int
			err := q.QueryRowContext(ctx, `
				SELECT COUNT(1) FROM channel_members cm
				JOIN principals pr ON pr.id = cm.principal_id
				WHERE cm.channel_id = ? AND pr.owner_id = ?`, c.ID, p.ID).Scan(&n)
			return err == nil && n > 0
		}
		return false
	default:
		return false
	}
}

func requireReadableChannel(ctx context.Context, q db.Querier, p auth.Principal, channelID int64) (ChannelRow, error) {
	c, err := loadChannel(ctx, q, channelID)
	if err != nil {
		return c, err
	}
	if !canReadChannelRow(ctx, q, p, c) {
		return c, NotFound("no such channel")
	}
	return c, nil
}

func requireWritableChannel(ctx context.Context, q db.Querier, p auth.Principal, channelID int64) (ChannelRow, error) {
	c, err := requireReadableChannel(ctx, q, p, channelID)
	if err != nil {
		return c, err
	}
	if c.Archived {
		return c, Conflict("channel_archived", "channel is archived")
	}
	if !p.MayPost() {
		return c, Forbidden("read-only account cannot post")
	}
	if c.Kind == "dm" && !isChannelMember(ctx, q, c.ID, p.ID) {
		return c, Forbidden("only participants can post in this DM")
	}
	if c.Kind == "public" {
		switch c.PostingMode {
		case "human_only":
			if !p.IsHuman() {
				return c, Forbidden("this channel is human_only")
			}
		case "admin_only":
			if !p.IsAdmin() {
				return c, Forbidden("this channel is admin_only")
			}
		case "agent_only":
			if p.IdentityType != "agent" {
				return c, Forbidden("this channel is agent_only")
			}
		}
	}
	return c, nil
}

func VisibleChannelIDs(ctx context.Context, q db.Querier, p auth.Principal) ([]int64, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT id, name, description, kind, posting_mode, created_by, created_at, archived, next_seq, edit_rev, doc_version
		FROM channels ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var c ChannelRow
		var arch int
		if err := rows.Scan(&c.ID, &c.Name, &c.Description, &c.Kind, &c.PostingMode,
			&c.CreatedBy, &c.CreatedAt, &arch, &c.NextSeq, &c.EditRev, &c.DocVersion); err != nil {
			return nil, err
		}
		c.Archived = arch != 0
		if canReadChannelRow(ctx, q, p, c) {
			ids = append(ids, c.ID)
		}
	}
	return ids, rows.Err()
}

func JoinedChannelIDs(ctx context.Context, q db.Querier, p auth.Principal) ([]int64, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT c.id FROM channels c
		JOIN channel_members cm ON cm.channel_id = c.id
		WHERE cm.principal_id = ? AND c.kind != 'dm'
		ORDER BY c.id ASC`, p.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func formatChannel(ctx context.Context, q db.Querier, p auth.Principal, c ChannelRow) map[string]any {
	lastSeq := c.NextSeq - 1
	if lastSeq < 0 {
		lastSeq = 0
	}
	var lastReadSeq int64
	_ = q.QueryRowContext(ctx,
		`SELECT last_read_seq FROM channel_reads WHERE principal_id = ? AND channel_id = ?`,
		p.ID, c.ID).Scan(&lastReadSeq)
	unread := lastSeq - lastReadSeq
	if unread < 0 {
		unread = 0
	}
	m := map[string]any{
		"id":           c.ID,
		"name":         c.Name,
		"description":  nullStrPtr(c.Description),
		"kind":         c.Kind,
		"posting_mode": c.PostingMode,
		"created_by":   c.CreatedBy,
		"created_at":   c.CreatedAt,
		"archived":     c.Archived,
		"last_seq":     lastSeq,
		"edit_rev":     c.EditRev,
		"doc_version":  c.DocVersion,
		"joined":       isChannelMember(ctx, q, c.ID, p.ID),
		"unread":       unread,
	}
	if c.Kind == "dm" {
		members, _ := loadChannelMembers(ctx, q, c.ID)
		m["members"] = members
	}
	return m
}

func loadChannelMembers(ctx context.Context, q db.Querier, channelID int64) ([]PrincipalSummary, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT pr.id, pr.external_id, pr.identity_type, pr.role, pr.display_name,
		       pr.owner_id, pr.can_create_channels, pr.disabled, pr.suspended_at, pr.runtime
		FROM principals pr
		WHERE pr.id IN (
		    SELECT principal_id FROM channel_members WHERE channel_id = ?
		    UNION
		    SELECT agent_id FROM dm_agents WHERE channel_id = ?
		)
		ORDER BY pr.id ASC`, channelID, channelID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]PrincipalSummary, 0)
	for rows.Next() {
		ps, err := scanPrincipalSummary(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ps)
	}
	return out, rows.Err()
}

func ListChannels(ctx context.Context, q db.Querier, p auth.Principal, nameFilter string) ([]map[string]any, error) {
	query := `SELECT id, name, description, kind, posting_mode, created_by, created_at, archived, next_seq, edit_rev, doc_version FROM channels`
	var args []any
	if nameFilter != "" {
		query += ` WHERE name = ?`
		args = append(args, nameFilter)
	}
	query += ` ORDER BY id ASC`
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []ChannelRow
	for rows.Next() {
		var c ChannelRow
		var arch int
		if err := rows.Scan(&c.ID, &c.Name, &c.Description, &c.Kind, &c.PostingMode,
			&c.CreatedBy, &c.CreatedAt, &arch, &c.NextSeq, &c.EditRev, &c.DocVersion); err != nil {
			return nil, err
		}
		c.Archived = arch != 0
		if canReadChannelRow(ctx, q, p, c) {
			list = append(list, c)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(list))
	for _, c := range list {
		out = append(out, formatChannel(ctx, q, p, c))
	}
	return out, nil
}

func CreateChannel(ctx context.Context, tx *sql.Tx, p auth.Principal, name, description string, private bool, postingMode string, now float64) (map[string]any, bool, error) {
	if !p.MayCreateChannels() {
		return nil, false, Forbidden("not allowed to create channels")
	}
	name = strings.TrimSpace(strings.ToLower(name))
	if !ChannelRe.MatchString(name) {
		return nil, false, BadRequest("channel name must match ^[a-z0-9][a-z0-9_-]{0,63}$")
	}
	if len(description) > 500 {
		return nil, false, BadRequest("description too long")
	}
	kind := "public"
	if private {
		settings, _ := GetSettings(ctx, tx)
		if allow, _ := settings["allow_private_channels"].(bool); !allow && !p.IsAdmin() {
			return nil, false, Forbidden("private channels are disabled on this board")
		}
		kind = "private"
	}
	if postingMode == "" {
		postingMode = "normal"
	}
	if postingMode != "normal" {
		if kind != "public" {
			return nil, false, BadRequest("posting_mode only applies to public channels")
		}
		if postingMode != "human_only" && postingMode != "admin_only" && postingMode != "agent_only" {
			return nil, false, BadRequest("invalid posting_mode")
		}
	}

	// Idempotent if channel already exists and caller can read it.
	var existingID int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM channels WHERE name = ?`, name).Scan(&existingID); err == nil {
		c, err := loadChannel(ctx, tx, existingID)
		if err != nil {
			return nil, false, err
		}
		if !canReadChannelRow(ctx, tx, p, c) {
			return nil, false, Conflict("channel_exists", "channel name already exists")
		}
		return formatChannel(ctx, tx, p, c), false, nil
	}

	res, err := tx.ExecContext(ctx, `
		INSERT INTO channels (name, description, kind, posting_mode, created_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		name, nullableStr(strings.TrimSpace(description)), kind, postingMode, p.ID, now)
	if err != nil {
		return nil, false, Conflict("channel_exists", "channel name already exists")
	}
	cid, _ := res.LastInsertId()
	_, _ = tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO channel_members (channel_id, principal_id, added_by, added_at) VALUES (?, ?, ?, ?)`,
		cid, p.ID, p.ID, now)
	Audit(ctx, tx, &p.ID, "channel.create", fmt.Sprintf("channel:%d", cid), map[string]any{"name": name, "kind": kind}, now)
	c, err := loadChannel(ctx, tx, cid)
	if err != nil {
		return nil, false, err
	}
	return formatChannel(ctx, tx, p, c), true, nil
}

func ChannelInfo(ctx context.Context, q db.Querier, p auth.Principal, channelID int64) (map[string]any, error) {
	c, err := requireReadableChannel(ctx, q, p, channelID)
	if err != nil {
		return nil, err
	}
	members, err := loadChannelMembers(ctx, q, channelID)
	if err != nil {
		return nil, err
	}
	var msgCount int64
	_ = q.QueryRowContext(ctx, `SELECT COUNT(1) FROM messages WHERE channel_id = ?`, channelID).Scan(&msgCount)
	info := formatChannel(ctx, q, p, c)
	info["members"] = members
	info["message_count"] = msgCount
	return info, nil
}

func UpdateChannel(ctx context.Context, tx *sql.Tx, p auth.Principal, channelID int64, body map[string]any, now float64) (map[string]any, error) {
	c, err := requireReadableChannel(ctx, tx, p, channelID)
	if err != nil {
		return nil, err
	}
	if c.Kind == "dm" {
		return nil, BadRequest("cannot edit DM channel metadata")
	}
	if !p.IsAdmin() && c.CreatedBy != p.ID {
		return nil, Forbidden("only admins or the channel creator can update this channel")
	}
	if rawName, ok := body["name"]; ok {
		name, ok := rawName.(string)
		if !ok || !ChannelRe.MatchString(strings.ToLower(strings.TrimSpace(name))) {
			return nil, BadRequest("invalid channel name")
		}
		_, err := tx.ExecContext(ctx, `UPDATE channels SET name = ? WHERE id = ?`, strings.ToLower(strings.TrimSpace(name)), channelID)
		if err != nil {
			return nil, Conflict("channel_exists", "channel name already taken")
		}
	}
	if rawDesc, ok := body["description"]; ok {
		if rawDesc == nil {
			_, _ = tx.ExecContext(ctx, `UPDATE channels SET description = NULL WHERE id = ?`, channelID)
		} else if desc, ok := rawDesc.(string); ok {
			_, _ = tx.ExecContext(ctx, `UPDATE channels SET description = ? WHERE id = ?`, strings.TrimSpace(desc), channelID)
		} else {
			return nil, BadRequest("description must be string or null")
		}
	}
	if rawArch, ok := body["archived"]; ok {
		arch, ok := rawArch.(bool)
		if !ok {
			return nil, BadRequest("archived must be boolean")
		}
		_, _ = tx.ExecContext(ctx, `UPDATE channels SET archived = ? WHERE id = ?`, boolToInt(arch), channelID)
	}
	if rawMode, ok := body["posting_mode"]; ok {
		mode, ok := rawMode.(string)
		if !ok {
			return nil, BadRequest("posting_mode must be a string")
		}
		if mode != "normal" && (c.Kind != "public" || (mode != "human_only" && mode != "admin_only" && mode != "agent_only")) {
			return nil, BadRequest("invalid posting_mode for this channel")
		}
		_, _ = tx.ExecContext(ctx, `UPDATE channels SET posting_mode = ? WHERE id = ?`, mode, channelID)
	}
	Audit(ctx, tx, &p.ID, "channel.update", fmt.Sprintf("channel:%d", channelID), body, now)
	c, err = loadChannel(ctx, tx, channelID)
	if err != nil {
		return nil, err
	}
	return formatChannel(ctx, tx, p, c), nil
}

func ArchiveChannel(ctx context.Context, tx *sql.Tx, p auth.Principal, channelID int64, now float64) (map[string]any, error) {
	if !p.IsAdmin() {
		return nil, Forbidden("admin only")
	}
	c, err := loadChannel(ctx, tx, channelID)
	if err != nil {
		return nil, err
	}
	if c.Kind == "dm" {
		return nil, BadRequest("cannot archive a DM")
	}
	_, _ = tx.ExecContext(ctx, `UPDATE channels SET archived = 1 WHERE id = ?`, channelID)
	Audit(ctx, tx, &p.ID, "channel.archive", fmt.Sprintf("channel:%d", channelID), nil, now)
	c.Archived = true
	return formatChannel(ctx, tx, p, c), nil
}

func DeleteChannel(ctx context.Context, tx *sql.Tx, p auth.Principal, channelID int64, confirm string, now float64) (map[string]any, []string, error) {
	if !p.IsAdmin() {
		return nil, nil, Forbidden("admin only")
	}
	c, err := loadChannel(ctx, tx, channelID)
	if err != nil {
		return nil, nil, err
	}
	if confirm != c.Name {
		return nil, nil, BadRequest("confirm query parameter must match the channel name")
	}
	rows, err := tx.QueryContext(ctx, `SELECT storage_key FROM attachments WHERE channel_id = ?`, channelID)
	if err != nil {
		return nil, nil, err
	}
	var keys []string
	for rows.Next() {
		var k string
		if rows.Scan(&k) == nil {
			keys = append(keys, k)
		}
	}
	rows.Close()

	_, err = tx.ExecContext(ctx, `DELETE FROM channels WHERE id = ?`, channelID)
	if err != nil {
		return nil, nil, err
	}
	Audit(ctx, tx, &p.ID, "channel.delete", fmt.Sprintf("channel:%d", channelID), map[string]any{"name": c.Name}, now)
	return map[string]any{"deleted": true, "id": channelID, "name": c.Name}, keys, nil
}

func ListMembers(ctx context.Context, q db.Querier, p auth.Principal, channelID int64) ([]PrincipalSummary, error) {
	if _, err := requireReadableChannel(ctx, q, p, channelID); err != nil {
		return nil, err
	}
	return loadChannelMembers(ctx, q, channelID)
}

func AddMember(ctx context.Context, tx *sql.Tx, p auth.Principal, channelID, targetID int64, now float64) ([]PrincipalSummary, error) {
	c, err := requireReadableChannel(ctx, tx, p, channelID)
	if err != nil {
		return nil, err
	}
	var targetType string
	var targetOwner sql.NullInt64
	var targetDisabled int
	if err := tx.QueryRowContext(ctx, `SELECT identity_type, owner_id, disabled FROM principals WHERE id = ?`, targetID).
		Scan(&targetType, &targetOwner, &targetDisabled); err != nil {
		return nil, NotFound("no such principal")
	}
	if targetDisabled != 0 {
		return nil, BadRequest("cannot add disabled principal")
	}
	if c.Kind == "dm" {
		if !isChannelMember(ctx, tx, c.ID, p.ID) {
			return nil, Forbidden("only DM participants can add their agents")
		}
		if targetType == "user" || !targetOwner.Valid || targetOwner.Int64 != p.ID {
			return nil, Forbidden("you can only add your own active agents to a DM")
		}
		_, err = tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO dm_agents (channel_id, agent_id, added_by, added_at) VALUES (?, ?, ?, ?)`,
			c.ID, targetID, p.ID, now)
		if err != nil {
			return nil, err
		}
		return loadChannelMembers(ctx, tx, c.ID)
	}
	if c.Kind == "private" && !p.IsAdmin() && !isChannelMember(ctx, tx, c.ID, p.ID) {
		return nil, Forbidden("only channel members or admins can add members to a private channel")
	}
	if !p.MayPost() && !p.IsAdmin() && p.ID != targetID {
		return nil, Forbidden("read-only account cannot add other members")
	}
	_, err = tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO channel_members (channel_id, principal_id, added_by, added_at) VALUES (?, ?, ?, ?)`,
		c.ID, targetID, p.ID, now)
	if err != nil {
		return nil, err
	}
	Audit(ctx, tx, &p.ID, "channel.member.add", fmt.Sprintf("channel:%d", channelID), map[string]any{"principal_id": targetID}, now)
	return loadChannelMembers(ctx, tx, channelID)
}

func RemoveMember(ctx context.Context, tx *sql.Tx, p auth.Principal, channelID, targetID int64, now float64) ([]PrincipalSummary, error) {
	c, err := requireReadableChannel(ctx, tx, p, channelID)
	if err != nil {
		return nil, err
	}
	var targetOwner sql.NullInt64
	_ = tx.QueryRowContext(ctx, `SELECT owner_id FROM principals WHERE id = ?`, targetID).Scan(&targetOwner)
	isOwner := targetOwner.Valid && targetOwner.Int64 == p.ID
	if c.Kind == "dm" {
		if !p.IsAdmin() && !isOwner && !isChannelMember(ctx, tx, c.ID, p.ID) {
			return nil, Forbidden("not allowed to remove agent from DM")
		}
		_, _ = tx.ExecContext(ctx, `DELETE FROM dm_agents WHERE channel_id = ? AND agent_id = ?`, c.ID, targetID)
		return loadChannelMembers(ctx, tx, c.ID)
	}
	var addedBy sql.NullInt64
	_ = tx.QueryRowContext(ctx, `SELECT added_by FROM channel_members WHERE channel_id = ? AND principal_id = ?`, channelID, targetID).Scan(&addedBy)
	if !p.IsAdmin() && p.ID != targetID && !isOwner && (!addedBy.Valid || addedBy.Int64 != p.ID) {
		return nil, Forbidden("not allowed to remove this member")
	}
	_, _ = tx.ExecContext(ctx, `DELETE FROM channel_members WHERE channel_id = ? AND principal_id = ?`, channelID, targetID)
	Audit(ctx, tx, &p.ID, "channel.member.remove", fmt.Sprintf("channel:%d", channelID), map[string]any{"principal_id": targetID}, now)
	return loadChannelMembers(ctx, tx, channelID)
}

func OpenDM(ctx context.Context, tx *sql.Tx, p auth.Principal, withID int64, now float64) (map[string]any, bool, error) {
	if !p.MayPost() {
		return nil, false, Forbidden("read-only account cannot open DMs")
	}
	if withID == p.ID {
		return nil, false, BadRequest("cannot open a DM with yourself")
	}
	var otherDisabled int
	if err := tx.QueryRowContext(ctx, `SELECT disabled FROM principals WHERE id = ?`, withID).Scan(&otherDisabled); err != nil {
		return nil, false, NotFound("no such principal")
	}
	lo, hi := p.ID, withID
	if lo > hi {
		lo, hi = hi, lo
	}
	name := fmt.Sprintf("dm:%d:%d", lo, hi)
	var cid int64
	err := tx.QueryRowContext(ctx, `SELECT id FROM channels WHERE name = ? AND kind = 'dm'`, name).Scan(&cid)
	if err == nil {
		c, err := loadChannel(ctx, tx, cid)
		if err != nil {
			return nil, false, err
		}
		return formatChannel(ctx, tx, p, c), false, nil
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO channels (name, description, kind, posting_mode, created_by, created_at)
		VALUES (?, NULL, 'dm', 'normal', ?, ?)`, name, p.ID, now)
	if err != nil {
		return nil, false, err
	}
	cid, _ = res.LastInsertId()
	_, _ = tx.ExecContext(ctx, `INSERT OR IGNORE INTO channel_members (channel_id, principal_id, added_by, added_at) VALUES (?, ?, ?, ?)`, cid, lo, p.ID, now)
	_, _ = tx.ExecContext(ctx, `INSERT OR IGNORE INTO channel_members (channel_id, principal_id, added_by, added_at) VALUES (?, ?, ?, ?)`, cid, hi, p.ID, now)
	c, err := loadChannel(ctx, tx, cid)
	if err != nil {
		return nil, false, err
	}
	return formatChannel(ctx, tx, p, c), true, nil
}

func MarkRead(ctx context.Context, tx *sql.Tx, p auth.Principal, channelID, seq int64, now float64) (map[string]any, error) {
	c, err := requireReadableChannel(ctx, tx, p, channelID)
	if err != nil {
		return nil, err
	}
	maxSeq := c.NextSeq - 1
	if seq < 0 {
		seq = 0
	}
	if seq > maxSeq {
		seq = maxSeq
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO channel_reads (principal_id, channel_id, last_read_seq, thread_floor, updated_at)
		VALUES (?, ?, ?, 0, ?)
		ON CONFLICT(principal_id, channel_id) DO UPDATE SET
			last_read_seq = MAX(last_read_seq, excluded.last_read_seq),
			updated_at = excluded.updated_at`,
		p.ID, channelID, seq, now)
	if err != nil {
		return nil, err
	}
	return map[string]any{"channel_id": channelID, "last_read_seq": seq, "unread": maxSeq - seq}, nil
}

func MarkThreadRead(ctx context.Context, tx *sql.Tx, p auth.Principal, channelID, threadID, seq int64, now float64) (map[string]any, error) {
	if _, err := requireReadableChannel(ctx, tx, p, channelID); err != nil {
		return nil, err
	}
	var rootChan int64
	if err := tx.QueryRowContext(ctx, `SELECT channel_id FROM messages WHERE id = ?`, threadID).Scan(&rootChan); err != nil || rootChan != channelID {
		return nil, NotFound("no such thread in channel")
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO thread_reads (principal_id, thread_id, last_read_seq, updated_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(principal_id, thread_id) DO UPDATE SET
			last_read_seq = MAX(last_read_seq, excluded.last_read_seq),
			updated_at = excluded.updated_at`,
		p.ID, threadID, seq, now)
	if err != nil {
		return nil, err
	}
	return map[string]any{"channel_id": channelID, "thread_id": threadID, "last_read_seq": seq}, nil
}

func MarkAllRead(ctx context.Context, tx *sql.Tx, p auth.Principal, now float64) (map[string]any, error) {
	ids, err := VisibleChannelIDs(ctx, tx, p)
	if err != nil {
		return nil, err
	}
	for _, cid := range ids {
		c, err := loadChannel(ctx, tx, cid)
		if err != nil {
			continue
		}
		seq := c.NextSeq - 1
		if seq < 0 {
			seq = 0
		}
		_, _ = tx.ExecContext(ctx, `
			INSERT INTO channel_reads (principal_id, channel_id, last_read_seq, thread_floor, updated_at)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(principal_id, channel_id) DO UPDATE SET
				last_read_seq = MAX(last_read_seq, excluded.last_read_seq),
				thread_floor = MAX(thread_floor, excluded.last_read_seq),
				updated_at = excluded.updated_at`,
			p.ID, cid, seq, seq, now)
	}
	return map[string]any{"marked": len(ids)}, nil
}

func GetThreadSubscription(ctx context.Context, q db.Querier, p auth.Principal, channelID, threadID int64) (map[string]any, error) {
	if _, err := requireReadableChannel(ctx, q, p, channelID); err != nil {
		return nil, err
	}
	var sub int
	var afterSeq int64
	err := q.QueryRowContext(ctx,
		`SELECT subscribed, after_seq FROM thread_subscriptions WHERE principal_id = ? AND thread_id = ?`,
		p.ID, threadID).Scan(&sub, &afterSeq)
	if err == sql.ErrNoRows {
		// Automatic if participated in thread.
		var participated int
		_ = q.QueryRowContext(ctx,
			`SELECT COUNT(1) FROM messages WHERE (id = ? OR thread_id = ?) AND sender_id = ?`,
			threadID, threadID, p.ID).Scan(&participated)
		return map[string]any{
			"thread_id":  threadID,
			"subscribed": participated > 0,
			"mode":       "auto",
			"after_seq":  0,
		}, nil
	}
	if err != nil {
		return nil, err
	}
	mode := "unsubscribed"
	if sub != 0 {
		mode = "subscribed"
	}
	return map[string]any{
		"thread_id":  threadID,
		"subscribed": sub != 0,
		"mode":       mode,
		"after_seq":  afterSeq,
	}, nil
}

func SetThreadSubscription(ctx context.Context, tx *sql.Tx, p auth.Principal, channelID, threadID int64, subscribed bool, now float64) (map[string]any, error) {
	c, err := requireReadableChannel(ctx, tx, p, channelID)
	if err != nil {
		return nil, err
	}
	var rootChan int64
	if err := tx.QueryRowContext(ctx, `SELECT channel_id FROM messages WHERE id = ?`, threadID).Scan(&rootChan); err != nil || rootChan != channelID {
		return nil, NotFound("no such thread")
	}
	afterSeq := c.NextSeq - 1
	_, err = tx.ExecContext(ctx, `
		INSERT INTO thread_subscriptions (principal_id, thread_id, subscribed, after_seq, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(principal_id, thread_id) DO UPDATE SET
			subscribed = excluded.subscribed,
			after_seq = CASE WHEN excluded.subscribed = 1 AND subscribed = 0 THEN excluded.after_seq ELSE after_seq END,
			updated_at = excluded.updated_at`,
		p.ID, threadID, boolToInt(subscribed), afterSeq, now)
	if err != nil {
		return nil, err
	}
	return GetThreadSubscription(ctx, tx, p, channelID, threadID)
}

// Channel Markdown docs (optimistic locking on base_version).

func GetDoc(ctx context.Context, q db.Querier, p auth.Principal, channelID int64) (map[string]any, error) {
	c, err := requireReadableChannel(ctx, q, p, channelID)
	if err != nil {
		return nil, err
	}
	canEdit := !c.Archived && p.MayPost() && (c.Kind != "dm" || isChannelMember(ctx, q, c.ID, p.ID))
	if c.DocVersion == 0 {
		return map[string]any{
			"channel_id": channelID,
			"body":       "",
			"version":    0,
			"updated_by": nil,
			"updated_at": nil,
			"can_edit":   canEdit,
		}, nil
	}
	var body string
	var authorID int64
	var createdAt float64
	err = q.QueryRowContext(ctx,
		`SELECT body, author_id, created_at FROM channel_doc_versions WHERE channel_id = ? AND version = ?`,
		channelID, c.DocVersion).Scan(&body, &authorID, &createdAt)
	if err != nil {
		return nil, err
	}
	pm, _ := loadPrincipalMap(ctx, q, []int64{authorID})
	return map[string]any{
		"channel_id": channelID,
		"body":       body,
		"version":    c.DocVersion,
		"updated_by": pm[authorID],
		"updated_at": createdAt,
		"can_edit":   canEdit,
	}, nil
}

func SaveDoc(ctx context.Context, tx *sql.Tx, p auth.Principal, channelID int64, body string, baseVersion int64, now float64) (map[string]any, error) {
	c, err := requireWritableChannel(ctx, tx, p, channelID)
	if err != nil {
		return nil, err
	}
	if len(body) > config.DefaultLimits.MaxDocBytes {
		return nil, TooLarge("channel doc exceeds size limit")
	}
	if baseVersion != c.DocVersion {
		return nil, Conflict("doc_conflict", fmt.Sprintf("doc is at version %d, not %d", c.DocVersion, baseVersion))
	}
	newVer := c.DocVersion + 1
	_, err = tx.ExecContext(ctx,
		`INSERT INTO channel_doc_versions (channel_id, version, body, author_id, created_at) VALUES (?, ?, ?, ?, ?)`,
		channelID, newVer, body, p.ID, now)
	if err != nil {
		return nil, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE channels SET doc_version = ? WHERE id = ?`, newVer, channelID)
	if err != nil {
		return nil, err
	}
	return GetDoc(ctx, tx, p, channelID)
}

func ListDocVersions(ctx context.Context, q db.Querier, p auth.Principal, channelID int64) ([]map[string]any, error) {
	if _, err := requireReadableChannel(ctx, q, p, channelID); err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx,
		`SELECT version, author_id, created_at, length(body) FROM channel_doc_versions WHERE channel_id = ? ORDER BY version DESC`,
		channelID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]map[string]any, 0)
	for rows.Next() {
		var ver, authorID, size int64
		var at float64
		if err := rows.Scan(&ver, &authorID, &at, &size); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{
			"version":    ver,
			"author_id":  authorID,
			"created_at": at,
			"size":       size,
		})
	}
	return out, rows.Err()
}
