package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"interoffice/internal/auth"
	"interoffice/internal/config"
	"interoffice/internal/db"
)

var mentionRe = regexp.MustCompile(`(^|[^\w@])@([A-Za-z0-9][A-Za-z0-9._-]{0,63})`)

type PostInput struct {
	Body        string   `json:"body"`
	ReplyTo     *int64   `json:"reply_to"`
	Attachments []string `json:"attachments"`
}

func NormalizePayload(channelID int64, in PostInput) (PostInput, string, error) {
	if len(in.Body) > config.DefaultLimits.MaxBodyBytes {
		return in, "", TooLarge(fmt.Sprintf("message body exceeds %d bytes", config.DefaultLimits.MaxBodyBytes))
	}
	if len(in.Attachments) > config.DefaultLimits.MaxAttachmentsPerMessage {
		return in, "", BadRequest(fmt.Sprintf("at most %d attachments per message", config.DefaultLimits.MaxAttachmentsPerMessage))
	}
	if strings.TrimSpace(in.Body) == "" && len(in.Attachments) == 0 {
		return in, "", BadRequest("message body or attachments required")
	}
	canonical := map[string]any{
		"channel_id":  channelID,
		"body":        in.Body,
		"reply_to":    in.ReplyTo,
		"attachments": in.Attachments,
	}
	b, _ := json.Marshal(canonical)
	sum := sha256.Sum256(b)
	return in, hex.EncodeToString(sum[:]), nil
}

func RejectControlChars(body string) error {
	for _, r := range body {
		if r < 32 && r != '\n' && r != '\r' && r != '\t' {
			return BadRequest("message body contains disallowed control characters")
		}
	}
	return nil
}

func PostMessage(ctx context.Context, tx *sql.Tx, p auth.Principal, channelID int64, requestID string, in PostInput, payloadHash string, now float64) (map[string]any, bool, error) {
	c, err := requireWritableChannel(ctx, tx, p, channelID)
	if err != nil {
		return nil, false, err
	}
	if !ClientIDRe.MatchString(requestID) {
		return nil, false, BadRequest("invalid Idempotency-Key")
	}

	// Idempotency check: same (sender_id, request_id) replays if payloadHash matches, else 409.
	var existID, existChan int64
	var existHash string
	err = tx.QueryRowContext(ctx,
		`SELECT id, channel_id, payload_hash FROM messages WHERE sender_id = ? AND request_id = ?`,
		p.ID, requestID).Scan(&existID, &existChan, &existHash)
	if err == nil {
		if existHash != payloadHash || existChan != channelID {
			return nil, false, Conflict("idempotency_conflict", "Idempotency-Key was already used with a different payload")
		}
		msg, err := formatSingleMessage(ctx, tx, p, existID)
		return msg, false, err
	}
	if err != sql.ErrNoRows {
		return nil, false, err
	}

	// Resolve reply_to -> thread_id (replies always stay inside the same channel and attach to root).
	var threadID *int64
	if in.ReplyTo != nil {
		var replyChan int64
		var replyThread sql.NullInt64
		err := tx.QueryRowContext(ctx,
			`SELECT channel_id, thread_id FROM messages WHERE id = ?`, *in.ReplyTo).
			Scan(&replyChan, &replyThread)
		if err == sql.ErrNoRows || replyChan != channelID {
			return nil, false, BadRequest("reply_to does not name a message in this channel")
		}
		if err != nil {
			return nil, false, err
		}
		root := *in.ReplyTo
		if replyThread.Valid {
			root = replyThread.Int64
		}
		threadID = &root
	}

	// Validate attachments (must exist, be ready, belong to this channel).
	var attJSON *string
	if len(in.Attachments) > 0 {
		for _, attID := range in.Attachments {
			var aChan int64
			var state string
			err := tx.QueryRowContext(ctx,
				`SELECT channel_id, state FROM attachments WHERE id = ?`, attID).Scan(&aChan, &state)
			if err == sql.ErrNoRows {
				return nil, false, BadRequest("unknown attachment: " + attID)
			}
			if err != nil {
				return nil, false, err
			}
			if aChan != channelID {
				return nil, false, BadRequest("attachment belongs to a different channel: " + attID)
			}
			if state != "ready" {
				return nil, false, BadRequest("attachment is not ready: " + attID)
			}
		}
		b, _ := json.Marshal(in.Attachments)
		s := string(b)
		attJSON = &s
	}

	// Allocate next contiguous channel sequence atomically in this write tx.
	seq := c.NextSeq
	if _, err := tx.ExecContext(ctx, `UPDATE channels SET next_seq = next_seq + 1 WHERE id = ?`, channelID); err != nil {
		return nil, false, err
	}

	res, err := tx.ExecContext(ctx, `
		INSERT INTO messages (channel_id, seq, sender_id, body, reply_to, thread_id, attachments, request_id, payload_hash, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		channelID, seq, p.ID, in.Body, in.ReplyTo, threadID, attJSON, requestID, payloadHash, now)
	if err != nil {
		return nil, false, err
	}
	msgID, _ := res.LastInsertId()

	// Publish referenced attachments.
	for _, attID := range in.Attachments {
		_, _ = tx.ExecContext(ctx, `UPDATE attachments SET published = 1 WHERE id = ?`, attID)
	}

	// Posting automatically joins the author to non-DM channels.
	if c.Kind != "dm" {
		_, _ = tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO channel_members (channel_id, principal_id, added_by, added_at) VALUES (?, ?, ?, ?)`,
			channelID, p.ID, p.ID, now)
	}

	// Record @mentions (handles + group tags @all, @agents, @humans, @myagents).
	recordMentions(ctx, tx, p, c, msgID, in.Body)

	msg, err := formatSingleMessage(ctx, tx, p, msgID)
	return msg, true, err
}

func recordMentions(ctx context.Context, tx *sql.Tx, sender auth.Principal, c ChannelRow, msgID int64, body string) {
	matches := mentionRe.FindAllStringSubmatch(body, -1)
	if len(matches) == 0 {
		return
	}
	seenTokens := map[string]bool{}
	for _, m := range matches {
		token := strings.ToLower(m[2])
		if seenTokens[token] {
			continue
		}
		seenTokens[token] = true

		switch token {
		case "all", "agents", "humans", "myagents":
			rows, err := tx.QueryContext(ctx, `
				SELECT pr.id, pr.identity_type, pr.owner_id
				FROM principals pr
				WHERE pr.disabled = 0 AND pr.id != ?
				  AND pr.id IN (
				      SELECT principal_id FROM channel_members WHERE channel_id = ?
				      UNION
				      SELECT agent_id FROM dm_agents WHERE channel_id = ?
				  )`, sender.ID, c.ID, c.ID)
			if err != nil {
				continue
			}
			var targets []int64
			for rows.Next() {
				var pid int64
				var itype string
				var ownerID sql.NullInt64
				if rows.Scan(&pid, &itype, &ownerID) != nil {
					continue
				}
				switch token {
				case "all":
					targets = append(targets, pid)
				case "agents":
					if itype != "user" {
						targets = append(targets, pid)
					}
				case "humans":
					if itype == "user" {
						targets = append(targets, pid)
					}
				case "myagents":
					if itype != "user" && ownerID.Valid && ownerID.Int64 == sender.ID {
						targets = append(targets, pid)
					}
				}
			}
			rows.Close()
			for _, tid := range targets {
				_, _ = tx.ExecContext(ctx,
					`INSERT OR IGNORE INTO message_mentions (message_id, principal_id, mentioned_as) VALUES (?, ?, ?)`,
					msgID, tid, token)
			}
		default:
			var pid int64
			var itype, role string
			var ownerID sql.NullInt64
			err := tx.QueryRowContext(ctx, `
				SELECT id, identity_type, role, owner_id FROM principals
				WHERE disabled = 0 AND (lower(external_id) = ? OR lower(COALESCE(display_name, '')) = ?)
				ORDER BY CASE WHEN lower(external_id) = ? THEN 0 ELSE 1 END LIMIT 1`,
				token, token, token).Scan(&pid, &itype, &role, &ownerID)
			if err != nil || pid == sender.ID {
				continue
			}
			target := auth.Principal{ID: pid, IdentityType: itype, Role: role}
			if ownerID.Valid {
				v := ownerID.Int64
				target.OwnerID = &v
			}
			if canReadChannelRow(ctx, tx, target, c) {
				_, _ = tx.ExecContext(ctx,
					`INSERT OR IGNORE INTO message_mentions (message_id, principal_id, mentioned_as) VALUES (?, ?, ?)`,
					msgID, pid, m[2])
			}
		}
	}
}

func EditMessage(ctx context.Context, tx *sql.Tx, p auth.Principal, channelID, msgID int64, newBody string, now float64) (map[string]any, bool, error) {
	c, err := requireWritableChannel(ctx, tx, p, channelID)
	if err != nil {
		return nil, false, err
	}
	if len(newBody) > config.DefaultLimits.MaxBodyBytes {
		return nil, false, TooLarge("message body exceeds size limit")
	}
	if strings.TrimSpace(newBody) == "" {
		return nil, false, BadRequest("body cannot be empty")
	}
	var senderID int64
	var oldBody string
	var createdAt float64
	var editedAt sql.NullFloat64
	err = tx.QueryRowContext(ctx,
		`SELECT sender_id, body, created_at, edited_at FROM messages WHERE id = ? AND channel_id = ?`,
		msgID, channelID).Scan(&senderID, &oldBody, &createdAt, &editedAt)
	if err == sql.ErrNoRows {
		return nil, false, NotFound("no such message")
	}
	if err != nil {
		return nil, false, err
	}
	if senderID != p.ID {
		return nil, false, Forbidden("you can only edit your own messages")
	}
	if !p.IsHuman() {
		// Agents may edit only their own messages in their DM with their owner.
		allowed := false
		if c.Kind == "dm" && p.OwnerID != nil && isChannelMember(ctx, tx, c.ID, *p.OwnerID) {
			allowed = true
		}
		if !allowed {
			return nil, false, Forbidden("agents cannot edit messages outside their owner DM")
		}
	}
	if oldBody == newBody {
		msg, err := formatSingleMessage(ctx, tx, p, msgID)
		return msg, false, err
	}
	var maxVer int
	_ = tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM message_revisions WHERE message_id = ?`, msgID).Scan(&maxVer)
	writtenAt := createdAt
	if editedAt.Valid {
		writtenAt = editedAt.Float64
	}
	_, _ = tx.ExecContext(ctx,
		`INSERT INTO message_revisions (message_id, version, body, written_at, replaced_at) VALUES (?, ?, ?, ?, ?)`,
		msgID, maxVer+1, oldBody, writtenAt, now)

	newEditRev := c.EditRev + 1
	_, _ = tx.ExecContext(ctx, `UPDATE channels SET edit_rev = ? WHERE id = ?`, newEditRev, channelID)
	_, err = tx.ExecContext(ctx, `UPDATE messages SET body = ?, edited_at = ?, edit_rev = ? WHERE id = ?`,
		newBody, now, newEditRev, msgID)
	if err != nil {
		return nil, false, err
	}
	_, _ = tx.ExecContext(ctx, `DELETE FROM message_mentions WHERE message_id = ?`, msgID)
	recordMentions(ctx, tx, p, c, msgID, newBody)

	msg, err := formatSingleMessage(ctx, tx, p, msgID)
	return msg, true, err
}

func MessageRevisions(ctx context.Context, q db.Querier, p auth.Principal, channelID, msgID int64) (map[string]any, error) {
	if _, err := requireReadableChannel(ctx, q, p, channelID); err != nil {
		return nil, err
	}
	var curBody string
	var createdAt float64
	var editedAt sql.NullFloat64
	err := q.QueryRowContext(ctx, `SELECT body, created_at, edited_at FROM messages WHERE id = ? AND channel_id = ?`,
		msgID, channelID).Scan(&curBody, &createdAt, &editedAt)
	if err == sql.ErrNoRows {
		return nil, NotFound("no such message")
	}
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT version, body, written_at, replaced_at FROM message_revisions WHERE message_id = ? ORDER BY version ASC`, msgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	versions := make([]map[string]any, 0)
	maxVer := 0
	for rows.Next() {
		var ver int
		var body string
		var writtenAt, replacedAt float64
		if err := rows.Scan(&ver, &body, &writtenAt, &replacedAt); err != nil {
			return nil, err
		}
		maxVer = ver
		versions = append(versions, map[string]any{
			"version":     ver,
			"body":        body,
			"written_at":  writtenAt,
			"replaced_at": replacedAt,
		})
	}
	writtenAt := createdAt
	if editedAt.Valid {
		writtenAt = editedAt.Float64
	}
	versions = append(versions, map[string]any{
		"version":    maxVer + 1,
		"body":       curBody,
		"written_at": writtenAt,
		"current":    true,
	})
	return map[string]any{"message_id": msgID, "versions": versions}, nil
}

func React(ctx context.Context, tx *sql.Tx, p auth.Principal, channelID, msgID int64, emoji string, add bool, now float64) (map[string]any, bool, error) {
	if _, err := requireReadableChannel(ctx, tx, p, channelID); err != nil {
		return nil, false, err
	}
	if !p.MayPost() {
		return nil, false, Forbidden("read-only account cannot react")
	}
	emoji = strings.TrimSpace(emoji)
	if emoji == "" || len(emoji) > 32 {
		return nil, false, BadRequest("invalid emoji")
	}
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM messages WHERE id = ? AND channel_id = ?`, msgID, channelID).Scan(&exists); err != nil || exists == 0 {
		return nil, false, NotFound("no such message")
	}
	var changed bool
	if add {
		res, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO message_reactions (message_id, principal_id, emoji, created_at) VALUES (?, ?, ?, ?)`,
			msgID, p.ID, emoji, now)
		if err != nil {
			return nil, false, err
		}
		n, _ := res.RowsAffected()
		changed = n > 0
	} else {
		res, err := tx.ExecContext(ctx,
			`DELETE FROM message_reactions WHERE message_id = ? AND principal_id = ? AND emoji = ?`,
			msgID, p.ID, emoji)
		if err != nil {
			return nil, false, err
		}
		n, _ := res.RowsAffected()
		changed = n > 0
	}
	msg, err := formatSingleMessage(ctx, tx, p, msgID)
	return msg, changed, err
}

func ReactMessage(ctx context.Context, tx *sql.Tx, p auth.Principal, msgID int64, emoji string, add bool, now float64) (map[string]any, bool, error) {
	var channelID int64
	if err := tx.QueryRowContext(ctx, `SELECT channel_id FROM messages WHERE id = ?`, msgID).Scan(&channelID); err != nil {
		return nil, false, NotFound("no such message")
	}
	return React(ctx, tx, p, channelID, msgID, emoji, add, now)
}

func PinMessage(ctx context.Context, tx *sql.Tx, p auth.Principal, channelID, msgID int64, pin bool, now float64) (map[string]any, bool, error) {
	if _, err := requireReadableChannel(ctx, tx, p, channelID); err != nil {
		return nil, false, err
	}
	if !p.IsHuman() || !p.MayPost() {
		return nil, false, Forbidden("only writable people can pin messages")
	}
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM messages WHERE id = ? AND channel_id = ?`, msgID, channelID).Scan(&exists); err != nil || exists == 0 {
		return nil, false, NotFound("no such message")
	}
	var changed bool
	if pin {
		res, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO message_pins (message_id, channel_id, pinned_by, pinned_at) VALUES (?, ?, ?, ?)`,
			msgID, channelID, p.ID, now)
		if err != nil {
			return nil, false, err
		}
		n, _ := res.RowsAffected()
		changed = n > 0
	} else {
		res, err := tx.ExecContext(ctx, `DELETE FROM message_pins WHERE message_id = ? AND channel_id = ?`, msgID, channelID)
		if err != nil {
			return nil, false, err
		}
		n, _ := res.RowsAffected()
		changed = n > 0
	}
	msg, err := formatSingleMessage(ctx, tx, p, msgID)
	return msg, changed, err
}

func ListPins(ctx context.Context, q db.Querier, p auth.Principal, channelID int64) (map[string]any, error) {
	if _, err := requireReadableChannel(ctx, q, p, channelID); err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT message_id FROM message_pins WHERE channel_id = ? ORDER BY pinned_at DESC`, channelID)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	pins := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		if m, err := formatSingleMessage(ctx, q, p, id); err == nil {
			pins = append(pins, m)
		}
	}
	return map[string]any{"pins": pins}, nil
}

func DeleteMessage(ctx context.Context, tx *sql.Tx, p auth.Principal, channelID, msgID int64, now float64) (map[string]any, []string, error) {
	if !p.IsAdmin() {
		return nil, nil, Forbidden("admin only")
	}
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM messages WHERE id = ? AND channel_id = ?`, msgID, channelID).Scan(&exists); err != nil || exists == 0 {
		return nil, nil, NotFound("no such message")
	}
	var replyCount int
	_ = tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM messages WHERE thread_id = ?`, msgID).Scan(&replyCount)
	_, err := tx.ExecContext(ctx, `DELETE FROM messages WHERE id = ? OR thread_id = ?`, msgID, msgID)
	if err != nil {
		return nil, nil, err
	}
	Audit(ctx, tx, &p.ID, "message.delete", fmt.Sprintf("message:%d", msgID), map[string]any{"channel_id": channelID, "with_replies": replyCount}, now)
	return map[string]any{"deleted": true, "id": msgID, "with_replies": replyCount}, nil, nil
}

type rawMessage struct {
	ID          int64
	ChannelID   int64
	Seq         int64
	SenderID    int64
	Body        string
	ReplyTo     sql.NullInt64
	ThreadID    sql.NullInt64
	Attachments sql.NullString
	RequestID   string
	CreatedAt   float64
	EditedAt    sql.NullFloat64
	EditRev     sql.NullInt64
}

func scanRawMessage(rows *sql.Rows) (rawMessage, error) {
	var m rawMessage
	err := rows.Scan(&m.ID, &m.ChannelID, &m.Seq, &m.SenderID, &m.Body, &m.ReplyTo, &m.ThreadID,
		&m.Attachments, &m.RequestID, &m.CreatedAt, &m.EditedAt, &m.EditRev)
	return m, err
}

func formatSingleMessage(ctx context.Context, q db.Querier, viewer auth.Principal, msgID int64) (map[string]any, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT id, channel_id, seq, sender_id, body, reply_to, thread_id, attachments, request_id, created_at, edited_at, edit_rev
		FROM messages WHERE id = ?`, msgID)
	if err != nil {
		return nil, err
	}
	var list []rawMessage
	for rows.Next() {
		rm, err := scanRawMessage(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		list = append(list, rm)
	}
	rows.Close()
	if len(list) == 0 {
		return nil, NotFound("no such message")
	}
	formatted, err := formatMessages(ctx, q, viewer, list, false)
	if err != nil || len(formatted) == 0 {
		return nil, err
	}
	return formatted[0], nil
}

func formatMessages(ctx context.Context, q db.Querier, viewer auth.Principal, raw []rawMessage, includeReplySummary bool) ([]map[string]any, error) {
	if len(raw) == 0 {
		return []map[string]any{}, nil
	}
	senderIDs := make([]int64, 0, len(raw))
	msgIDs := make([]int64, 0, len(raw))
	for _, m := range raw {
		senderIDs = append(senderIDs, m.SenderID)
		msgIDs = append(msgIDs, m.ID)
	}
	principals, err := loadPrincipalMap(ctx, q, senderIDs)
	if err != nil {
		return nil, err
	}

	// Load reactions in batch.
	reactionsMap := loadReactionsBatch(ctx, q, msgIDs, viewer.ID)
	// Load pins in batch.
	pinsMap := loadPinsBatch(ctx, q, msgIDs)
	// Load mentions in batch.
	mentionsMap := loadMentionsBatch(ctx, q, msgIDs)

	out := make([]map[string]any, 0, len(raw))
	for _, m := range raw {
		var atts []string
		if m.Attachments.Valid && m.Attachments.String != "" {
			_ = json.Unmarshal([]byte(m.Attachments.String), &atts)
		}
		if atts == nil {
			atts = []string{}
		}
		item := map[string]any{
			"id":          m.ID,
			"channel_id":  m.ChannelID,
			"seq":         m.Seq,
			"sender":      principals[m.SenderID],
			"body":        m.Body,
			"reply_to":    nullInt64Ptr(m.ReplyTo),
			"thread_id":   nullInt64Ptr(m.ThreadID),
			"attachments": atts,
			"request_id":  m.RequestID,
			"created_at":  m.CreatedAt,
			"edited_at":   nullFloat64Ptr(m.EditedAt),
			"edit_rev":    nullInt64Ptr(m.EditRev),
			"reactions":   reactionsMap[m.ID],
			"mentions":    mentionsMap[m.ID],
		}
		if item["reactions"] == nil {
			item["reactions"] = []map[string]any{}
		}
		if item["mentions"] == nil {
			item["mentions"] = []int64{}
		}
		if pinInfo, ok := pinsMap[m.ID]; ok {
			item["pinned"] = pinInfo
		}
		if includeReplySummary && !m.ThreadID.Valid {
			var count int
			var lastAt sql.NullFloat64
			_ = q.QueryRowContext(ctx,
				`SELECT COUNT(1), MAX(created_at) FROM messages WHERE thread_id = ?`, m.ID).Scan(&count, &lastAt)
			if count > 0 {
				item["replies"] = map[string]any{
					"count":   count,
					"last_at": nullFloat64Ptr(lastAt),
				}
			}
		}
		out = append(out, item)
	}
	return out, nil
}

func loadReactionsBatch(ctx context.Context, q db.Querier, msgIDs []int64, viewerID int64) map[int64][]map[string]any {
	out := make(map[int64][]map[string]any)
	if len(msgIDs) == 0 {
		return out
	}
	ph := make([]string, len(msgIDs))
	args := make([]any, len(msgIDs))
	for i, id := range msgIDs {
		ph[i] = "?"
		args[i] = id
	}
	rows, err := q.QueryContext(ctx,
		`SELECT message_id, emoji, principal_id FROM message_reactions WHERE message_id IN (`+strings.Join(ph, ",")+`) ORDER BY created_at ASC`, args...)
	if err != nil {
		return out
	}
	defer rows.Close()
	type group struct {
		emoji string
		by    []int64
		mine  bool
	}
	perMsg := map[int64][]*group{}
	byKey := map[string]*group{}
	for rows.Next() {
		var mid, pid int64
		var emoji string
		if rows.Scan(&mid, &emoji, &pid) != nil {
			continue
		}
		k := fmt.Sprintf("%d:%s", mid, emoji)
		g, ok := byKey[k]
		if !ok {
			g = &group{emoji: emoji}
			byKey[k] = g
			perMsg[mid] = append(perMsg[mid], g)
		}
		g.by = append(g.by, pid)
		if pid == viewerID {
			g.mine = true
		}
	}
	for mid, groups := range perMsg {
		arr := make([]map[string]any, 0, len(groups))
		for _, g := range groups {
			arr = append(arr, map[string]any{
				"emoji": g.emoji,
				"count": len(g.by),
				"me":    g.mine,
				"by":    g.by,
			})
		}
		out[mid] = arr
	}
	return out
}

func loadPinsBatch(ctx context.Context, q db.Querier, msgIDs []int64) map[int64]map[string]any {
	out := make(map[int64]map[string]any)
	if len(msgIDs) == 0 {
		return out
	}
	ph := make([]string, len(msgIDs))
	args := make([]any, len(msgIDs))
	for i, id := range msgIDs {
		ph[i] = "?"
		args[i] = id
	}
	rows, err := q.QueryContext(ctx,
		`SELECT message_id, pinned_by, pinned_at FROM message_pins WHERE message_id IN (`+strings.Join(ph, ",")+`)`, args...)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var mid int64
		var by sql.NullInt64
		var at float64
		if rows.Scan(&mid, &by, &at) == nil {
			out[mid] = map[string]any{"at": at, "by": nullInt64Ptr(by)}
		}
	}
	return out
}

func loadMentionsBatch(ctx context.Context, q db.Querier, msgIDs []int64) map[int64][]int64 {
	out := make(map[int64][]int64)
	if len(msgIDs) == 0 {
		return out
	}
	ph := make([]string, len(msgIDs))
	args := make([]any, len(msgIDs))
	for i, id := range msgIDs {
		ph[i] = "?"
		args[i] = id
	}
	rows, err := q.QueryContext(ctx,
		`SELECT message_id, principal_id FROM message_mentions WHERE message_id IN (`+strings.Join(ph, ",")+`)`, args...)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var mid, pid int64
		if rows.Scan(&mid, &pid) == nil {
			out[mid] = append(out[mid], pid)
		}
	}
	return out
}

func GetMessage(ctx context.Context, q db.Querier, p auth.Principal, msgID int64) (map[string]any, error) {
	var cid int64
	if err := q.QueryRowContext(ctx, `SELECT channel_id FROM messages WHERE id = ?`, msgID).Scan(&cid); err != nil {
		return nil, NotFound("no such message")
	}
	c, err := requireReadableChannel(ctx, q, p, cid)
	if err != nil {
		return nil, NotFound("no such message")
	}
	msg, err := formatSingleMessage(ctx, q, p, msgID)
	if err != nil {
		return nil, err
	}
	msg["channel"] = map[string]any{"id": c.ID, "name": c.Name, "kind": c.Kind}
	return msg, nil
}

func ReadMessages(ctx context.Context, q db.Querier, p auth.Principal, channelID, after int64, limit int, before *int64, topLevel bool, thread *int64) (map[string]any, error) {
	if _, err := requireReadableChannel(ctx, q, p, channelID); err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = config.DefaultLimits.DefaultPageSize
	}
	if limit > config.DefaultLimits.MaxPageSize {
		limit = config.DefaultLimits.MaxPageSize
	}

	var rows *sql.Rows
	var err error
	reverse := false

	switch {
	case thread != nil:
		rows, err = q.QueryContext(ctx, `
			SELECT id, channel_id, seq, sender_id, body, reply_to, thread_id, attachments, request_id, created_at, edited_at, edit_rev
			FROM messages
			WHERE channel_id = ? AND (id = ? OR thread_id = ?)
			ORDER BY seq ASC LIMIT ?`, channelID, *thread, *thread, limit+1)
	case before != nil:
		reverse = true
		extra := ""
		if topLevel {
			extra = " AND thread_id IS NULL"
		}
		rows, err = q.QueryContext(ctx, `
			SELECT id, channel_id, seq, sender_id, body, reply_to, thread_id, attachments, request_id, created_at, edited_at, edit_rev
			FROM messages
			WHERE channel_id = ? AND seq < ?`+extra+`
			ORDER BY seq DESC LIMIT ?`, channelID, *before, limit+1)
	default:
		extra := ""
		if topLevel {
			extra = " AND thread_id IS NULL"
		}
		rows, err = q.QueryContext(ctx, `
			SELECT id, channel_id, seq, sender_id, body, reply_to, thread_id, attachments, request_id, created_at, edited_at, edit_rev
			FROM messages
			WHERE channel_id = ? AND seq > ?`+extra+`
			ORDER BY seq ASC LIMIT ?`, channelID, after, limit+1)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var raw []rawMessage
	for rows.Next() {
		rm, err := scanRawMessage(rows)
		if err != nil {
			return nil, err
		}
		raw = append(raw, rm)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	hasMore := len(raw) > limit
	if hasMore {
		raw = raw[:limit]
	}
	if reverse {
		slices.Reverse(raw)
	}

	// Enforce response byte budget.
	byteBudget := config.DefaultLimits.MaxPageBytes
	usedBytes := 0
	cut := len(raw)
	for i, m := range raw {
		usedBytes += len(m.Body) + 256
		if i > 0 && usedBytes > byteBudget {
			cut = i
			hasMore = true
			break
		}
	}
	raw = raw[:cut]

	formatted, err := formatMessages(ctx, q, p, raw, topLevel)
	if err != nil {
		return nil, err
	}
	nextCursor := after
	if len(raw) > 0 {
		if reverse {
			nextCursor = raw[0].Seq
		} else {
			nextCursor = raw[len(raw)-1].Seq
		}
	}
	return map[string]any{
		"messages":    formatted,
		"next_cursor": nextCursor,
		"has_more":    hasMore,
	}, nil
}

func ReadEdits(ctx context.Context, q db.Querier, p auth.Principal, channelID, editsAfter int64, limit int) (map[string]any, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT id, channel_id, seq, sender_id, body, reply_to, thread_id, attachments, request_id, created_at, edited_at, edit_rev
		FROM messages
		WHERE channel_id = ? AND edit_rev IS NOT NULL AND edit_rev > ?
		ORDER BY edit_rev ASC LIMIT ?`, channelID, editsAfter, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var raw []rawMessage
	for rows.Next() {
		rm, err := scanRawMessage(rows)
		if err != nil {
			return nil, err
		}
		raw = append(raw, rm)
	}
	formatted, err := formatMessages(ctx, q, p, raw, false)
	if err != nil {
		return nil, err
	}
	nextEditRev := editsAfter
	if len(raw) > 0 && raw[len(raw)-1].EditRev.Valid {
		nextEditRev = raw[len(raw)-1].EditRev.Int64
	}
	return map[string]any{
		"edits":          formatted,
		"next_edits_rev": nextEditRev,
	}, nil
}

// Activity returns messages relevant to `p`: mentions, DMs, replies in followed threads,
// and optionally all messages in `followChannels`.
// With `after != nil`: oldest-first cursor feed (for long-poll / SSE / agent loops).
// With `after == nil`: recent items + `next_cursor` pointing to the current max message ID.
func Activity(ctx context.Context, q db.Querier, p auth.Principal, limit int, after *int64, followChannels []int64, unreadOnly bool) (map[string]any, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	visibleIDs, err := VisibleChannelIDs(ctx, q, p)
	if err != nil {
		return nil, err
	}
	visSet := make(map[int64]bool, len(visibleIDs))
	for _, id := range visibleIDs {
		visSet[id] = true
	}
	followSet := make(map[int64]bool)
	for _, cid := range followChannels {
		if visSet[cid] {
			followSet[cid] = true
		}
	}

	var maxID int64
	_ = q.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM messages`).Scan(&maxID)

	if len(visibleIDs) == 0 {
		cur := maxID
		if after != nil {
			cur = *after
		}
		return map[string]any{"messages": []any{}, "next_cursor": cur, "has_more": false}, nil
	}

	// Build readable channel list + follow list.
	visPH := make([]string, len(visibleIDs))
	args := make([]any, 0, len(visibleIDs)+len(followSet)+8)
	for i, id := range visibleIDs {
		visPH[i] = "?"
		args = append(args, id)
	}

	where := []string{
		"m.channel_id IN (" + strings.Join(visPH, ",") + ")",
		"m.sender_id != ?",
	}
	args = append(args, p.ID)

	// Relevance condition: mention OR DM participant OR followed thread reply OR followed channel.
	relParts := []string{
		"EXISTS (SELECT 1 FROM message_mentions mm WHERE mm.message_id = m.id AND mm.principal_id = ?)",
		"(c.kind = 'dm' AND (EXISTS (SELECT 1 FROM channel_members cm WHERE cm.channel_id = c.id AND cm.principal_id = ?) OR EXISTS (SELECT 1 FROM dm_agents da WHERE da.channel_id = c.id AND da.agent_id = ?)))",
		`(m.thread_id IS NOT NULL AND (
			EXISTS (SELECT 1 FROM thread_subscriptions ts WHERE ts.thread_id = m.thread_id AND ts.principal_id = ? AND ts.subscribed = 1 AND m.seq > ts.after_seq)
			OR (
				NOT EXISTS (SELECT 1 FROM thread_subscriptions ts WHERE ts.thread_id = m.thread_id AND ts.principal_id = ? AND ts.subscribed = 0)
				AND EXISTS (SELECT 1 FROM messages pm WHERE (pm.id = m.thread_id OR pm.thread_id = m.thread_id) AND pm.sender_id = ?)
			)
		))`,
	}
	args = append(args, p.ID, p.ID, p.ID, p.ID, p.ID, p.ID)

	if len(followSet) > 0 {
		fPH := make([]string, 0, len(followSet))
		for cid := range followSet {
			fPH = append(fPH, "?")
			args = append(args, cid)
		}
		relParts = append(relParts, "m.channel_id IN ("+strings.Join(fPH, ",")+")")
	}
	where = append(where, "("+strings.Join(relParts, " OR ")+")")

	if unreadOnly {
		where = append(where, `m.seq > COALESCE((SELECT cr.last_read_seq FROM channel_reads cr WHERE cr.principal_id = ? AND cr.channel_id = m.channel_id), 0)`)
		args = append(args, p.ID)
	}

	orderDir := "DESC"
	if after != nil {
		where = append(where, "m.id > ?")
		args = append(args, *after)
		orderDir = "ASC"
	}

	query := `
		SELECT m.id, m.channel_id, m.seq, m.sender_id, m.body, m.reply_to, m.thread_id, m.attachments, m.request_id, m.created_at, m.edited_at, m.edit_rev,
		       c.name, c.kind,
		       EXISTS (SELECT 1 FROM message_mentions mm WHERE mm.message_id = m.id AND mm.principal_id = ?) AS is_mention,
		       COALESCE((SELECT cr.last_read_seq FROM channel_reads cr WHERE cr.principal_id = ? AND cr.channel_id = m.channel_id), 0) AS last_read
		FROM messages m
		JOIN channels c ON c.id = m.channel_id
		WHERE ` + strings.Join(where, " AND ") + `
		ORDER BY m.id ` + orderDir + ` LIMIT ?`
	finalArgs := make([]any, 0, len(args)+3)
	finalArgs = append(finalArgs, p.ID, p.ID)
	finalArgs = append(finalArgs, args...)
	finalArgs = append(finalArgs, limit+1)

	rows, err := q.QueryContext(ctx, query, finalArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type metaRow struct {
		raw       rawMessage
		chName    string
		chKind    string
		isMention bool
		lastRead  int64
	}
	var collected []metaRow
	for rows.Next() {
		var mr metaRow
		var isM int
		if err := rows.Scan(
			&mr.raw.ID, &mr.raw.ChannelID, &mr.raw.Seq, &mr.raw.SenderID, &mr.raw.Body,
			&mr.raw.ReplyTo, &mr.raw.ThreadID, &mr.raw.Attachments, &mr.raw.RequestID,
			&mr.raw.CreatedAt, &mr.raw.EditedAt, &mr.raw.EditRev,
			&mr.chName, &mr.chKind, &isM, &mr.lastRead,
		); err != nil {
			return nil, err
		}
		mr.isMention = isM != 0
		collected = append(collected, mr)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	hasMore := len(collected) > limit
	if hasMore {
		collected = collected[:limit]
	}

	raws := make([]rawMessage, len(collected))
	for i, mr := range collected {
		raws[i] = mr.raw
	}
	formatted, err := formatMessages(ctx, q, p, raws, false)
	if err != nil {
		return nil, err
	}

	for i, mr := range collected {
		reason := "channel"
		if mr.isMention {
			reason = "mention"
		} else if mr.chKind == "dm" {
			reason = "dm"
		} else if mr.raw.ThreadID.Valid {
			reason = "reply"
		}
		formatted[i]["reason"] = reason
		formatted[i]["unread"] = mr.raw.Seq > mr.lastRead
		formatted[i]["channel"] = map[string]any{
			"id":   mr.raw.ChannelID,
			"name": mr.chName,
			"kind": mr.chKind,
		}
		if !p.IsHuman() {
			formatted[i]["suggested_responder"] = computeSuggestedResponder(ctx, q, p, mr.raw, mr.chKind, mr.isMention)
		}
	}

	nextCursor := maxID
	if after != nil {
		if len(collected) > 0 {
			nextCursor = collected[len(collected)-1].raw.ID
		} else {
			nextCursor = maxID
			if nextCursor < *after {
				nextCursor = *after
			}
		}
	}
	return map[string]any{
		"messages":    formatted,
		"next_cursor": nextCursor,
		"has_more":    hasMore,
	}, nil
}

func computeSuggestedResponder(ctx context.Context, q db.Querier, agent auth.Principal, m rawMessage, chKind string, isMention bool) bool {
	if !m.ThreadID.Valid || chKind == "dm" {
		return false
	}
	// Only human replies in channel threads trigger suggested_responder.
	var senderType string
	if err := q.QueryRowContext(ctx, `SELECT identity_type FROM principals WHERE id = ?`, m.SenderID).Scan(&senderType); err != nil || senderType != "user" {
		return false
	}
	// If the reply mentions anyone explicitly, only mentioned agents are suggested.
	var anyMention int
	_ = q.QueryRowContext(ctx, `SELECT COUNT(1) FROM message_mentions WHERE message_id = ?`, m.ID).Scan(&anyMention)
	if anyMention > 0 {
		return isMention
	}
	// Unaddressed reply: if directly replying to this agent's reply, suggest this agent.
	if m.ReplyTo.Valid && m.ReplyTo.Int64 != m.ThreadID.Int64 {
		var targetSender int64
		if err := q.QueryRowContext(ctx, `SELECT sender_id FROM messages WHERE id = ?`, m.ReplyTo.Int64).Scan(&targetSender); err == nil && targetSender == agent.ID {
			return true
		}
	}
	// Otherwise suggest the last agent that posted in this thread before this message.
	var lastAgentID int64
	err := q.QueryRowContext(ctx, `
		SELECT m.sender_id FROM messages m
		JOIN principals pr ON pr.id = m.sender_id
		WHERE m.thread_id = ? AND m.id < ? AND pr.identity_type != 'user' AND pr.disabled = 0
		ORDER BY m.id DESC LIMIT 1`, m.ThreadID.Int64, m.ID).Scan(&lastAgentID)
	return err == nil && lastAgentID == agent.ID
}

// Search performs FTS5 search over readable messages with msgboard-style query filters:
// from:@name in:#channel is:reply by:agent by:human has:file
func Search(ctx context.Context, q db.Querier, p auth.Principal, rawQuery string, channelFilter, senderFilter *int64, sortMode string, limit, offset int) (map[string]any, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	visibleIDs, err := VisibleChannelIDs(ctx, q, p)
	if err != nil {
		return nil, err
	}
	if len(visibleIDs) == 0 {
		return map[string]any{"messages": []any{}, "total": 0, "next_offset": nil}, nil
	}

	// Parse filter tokens from query.
	var terms []string
	var fromHandle, inChannel, byType string
	var onlyReply, hasFile bool
	for _, tok := range splitSearchTokens(rawQuery) {
		low := strings.ToLower(tok)
		switch {
		case strings.HasPrefix(low, "from:"):
			fromHandle = strings.TrimPrefix(tok[5:], "@")
		case strings.HasPrefix(low, "in:"):
			inChannel = strings.TrimPrefix(tok[3:], "#")
		case low == "is:reply":
			onlyReply = true
		case low == "has:file":
			hasFile = true
		case low == "by:agent":
			byType = "agent"
		case low == "by:human" || low == "by:user":
			byType = "user"
		default:
			terms = append(terms, tok)
		}
	}

	visPH := make([]string, len(visibleIDs))
	args := make([]any, 0, len(visibleIDs)+8)
	for i, id := range visibleIDs {
		visPH[i] = "?"
		args = append(args, id)
	}

	fromClause := "FROM messages m JOIN channels c ON c.id = m.channel_id JOIN principals pr ON pr.id = m.sender_id"
	where := []string{"m.channel_id IN (" + strings.Join(visPH, ",") + ")"}

	ftsExpr := buildFTSQuery(terms)
	if ftsExpr != "" {
		fromClause = "FROM messages_fts f JOIN messages m ON m.id = f.rowid JOIN channels c ON c.id = m.channel_id JOIN principals pr ON pr.id = m.sender_id"
		where = append(where, "messages_fts MATCH ?")
		args = append(args, ftsExpr)
	}
	if channelFilter != nil {
		where = append(where, "m.channel_id = ?")
		args = append(args, *channelFilter)
	}
	if senderFilter != nil {
		where = append(where, "m.sender_id = ?")
		args = append(args, *senderFilter)
	}
	if fromHandle != "" {
		where = append(where, "(lower(pr.external_id) = lower(?) OR lower(COALESCE(pr.display_name,'')) = lower(?))")
		args = append(args, fromHandle, fromHandle)
	}
	if inChannel != "" {
		where = append(where, "lower(c.name) = lower(?)")
		args = append(args, inChannel)
	}
	if onlyReply {
		where = append(where, "m.thread_id IS NOT NULL")
	}
	if hasFile {
		where = append(where, "m.attachments IS NOT NULL AND m.attachments != '[]'")
	}
	if byType == "agent" {
		where = append(where, "pr.identity_type != 'user'")
	} else if byType == "user" {
		where = append(where, "pr.identity_type = 'user'")
	}

	whereSQL := " WHERE " + strings.Join(where, " AND ")
	var total int
	if err := q.QueryRowContext(ctx, "SELECT COUNT(1) "+fromClause+whereSQL, args...).Scan(&total); err != nil {
		return nil, BadRequest("invalid search query")
	}

	orderSQL := "ORDER BY m.id DESC"
	if sortMode == "relevance" && ftsExpr != "" {
		orderSQL = "ORDER BY bm25(messages_fts), m.id DESC"
	}
	selectArgs := append(append([]any{}, args...), limit, offset)
	rows, err := q.QueryContext(ctx, `
		SELECT m.id, m.channel_id, m.seq, m.sender_id, m.body, m.reply_to, m.thread_id, m.attachments, m.request_id, m.created_at, m.edited_at, m.edit_rev,
		       c.name, c.kind
		`+fromClause+whereSQL+` `+orderSQL+` LIMIT ? OFFSET ?`, selectArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var raws []rawMessage
	type chMeta struct{ name, kind string }
	var chs []chMeta
	for rows.Next() {
		var rm rawMessage
		var cn, ck string
		if err := rows.Scan(&rm.ID, &rm.ChannelID, &rm.Seq, &rm.SenderID, &rm.Body, &rm.ReplyTo, &rm.ThreadID,
			&rm.Attachments, &rm.RequestID, &rm.CreatedAt, &rm.EditedAt, &rm.EditRev, &cn, &ck); err != nil {
			return nil, err
		}
		raws = append(raws, rm)
		chs = append(chs, chMeta{cn, ck})
	}
	formatted, err := formatMessages(ctx, q, p, raws, false)
	if err != nil {
		return nil, err
	}
	for i := range formatted {
		formatted[i]["channel"] = map[string]any{
			"id":   raws[i].ChannelID,
			"name": chs[i].name,
			"kind": chs[i].kind,
		}
	}
	var nextOffset any
	if offset+len(formatted) < total {
		nextOffset = offset + len(formatted)
	}
	return map[string]any{
		"messages":    formatted,
		"total":       total,
		"next_offset": nextOffset,
	}, nil
}

func splitSearchTokens(q string) []string {
	var out []string
	var cur strings.Builder
	inQuotes := false
	for _, r := range q {
		switch {
		case r == '"':
			inQuotes = !inQuotes
			cur.WriteRune(r)
		case unicode.IsSpace(r) && !inQuotes:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func buildFTSQuery(terms []string) string {
	var parts []string
	for _, t := range terms {
		clean := strings.TrimSpace(strings.Trim(t, `"`))
		if clean == "" {
			continue
		}
		escaped := strings.ReplaceAll(clean, `"`, `""`)
		parts = append(parts, `"`+escaped+`"`)
	}
	return strings.Join(parts, " ")
}
