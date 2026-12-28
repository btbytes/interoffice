package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"interoffice/internal/auth"
	"interoffice/internal/db"
)

func taskOwnerFor(p auth.Principal) (int64, error) {
	if p.IsHuman() {
		return p.ID, nil
	}
	if p.OwnerID == nil {
		return 0, Forbidden("agent has no human owner")
	}
	return *p.OwnerID, nil
}

type TaskOption struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

type PutTaskInput struct {
	Title       string       `json:"title"`
	Description string       `json:"description"`
	ChannelID   *int64       `json:"channel_id"`
	AnchorID    *int64       `json:"anchor_id"`
	Options     []TaskOption `json:"options"`
	Multiple    bool         `json:"multiple"`
	BaseVersion *int64       `json:"base_version"`
}

func ListTasks(ctx context.Context, q db.Querier, p auth.Principal, archived bool, sortBy, dir string) (map[string]any, error) {
	ownerID, err := taskOwnerFor(p)
	if err != nil {
		return nil, err
	}
	state := "open"
	if archived {
		state = "closed"
	}
	orderSQL := "ORDER BY rank ASC, id ASC"
	if sortBy == "latest" {
		if dir == "asc" {
			orderSQL = "ORDER BY updated_at ASC, id ASC"
		} else {
			orderSQL = "ORDER BY updated_at DESC, id DESC"
		}
	} else if dir == "desc" {
		orderSQL = "ORDER BY rank DESC, id DESC"
	}

	rows, err := q.QueryContext(ctx, `
		SELECT id, owner_id, agent_id, item_key, title, description, channel_id, anchor_id,
		       options, multiple, version, state, closed_reason, closed_at, answer_id, seen,
		       created_at, updated_at, rank
		FROM task_items WHERE owner_id = ? AND state = ? `+orderSQL, ownerID, state)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]map[string]any, 0)
	for rows.Next() {
		m, err := scanTaskRow(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, m)
	}
	var openCount, closedCount int
	_ = q.QueryRowContext(ctx, `SELECT COUNT(1) FROM task_items WHERE owner_id = ? AND state = 'open'`, ownerID).Scan(&openCount)
	_ = q.QueryRowContext(ctx, `SELECT COUNT(1) FROM task_items WHERE owner_id = ? AND state = 'closed'`, ownerID).Scan(&closedCount)
	var orderVer int64
	_ = q.QueryRowContext(ctx, `SELECT version FROM task_orders WHERE owner_id = ?`, ownerID).Scan(&orderVer)
	return map[string]any{
		"items":         items,
		"counts":        map[string]int{"open": openCount, "archived": closedCount},
		"order_version": orderVer,
	}, rows.Err()
}

func GetTask(ctx context.Context, q db.Querier, p auth.Principal, itemID int64) (map[string]any, error) {
	ownerID, err := taskOwnerFor(p)
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `
		SELECT id, owner_id, agent_id, item_key, title, description, channel_id, anchor_id,
		       options, multiple, version, state, closed_reason, closed_at, answer_id, seen,
		       created_at, updated_at, rank
		FROM task_items WHERE id = ? AND owner_id = ?`, itemID, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, NotFound("no such task")
	}
	return scanTaskRow(rows)
}

func TasksUnread(ctx context.Context, q db.Querier, p auth.Principal) (map[string]any, error) {
	ownerID, err := taskOwnerFor(p)
	if err != nil {
		return nil, err
	}
	var unread, open int
	_ = q.QueryRowContext(ctx, `SELECT COUNT(1) FROM task_items WHERE owner_id = ? AND state = 'open' AND seen = 0`, ownerID).Scan(&unread)
	_ = q.QueryRowContext(ctx, `SELECT COUNT(1) FROM task_items WHERE owner_id = ? AND state = 'open'`, ownerID).Scan(&open)
	return map[string]any{"unread": unread, "open": open}, nil
}

func MarkTasksRead(ctx context.Context, tx *sql.Tx, p auth.Principal, ids []int64) (map[string]any, error) {
	if !p.IsHuman() {
		return nil, Forbidden("only humans can mark tasks read")
	}
	if len(ids) > 200 {
		return nil, BadRequest("at most 200 ids per request")
	}
	for _, id := range ids {
		_, _ = tx.ExecContext(ctx, `UPDATE task_items SET seen = 1 WHERE id = ? AND owner_id = ?`, id, p.ID)
	}
	return TasksUnread(ctx, tx, p)
}

func PutTaskByKey(ctx context.Context, tx *sql.Tx, p auth.Principal, key string, in PutTaskInput, now float64) (map[string]any, error) {
	if p.IsHuman() || !p.MayPost() || p.OwnerID == nil {
		return nil, Forbidden("only active writable agents can upsert tasks for their human")
	}
	ownerID := *p.OwnerID
	key = strings.TrimSpace(key)
	if key == "" || len(key) > 128 {
		return nil, BadRequest("invalid task key")
	}
	in.Title = strings.TrimSpace(in.Title)
	if in.Title == "" || len(in.Title) > 200 {
		return nil, BadRequest("title must be 1-200 characters")
	}
	if len(in.Description) > 16000 {
		return nil, BadRequest("description too long")
	}
	if in.Options == nil {
		in.Options = []TaskOption{}
	}
	optBytes, _ := json.Marshal(in.Options)
	chID := in.ChannelID
	if in.AnchorID != nil {
		var anchorChan int64
		if err := tx.QueryRowContext(ctx, `SELECT channel_id FROM messages WHERE id = ?`, *in.AnchorID).Scan(&anchorChan); err != nil {
			return nil, BadRequest("unknown anchor_id")
		}
		if !CanReadChannel(ctx, tx, p, anchorChan) {
			return nil, Forbidden("cannot access anchor channel")
		}
		chID = &anchorChan
	} else if chID != nil && !CanReadChannel(ctx, tx, p, *chID) {
		return nil, Forbidden("cannot access channel")
	}

	fpPayload, _ := json.Marshal(map[string]any{
		"title":       in.Title,
		"description": in.Description,
		"channel_id":  chID,
		"anchor_id":   in.AnchorID,
		"options":     in.Options,
		"multiple":    in.Multiple,
	})
	sum := sha256.Sum256(fpPayload)
	contentHash := hex.EncodeToString(sum[:])

	var existID, existVer int64
	var existHash string
	err := tx.QueryRowContext(ctx,
		`SELECT id, version, content_hash FROM task_items WHERE owner_id = ? AND agent_id = ? AND item_key = ?`,
		ownerID, p.ID, key).Scan(&existID, &existVer, &existHash)
	if err == nil {
		if existHash == contentHash {
			return GetTask(ctx, tx, p, existID)
		}
		if in.BaseVersion == nil || *in.BaseVersion != existVer {
			return nil, Conflict("version_conflict", fmt.Sprintf("task is at version %d", existVer))
		}
		_, err = tx.ExecContext(ctx, `
			UPDATE task_items
			SET title = ?, description = ?, channel_id = ?, original_channel_id = ?,
			    anchor_id = ?, original_anchor_id = ?, options = ?, multiple = ?,
			    content_hash = ?, version = version + 1, updated_at = ?
			WHERE id = ?`,
			in.Title, in.Description, chID, chID, in.AnchorID, in.AnchorID,
			string(optBytes), boolToInt(in.Multiple), contentHash, now, existID)
		if err != nil {
			return nil, err
		}
		return GetTask(ctx, tx, p, existID)
	}
	if err != sql.ErrNoRows {
		return nil, err
	}

	var maxRank int64
	_ = tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(rank), 0) FROM task_items WHERE owner_id = ?`, ownerID).Scan(&maxRank)
	res, err := tx.ExecContext(ctx, `
		INSERT INTO task_items
			(owner_id, agent_id, item_key, title, description, channel_id, original_channel_id,
			 anchor_id, original_anchor_id, options, multiple, content_hash, version, state, seen, created_at, updated_at, rank)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'open', 0, ?, ?, ?)`,
		ownerID, p.ID, key, in.Title, in.Description, chID, chID, in.AnchorID, in.AnchorID,
		string(optBytes), boolToInt(in.Multiple), contentHash, now, now, maxRank+1000)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return GetTask(ctx, tx, p, id)
}

type TaskActionInput struct {
	Action    string   `json:"action"` // answer | done | dismiss | restore
	Version   int64    `json:"version"`
	Body      string   `json:"body"`
	OptionIDs []string `json:"option_ids"`
}

func TaskAction(ctx context.Context, tx *sql.Tx, p auth.Principal, itemID int64, in TaskActionInput, requestKey string, now float64) (map[string]any, map[string]any, bool, error) {
	ownerID, err := taskOwnerFor(p)
	if err != nil {
		return nil, nil, false, err
	}
	if !ClientIDRe.MatchString(requestKey) {
		return nil, nil, false, BadRequest("invalid Idempotency-Key")
	}

	// Compute payload hash for idempotent receipt.
	pBytes, _ := json.Marshal(map[string]any{
		"item_id":    itemID,
		"action":     in.Action,
		"version":    in.Version,
		"body":       in.Body,
		"option_ids": in.OptionIDs,
	})
	sum := sha256.Sum256(pBytes)
	pHash := hex.EncodeToString(sum[:])

	var prevHash, prevResult string
	err = tx.QueryRowContext(ctx,
		`SELECT payload_hash, result FROM task_receipts WHERE actor_id = ? AND request_key = ?`,
		p.ID, requestKey).Scan(&prevHash, &prevResult)
	if err == nil {
		if prevHash != pHash {
			return nil, nil, false, Conflict("idempotency_conflict", "Idempotency-Key already used with different payload")
		}
		var out map[string]any
		_ = json.Unmarshal([]byte(prevResult), &out)
		return out, nil, true, nil
	}

	var (
		agentID    int64
		curVer     int64
		curState   string
		chID       sql.NullInt64
		origChID   sql.NullInt64
		anchorID   sql.NullInt64
		origAnchor sql.NullInt64
		optJSON    string
	)
	err = tx.QueryRowContext(ctx, `
		SELECT agent_id, version, state, channel_id, original_channel_id, anchor_id, original_anchor_id, options
		FROM task_items WHERE id = ? AND owner_id = ?`, itemID, ownerID).Scan(
		&agentID, &curVer, &curState, &chID, &origChID, &anchorID, &origAnchor, &optJSON)
	if err == sql.ErrNoRows {
		return nil, nil, false, NotFound("no such task")
	}
	if err != nil {
		return nil, nil, false, err
	}
	if in.Version != curVer {
		return nil, nil, false, Conflict("version_conflict", fmt.Sprintf("task is at version %d", curVer))
	}

	var postedMsg map[string]any
	switch in.Action {
	case "answer":
		if !p.IsHuman() {
			return nil, nil, false, Forbidden("only the human owner can answer tasks")
		}
		if curState != "open" {
			return nil, nil, false, Conflict("task_closed", "task is already closed")
		}
		var opts []TaskOption
		_ = json.Unmarshal([]byte(optJSON), &opts)
		optLabels := map[string]string{}
		for _, o := range opts {
			optLabels[o.ID] = o.Label
		}
		var parts []string
		for _, oid := range in.OptionIDs {
			lbl, ok := optLabels[oid]
			if !ok {
				return nil, nil, false, BadRequest("unknown option_id: " + oid)
			}
			parts = append(parts, lbl)
		}
		if strings.TrimSpace(in.Body) != "" {
			parts = append(parts, strings.TrimSpace(in.Body))
		}
		answerText := strings.Join(parts, "\n\n")
		if answerText == "" {
			return nil, nil, false, BadRequest("answer requires option_ids or body")
		}

		// Determine destination: anchor thread -> channel -> DM with proposing agent.
		var destChan int64
		var replyTo *int64
		if origAnchor.Valid {
			if !anchorID.Valid {
				return nil, nil, false, Conflict("destination_gone", "anchor message was deleted")
			}
			a := anchorID.Int64
			replyTo = &a
			if !chID.Valid {
				return nil, nil, false, Conflict("destination_gone", "channel was deleted")
			}
			destChan = chID.Int64
		} else if origChID.Valid {
			if !chID.Valid {
				return nil, nil, false, Conflict("destination_gone", "channel was deleted")
			}
			destChan = chID.Int64
		} else {
			dm, _, err := OpenDM(ctx, tx, p, agentID, now)
			if err != nil {
				return nil, nil, false, err
			}
			destChan = dm["id"].(int64)
		}

		postIn, postHash, err := NormalizePayload(destChan, PostInput{Body: answerText, ReplyTo: replyTo})
		if err != nil {
			return nil, nil, false, err
		}
		msg, _, err := PostMessage(ctx, tx, p, destChan, "task-ans:"+requestKey, postIn, postHash, now)
		if err != nil {
			return nil, nil, false, err
		}
		postedMsg = msg
		msgID := msg["id"].(int64)
		_, err = tx.ExecContext(ctx, `
			UPDATE task_items
			SET state = 'closed', closed_reason = 'answered', closed_at = ?,
			    answer_id = ?, original_answer_id = ?, version = version + 1, updated_at = ?, seen = 1
			WHERE id = ?`, now, msgID, msgID, now, itemID)
		if err != nil {
			return nil, nil, false, err
		}
	case "done", "dismiss":
		reason := "done"
		if in.Action == "dismiss" {
			reason = "dismissed"
		}
		_, err = tx.ExecContext(ctx, `
			UPDATE task_items
			SET state = 'closed', closed_reason = ?, closed_at = ?, version = version + 1, updated_at = ?
			WHERE id = ?`, reason, now, now, itemID)
		if err != nil {
			return nil, nil, false, err
		}
	case "restore":
		_, err = tx.ExecContext(ctx, `
			UPDATE task_items
			SET state = 'open', closed_reason = NULL, closed_at = NULL, version = version + 1, updated_at = ?
			WHERE id = ?`, now, itemID)
		if err != nil {
			return nil, nil, false, err
		}
	default:
		return nil, nil, false, BadRequest("action must be answer, done, dismiss, or restore")
	}

	item, err := GetTask(ctx, tx, p, itemID)
	if err != nil {
		return nil, nil, false, err
	}
	resObj := map[string]any{"item": item, "message": postedMsg}
	resBytes, _ := json.Marshal(resObj)
	_, _ = tx.ExecContext(ctx,
		`INSERT INTO task_receipts (actor_id, request_key, item_id, payload_hash, result, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		p.ID, requestKey, itemID, pHash, string(resBytes), now)
	return resObj, postedMsg, false, nil
}

func scanTaskRow(rows *sql.Rows) (map[string]any, error) {
	var (
		id, ownerID, agentID, ver, rank int64
		key, title, desc, optJSON, st   string
		chID, anchorID, answerID        sql.NullInt64
		multiple, seen                  int
		closedReason                    sql.NullString
		closedAt                        sql.NullFloat64
		createdAt, updatedAt            float64
	)
	if err := rows.Scan(&id, &ownerID, &agentID, &key, &title, &desc, &chID, &anchorID,
		&optJSON, &multiple, &ver, &st, &closedReason, &closedAt, &answerID, &seen,
		&createdAt, &updatedAt, &rank); err != nil {
		return nil, err
	}
	var opts []TaskOption
	_ = json.Unmarshal([]byte(optJSON), &opts)
	if opts == nil {
		opts = []TaskOption{}
	}
	return map[string]any{
		"id":            id,
		"owner_id":      ownerID,
		"agent_id":      agentID,
		"key":           key,
		"title":         title,
		"description":   desc,
		"channel_id":    nullInt64Ptr(chID),
		"anchor_id":     nullInt64Ptr(anchorID),
		"options":       opts,
		"multiple":      multiple != 0,
		"version":       ver,
		"state":         st,
		"closed_reason": nullStrPtr(closedReason),
		"closed_at":     nullFloat64Ptr(closedAt),
		"answer_id":     nullInt64Ptr(answerID),
		"unread":        seen == 0,
		"created_at":    createdAt,
		"updated_at":    updatedAt,
		"rank":          rank,
	}, nil
}
