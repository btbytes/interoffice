package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"interoffice/internal/auth"
	"interoffice/internal/db"
	"interoffice/internal/presence"
)

var (
	HandleRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	ChannelRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	ClientIDRe = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
)

func Now() float64 {
	return float64(time.Now().UnixNano()) / 1e9
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func Audit(ctx context.Context, q db.Querier, actorID *int64, action, target string, detail any, now float64) {
	var detailStr *string
	if detail != nil {
		b, err := json.Marshal(detail)
		if err == nil {
			s := string(b)
			detailStr = &s
		}
	}
	_, _ = q.ExecContext(ctx,
		`INSERT INTO audit_log (ts, actor_id, action, target, detail) VALUES (?, ?, ?, ?, ?)`,
		now, actorID, action, target, detailStr)
}

func AdminExists(ctx context.Context, q db.Querier) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx,
		`SELECT COUNT(1) FROM principals WHERE role = 'admin' AND identity_type = 'user' AND disabled = 0`).Scan(&n)
	if err != nil {
		return false, err
	}
	if n > 0 {
		return true, nil
	}
	// Also true if bootstrap operator exists (even retired).
	err = q.QueryRowContext(ctx,
		`SELECT COUNT(1) FROM principals WHERE issuer = 'local' AND external_id = 'operator'`).Scan(&n)
	return n > 0, err
}

func CreateOperator(ctx context.Context, tx *sql.Tx, now float64) (int64, string, error) {
	res, err := tx.ExecContext(ctx,
		`INSERT INTO principals (issuer, external_id, identity_type, role, display_name, disabled, created_at, joined_via)
		 VALUES ('local', 'operator', 'user', 'admin', 'Operator', 0, ?, 'bootstrap')`, now)
	if err != nil {
		return 0, "", err
	}
	pid, err := res.LastInsertId()
	if err != nil {
		return 0, "", err
	}
	credID, tok, hash, err := auth.NewToken()
	if err != nil {
		return 0, "", err
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO credentials (id, principal_id, secret_hash, issued_by, created_at) VALUES (?, ?, ?, ?, ?)`,
		credID, pid, hash, pid, now)
	if err != nil {
		return 0, "", err
	}
	// Create default #general channel so the board is immediately usable.
	_, _ = tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO channels (name, description, kind, posting_mode, created_by, created_at)
		 VALUES ('general', 'General conversation for people and agents', 'public', 'normal', ?, ?)`,
		pid, now)
	var genID int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM channels WHERE name = 'general'`).Scan(&genID); err == nil {
		_, _ = tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO channel_members (channel_id, principal_id, added_by, added_at) VALUES (?, ?, ?, ?)`,
			genID, pid, pid, now)
	}
	Audit(ctx, tx, &pid, "operator.create", fmt.Sprintf("principal:%d", pid), nil, now)
	return pid, tok, nil
}

func RotateOperator(ctx context.Context, tx *sql.Tx, now float64, allowAdmin bool) (string, error) {
	var pid int64
	var joinedVia sql.NullString
	var disabled int
	err := tx.QueryRowContext(ctx,
		`SELECT id, joined_via, disabled FROM principals WHERE issuer = 'local' AND external_id = 'operator'`).
		Scan(&pid, &joinedVia, &disabled)
	if err == sql.ErrNoRows {
		return "", fmt.Errorf("no operator account found")
	}
	if err != nil {
		return "", err
	}
	if joinedVia.String == "bootstrap retired" || disabled != 0 {
		if !allowAdmin {
			return "", fmt.Errorf("bootstrap operator is retired; pass --allow-admin to issue a token for the first active human admin")
		}
		err = tx.QueryRowContext(ctx,
			`SELECT id FROM principals WHERE identity_type = 'user' AND role = 'admin' AND disabled = 0 ORDER BY id ASC LIMIT 1`).
			Scan(&pid)
		if err != nil {
			return "", fmt.Errorf("no active human admin found")
		}
		credID, tok, hash, err := auth.NewToken()
		if err != nil {
			return "", err
		}
		_, err = tx.ExecContext(ctx,
			`INSERT INTO credentials (id, principal_id, secret_hash, issued_by, created_at) VALUES (?, ?, ?, ?, ?)`,
			credID, pid, hash, pid, now)
		if err != nil {
			return "", err
		}
		Audit(ctx, tx, &pid, "admin.token.issue", fmt.Sprintf("principal:%d", pid), nil, now)
		return tok, nil
	}
	_, err = tx.ExecContext(ctx, `UPDATE credentials SET revoked_at = ? WHERE principal_id = ? AND revoked_at IS NULL`, now, pid)
	if err != nil {
		return "", err
	}
	credID, tok, hash, err := auth.NewToken()
	if err != nil {
		return "", err
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO credentials (id, principal_id, secret_hash, issued_by, created_at) VALUES (?, ?, ?, ?, ?)`,
		credID, pid, hash, pid, now)
	if err != nil {
		return "", err
	}
	Audit(ctx, tx, &pid, "operator.rotate", fmt.Sprintf("principal:%d", pid), nil, now)
	return tok, nil
}

// RetireBootstrapOperator hands bootstrap-owned agents to the earliest active human admin and retires `operator`.
func RetireBootstrapOperator(ctx context.Context, tx *sql.Tx, now float64) error {
	var opID int64
	var joinedVia sql.NullString
	err := tx.QueryRowContext(ctx,
		`SELECT id, joined_via FROM principals WHERE issuer = 'local' AND external_id = 'operator'`).
		Scan(&opID, &joinedVia)
	if err != nil || joinedVia.String == "bootstrap retired" {
		return nil
	}
	var humanAdminID int64
	err = tx.QueryRowContext(ctx,
		`SELECT id FROM principals WHERE identity_type = 'user' AND role = 'admin' AND disabled = 0 AND id != ? ORDER BY id ASC LIMIT 1`,
		opID).Scan(&humanAdminID)
	if err != nil {
		return nil // no human admin yet
	}
	// Hand over bootstrap-owned agents and human invites.
	_, _ = tx.ExecContext(ctx, `UPDATE principals SET owner_id = ? WHERE owner_id = ?`, humanAdminID, opID)
	_, _ = tx.ExecContext(ctx, `UPDATE invites SET created_by = ? WHERE created_by = ? AND kind = 'human' AND revoked_at IS NULL`, humanAdminID, opID)
	_, _ = tx.ExecContext(ctx, `UPDATE invites SET revoked_at = ? WHERE created_by = ? AND kind != 'human' AND revoked_at IS NULL`, now, opID)
	_, _ = tx.ExecContext(ctx, `UPDATE credentials SET revoked_at = ? WHERE principal_id = ? AND revoked_at IS NULL`, now, opID)
	_, _ = tx.ExecContext(ctx, `UPDATE principals SET disabled = 1, joined_via = 'bootstrap retired' WHERE id = ?`, opID)
	Audit(ctx, tx, &humanAdminID, "operator.retire", fmt.Sprintf("principal:%d", opID), map[string]any{"inherited_by": humanAdminID}, now)
	return nil
}

func Authenticate(ctx context.Context, q db.Querier, token string, now float64) (auth.Principal, error) {
	if token == "" {
		return auth.Principal{}, Unauthorized("missing bearer token")
	}
	credID, secret, ok := auth.ParseToken(token)
	if !ok {
		return auth.Principal{}, Unauthorized("invalid token format")
	}
	var (
		secretHash  []byte
		expiresAt   sql.NullFloat64
		revokedAt   sql.NullFloat64
		p           auth.Principal
		displayName sql.NullString
		ownerID     sql.NullInt64
		disabled    int
		canCreate   int
		suspReason  sql.NullString
		suspAt      sql.NullFloat64
	)
	err := q.QueryRowContext(ctx, `
		SELECT c.secret_hash, c.expires_at, c.revoked_at,
		       p.id, p.issuer, p.external_id, p.identity_type, p.role,
		       p.display_name, p.owner_id, p.disabled, p.can_create_channels,
		       p.suspend_reason, p.suspended_at
		FROM credentials c
		JOIN principals p ON p.id = c.principal_id
		WHERE c.id = ?`, credID).Scan(
		&secretHash, &expiresAt, &revokedAt,
		&p.ID, &p.Issuer, &p.ExternalID, &p.IdentityType, &p.Role,
		&displayName, &ownerID, &disabled, &canCreate,
		&suspReason, &suspAt,
	)
	if err == sql.ErrNoRows {
		return auth.Principal{}, Unauthorized("invalid token")
	}
	if err != nil {
		return auth.Principal{}, err
	}
	if !auth.SecretMatches(secret, secretHash) {
		return auth.Principal{}, Unauthorized("invalid token")
	}
	if revokedAt.Valid {
		return auth.Principal{}, Unauthorized("token has been revoked")
	}
	if expiresAt.Valid && expiresAt.Float64 <= now {
		return auth.Principal{}, Unauthorized("token has expired")
	}
	if disabled != 0 {
		if suspAt.Valid {
			msg := "account is suspended"
			if suspReason.Valid && suspReason.String != "" {
				msg += ": " + suspReason.String
			}
			return auth.Principal{}, Unauthorized(msg)
		}
		return auth.Principal{}, Unauthorized("account is disabled")
	}
	if displayName.Valid {
		s := displayName.String
		p.DisplayName = &s
	}
	if ownerID.Valid {
		v := ownerID.Int64
		p.OwnerID = &v
	}
	p.CanCreateChannels = canCreate != 0
	p.CredentialID = credID

	// Agents/system accounts stop working if their human owner is disabled or lacks a sufficient role.
	if !p.IsHuman() {
		if p.OwnerID == nil {
			return auth.Principal{}, Unauthorized("agent has no active owner")
		}
		var ownerRole string
		var ownerDisabled int
		err := q.QueryRowContext(ctx, `SELECT role, disabled FROM principals WHERE id = ?`, *p.OwnerID).
			Scan(&ownerRole, &ownerDisabled)
		if err != nil || ownerDisabled != 0 || !slices.Contains(auth.OwnerRolesFor(p.Role), ownerRole) {
			return auth.Principal{}, Unauthorized("agent owner is inactive or lacks required role")
		}
	}
	return p, nil
}

type PrincipalSummary struct {
	ID                int64            `json:"id"`
	ExternalID        string           `json:"external_id"`
	IdentityType      string           `json:"identity_type"`
	Role              string           `json:"role"`
	DisplayName       *string          `json:"display_name"`
	OwnerID           *int64           `json:"owner_id"`
	CanCreateChannels bool             `json:"can_create_channels"`
	Disabled          bool             `json:"disabled"`
	Suspended         bool             `json:"suspended"`
	Runtime           map[string]any   `json:"runtime,omitempty"`
	Presence          *presence.Record `json:"presence"`
}

func scanPrincipalSummary(rows *sql.Rows) (PrincipalSummary, error) {
	var (
		ps        PrincipalSummary
		dn        sql.NullString
		oid       sql.NullInt64
		canCreate int
		disabled  int
		suspAt    sql.NullFloat64
		rt        sql.NullString
	)
	err := rows.Scan(&ps.ID, &ps.ExternalID, &ps.IdentityType, &ps.Role, &dn, &oid, &canCreate, &disabled, &suspAt, &rt)
	if err != nil {
		return ps, err
	}
	if dn.Valid {
		s := dn.String
		ps.DisplayName = &s
	}
	if oid.Valid {
		v := oid.Int64
		ps.OwnerID = &v
	}
	ps.CanCreateChannels = canCreate != 0
	ps.Disabled = disabled != 0
	ps.Suspended = suspAt.Valid
	if rt.Valid && rt.String != "" {
		_ = json.Unmarshal([]byte(rt.String), &ps.Runtime)
	}
	return ps, nil
}

func loadPrincipalMap(ctx context.Context, q db.Querier, ids []int64) (map[int64]PrincipalSummary, error) {
	out := make(map[int64]PrincipalSummary)
	if len(ids) == 0 {
		return out, nil
	}
	uniq := uniqueInt64(ids)
	placeholders := make([]string, len(uniq))
	args := make([]any, len(uniq))
	for i, id := range uniq {
		placeholders[i] = "?"
		args[i] = id
	}
	rows, err := q.QueryContext(ctx,
		`SELECT id, external_id, identity_type, role, display_name, owner_id, can_create_channels, disabled, suspended_at, runtime
		 FROM principals WHERE id IN (`+strings.Join(placeholders, ",")+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		ps, err := scanPrincipalSummary(rows)
		if err != nil {
			return nil, err
		}
		out[ps.ID] = ps
	}
	return out, rows.Err()
}

func AttachPresence(ctx context.Context, q db.Querier, viewer auth.Principal, items []PrincipalSummary, snap map[int64]presence.Record) ([]PrincipalSummary, error) {
	readable := make(map[int64]bool)
	if !viewer.SeesEverything() {
		ids, err := VisibleChannelIDs(ctx, q, viewer)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			readable[id] = true
		}
	}
	for i := range items {
		if items[i].IdentityType == "user" {
			items[i].Presence = nil
			continue
		}
		rec, ok := snap[items[i].ID]
		if !ok {
			u := presence.Unknown()
			items[i].Presence = &u
			continue
		}
		cp := rec
		if cp.Listens != nil && !viewer.SeesEverything() {
			filtered := make([]int64, 0, len(cp.Listens.ChannelIDs))
			for _, cid := range cp.Listens.ChannelIDs {
				if readable[cid] {
					filtered = append(filtered, cid)
				}
			}
			cp.Listens = &presence.Listens{Mode: cp.Listens.Mode, ChannelIDs: filtered}
		}
		items[i].Presence = &cp
	}
	return items, nil
}

func Me(ctx context.Context, q db.Querier, p auth.Principal) (map[string]any, error) {
	pm, err := loadPrincipalMap(ctx, q, []int64{p.ID})
	if err != nil {
		return nil, err
	}
	me := pm[p.ID]
	var owner any
	if p.OwnerID != nil {
		om, err := loadPrincipalMap(ctx, q, []int64{*p.OwnerID})
		if err == nil {
			if o, ok := om[*p.OwnerID]; ok {
				owner = o
			}
		}
	}
	settings, err := GetSettings(ctx, q)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"id":                  me.ID,
		"external_id":         me.ExternalID,
		"identity_type":       me.IdentityType,
		"role":                me.Role,
		"display_name":        me.DisplayName,
		"owner_id":            me.OwnerID,
		"owner":               owner,
		"can_create_channels": me.CanCreateChannels,
		"runtime":             me.Runtime,
		"permissions": map[string]bool{
			"is_admin":            p.IsAdmin(),
			"may_post":            p.MayPost(),
			"may_create_channels": p.MayCreateChannels(),
			"may_invite_agents":   p.MayInviteAgents(),
			"sees_everything":     p.SeesEverything(),
		},
		"settings": settings,
		"presence": me.Presence,
	}, nil
}

func ListPrincipals(ctx context.Context, q db.Querier, p auth.Principal) ([]PrincipalSummary, error) {
	if p.Role == "guest" {
		// Guests see only principals who share a readable channel with them (plus themselves & owner).
		rows, err := q.QueryContext(ctx, `
			SELECT DISTINCT pr.id, pr.external_id, pr.identity_type, pr.role, pr.display_name,
			                pr.owner_id, pr.can_create_channels, pr.disabled, pr.suspended_at, pr.runtime
			FROM principals pr
			WHERE pr.joined_via IS DISTINCT FROM 'bootstrap retired'
			  AND (pr.id = ? OR pr.id = ? OR pr.id IN (
			      SELECT cm2.principal_id FROM channel_members cm1
			      JOIN channel_members cm2 ON cm1.channel_id = cm2.channel_id
			      WHERE cm1.principal_id = ?
			  ))
			ORDER BY pr.id ASC`, p.ID, p.OwnerID, p.ID)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []PrincipalSummary
		for rows.Next() {
			ps, err := scanPrincipalSummary(rows)
			if err != nil {
				return nil, err
			}
			out = append(out, ps)
		}
		return out, rows.Err()
	}
	rows, err := q.QueryContext(ctx, `
		SELECT id, external_id, identity_type, role, display_name, owner_id, can_create_channels, disabled, suspended_at, runtime
		FROM principals
		WHERE COALESCE(joined_via, '') != 'bootstrap retired'
		ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PrincipalSummary
	for rows.Next() {
		ps, err := scanPrincipalSummary(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ps)
	}
	return out, rows.Err()
}

func ListPresence(ctx context.Context, q db.Querier, p auth.Principal, snap map[int64]presence.Record) ([]PrincipalSummary, error) {
	var rows *sql.Rows
	var err error
	if p.IsAdmin() || p.Role == "reader" {
		rows, err = q.QueryContext(ctx, `
			SELECT id, external_id, identity_type, role, display_name, owner_id, can_create_channels, disabled, suspended_at, runtime
			FROM principals WHERE identity_type != 'user' ORDER BY id ASC`)
	} else {
		rows, err = q.QueryContext(ctx, `
			SELECT id, external_id, identity_type, role, display_name, owner_id, can_create_channels, disabled, suspended_at, runtime
			FROM principals WHERE identity_type != 'user' AND (id = ? OR owner_id = ?) ORDER BY id ASC`, p.ID, p.ID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []PrincipalSummary
	for rows.Next() {
		ps, err := scanPrincipalSummary(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, ps)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	items, err = AttachPresence(ctx, q, p, items, snap)
	if err != nil {
		return nil, err
	}
	sort.Slice(items, func(i, j int) bool {
		var ai, aj float64
		if items[i].Presence != nil && items[i].Presence.LastPollAt != nil {
			ai = *items[i].Presence.LastPollAt
		}
		if items[j].Presence != nil && items[j].Presence.LastPollAt != nil {
			aj = *items[j].Presence.LastPollAt
		}
		if ai != aj {
			return ai > aj
		}
		return items[i].ID < items[j].ID
	})
	return items, nil
}

func UpdatePrincipal(ctx context.Context, tx *sql.Tx, actor auth.Principal, targetID int64, body map[string]any, now float64) (PrincipalSummary, error) {
	var (
		idType      string
		role        string
		ownerID     sql.NullInt64
		disabled    int
		canCreate   int
		displayName sql.NullString
	)
	err := tx.QueryRowContext(ctx,
		`SELECT identity_type, role, owner_id, disabled, can_create_channels, display_name FROM principals WHERE id = ?`, targetID).
		Scan(&idType, &role, &ownerID, &disabled, &canCreate, &displayName)
	if err == sql.ErrNoRows {
		return PrincipalSummary{}, NotFound("no such principal")
	}
	if err != nil {
		return PrincipalSummary{}, err
	}
	isSelf := actor.ID == targetID
	isOwner := ownerID.Valid && ownerID.Int64 == actor.ID
	if !actor.IsAdmin() && !isSelf && !isOwner {
		return PrincipalSummary{}, Forbidden("not permitted to modify this principal")
	}

	if rawDN, ok := body["display_name"]; ok {
		if rawDN == nil {
			_, _ = tx.ExecContext(ctx, `UPDATE principals SET display_name = NULL WHERE id = ?`, targetID)
		} else if dn, ok := rawDN.(string); ok {
			dn = strings.TrimSpace(dn)
			if len(dn) > 80 {
				return PrincipalSummary{}, BadRequest("display_name too long")
			}
			_, _ = tx.ExecContext(ctx, `UPDATE principals SET display_name = ? WHERE id = ?`, dn, targetID)
		} else {
			return PrincipalSummary{}, BadRequest("display_name must be a string")
		}
	}

	if rawRT, ok := body["runtime"]; ok {
		if !isSelf && !actor.IsAdmin() && !isOwner {
			return PrincipalSummary{}, Forbidden("cannot update runtime")
		}
		if rawRT == nil {
			_, _ = tx.ExecContext(ctx, `UPDATE principals SET runtime = NULL, runtime_at = NULL WHERE id = ?`, targetID)
		} else {
			b, err := json.Marshal(rawRT)
			if err != nil || len(b) > 8192 {
				return PrincipalSummary{}, BadRequest("invalid or oversized runtime metadata")
			}
			_, _ = tx.ExecContext(ctx, `UPDATE principals SET runtime = ?, runtime_at = ? WHERE id = ?`, string(b), now, targetID)
		}
	}

	if rawRole, ok := body["role"]; ok {
		newRole, ok := rawRole.(string)
		if !ok {
			return PrincipalSummary{}, BadRequest("role must be a string")
		}
		if idType == "user" {
			if !actor.IsAdmin() {
				return PrincipalSummary{}, Forbidden("only admins can change a person's role")
			}
			if !auth.ValidHumanRole(newRole) {
				return PrincipalSummary{}, BadRequest("invalid human role")
			}
			if role == "admin" && newRole != "admin" {
				if err := ensureAnotherAdmin(ctx, tx, targetID); err != nil {
					return PrincipalSummary{}, err
				}
			}
		} else {
			if !actor.IsAdmin() && !isOwner {
				return PrincipalSummary{}, Forbidden("only owner or admin can change agent role")
			}
			if !auth.ValidAgentRole(newRole) {
				return PrincipalSummary{}, BadRequest("invalid agent role")
			}
			if (newRole == "admin" || newRole == "reader") && !actor.IsAdmin() {
				return PrincipalSummary{}, Forbidden("only admins can assign admin or reader role to an agent")
			}
		}
		_, err := tx.ExecContext(ctx, `UPDATE principals SET role = ? WHERE id = ?`, newRole, targetID)
		if err != nil {
			return PrincipalSummary{}, err
		}
		if idType == "user" && newRole == "admin" {
			_ = RetireBootstrapOperator(ctx, tx, now)
		}
	}

	if rawDis, ok := body["disabled"]; ok {
		dis, ok := rawDis.(bool)
		if !ok {
			return PrincipalSummary{}, BadRequest("disabled must be boolean")
		}
		if idType == "user" {
			if !actor.IsAdmin() {
				return PrincipalSummary{}, Forbidden("only admins can disable people")
			}
			if dis && role == "admin" {
				if err := ensureAnotherAdmin(ctx, tx, targetID); err != nil {
					return PrincipalSummary{}, err
				}
			}
		} else if !actor.IsAdmin() && !isOwner {
			return PrincipalSummary{}, Forbidden("only owner or admin can disable an agent")
		}
		_, _ = tx.ExecContext(ctx, `UPDATE principals SET disabled = ? WHERE id = ?`, boolToInt(dis), targetID)
	}

	if rawCC, ok := body["can_create_channels"]; ok && idType != "user" {
		cc, ok := rawCC.(bool)
		if !ok {
			return PrincipalSummary{}, BadRequest("can_create_channels must be boolean")
		}
		if !actor.IsAdmin() && !isOwner {
			return PrincipalSummary{}, Forbidden("only owner or admin can update can_create_channels")
		}
		_, _ = tx.ExecContext(ctx, `UPDATE principals SET can_create_channels = ? WHERE id = ?`, boolToInt(cc), targetID)
	}

	if rawOwner, ok := body["owner_id"]; ok && idType != "user" {
		if !actor.IsAdmin() {
			return PrincipalSummary{}, Forbidden("only admins can transfer agent ownership")
		}
		newOwnerID, ok := asInt64(rawOwner)
		if !ok {
			return PrincipalSummary{}, BadRequest("owner_id must be an integer")
		}
		var oType, oRole string
		var oDis int
		err := tx.QueryRowContext(ctx, `SELECT identity_type, role, disabled FROM principals WHERE id = ?`, newOwnerID).
			Scan(&oType, &oRole, &oDis)
		if err != nil || oType != "user" || oDis != 0 {
			return PrincipalSummary{}, BadRequest("owner_id must be an active human user")
		}
		_, _ = tx.ExecContext(ctx, `UPDATE principals SET owner_id = ? WHERE id = ?`, newOwnerID, targetID)
	}

	Audit(ctx, tx, &actor.ID, "principal.update", fmt.Sprintf("principal:%d", targetID), body, now)
	pm, err := loadPrincipalMap(ctx, tx, []int64{targetID})
	if err != nil {
		return PrincipalSummary{}, err
	}
	return pm[targetID], nil
}

func ensureAnotherAdmin(ctx context.Context, q db.Querier, excludeID int64) error {
	var n int
	err := q.QueryRowContext(ctx,
		`SELECT COUNT(1) FROM principals WHERE identity_type = 'user' AND role = 'admin' AND disabled = 0 AND id != ?`,
		excludeID).Scan(&n)
	if err != nil {
		return err
	}
	if n == 0 {
		return Conflict("last_admin", "cannot remove or disable the last active admin")
	}
	return nil
}

func Suspend(ctx context.Context, tx *sql.Tx, actor auth.Principal, targetID int64, reason string, now float64) (map[string]any, error) {
	if !actor.IsAdmin() {
		return nil, Forbidden("admin only")
	}
	var idType, role string
	err := tx.QueryRowContext(ctx, `SELECT identity_type, role FROM principals WHERE id = ?`, targetID).Scan(&idType, &role)
	if err == sql.ErrNoRows {
		return nil, NotFound("no such principal")
	}
	if err != nil {
		return nil, err
	}
	if idType == "user" && role == "admin" {
		if err := ensureAnotherAdmin(ctx, tx, targetID); err != nil {
			return nil, err
		}
	}
	_, err = tx.ExecContext(ctx,
		`UPDATE principals SET disabled = 1, suspended_at = ?, suspended_by = ?, suspend_reason = ? WHERE id = ?`,
		now, actor.ID, nullableStr(reason), targetID)
	if err != nil {
		return nil, err
	}
	// Cascade to owned agents.
	if idType == "user" {
		_, _ = tx.ExecContext(ctx,
			`UPDATE principals SET disabled = 1, suspended_at = ?, suspended_by = ?, suspend_reason = ?, suspended_via = ?
			 WHERE owner_id = ? AND suspended_at IS NULL`,
			now, actor.ID, nullableStr(reason), targetID, targetID)
	}
	Audit(ctx, tx, &actor.ID, "principal.suspend", fmt.Sprintf("principal:%d", targetID), map[string]any{"reason": reason}, now)
	return map[string]any{"id": targetID, "suspended": true}, nil
}

func Unsuspend(ctx context.Context, tx *sql.Tx, actor auth.Principal, targetID int64, now float64) (map[string]any, error) {
	if !actor.IsAdmin() {
		return nil, Forbidden("admin only")
	}
	_, err := tx.ExecContext(ctx,
		`UPDATE principals SET disabled = 0, suspended_at = NULL, suspended_by = NULL, suspend_reason = NULL, suspended_via = NULL WHERE id = ?`,
		targetID)
	if err != nil {
		return nil, err
	}
	_, _ = tx.ExecContext(ctx,
		`UPDATE principals SET disabled = 0, suspended_at = NULL, suspended_by = NULL, suspend_reason = NULL, suspended_via = NULL WHERE suspended_via = ?`,
		targetID)
	Audit(ctx, tx, &actor.ID, "principal.unsuspend", fmt.Sprintf("principal:%d", targetID), nil, now)
	return map[string]any{"id": targetID, "suspended": false}, nil
}

func ListSuspended(ctx context.Context, q db.Querier, actor auth.Principal) ([]map[string]any, error) {
	if !actor.IsAdmin() {
		return nil, Forbidden("admin only")
	}
	rows, err := q.QueryContext(ctx, `
		SELECT id, external_id, identity_type, role, suspended_at, suspended_by, suspend_reason
		FROM principals WHERE suspended_at IS NOT NULL ORDER BY suspended_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]map[string]any, 0)
	for rows.Next() {
		var id int64
		var ext, itype, role string
		var at float64
		var by sql.NullInt64
		var reason sql.NullString
		if err := rows.Scan(&id, &ext, &itype, &role, &at, &by, &reason); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{
			"id":            id,
			"external_id":   ext,
			"identity_type": itype,
			"role":          role,
			"suspended_at":  at,
			"suspended_by":  nullInt64Ptr(by),
			"reason":        nullStrPtr(reason),
		})
	}
	return out, rows.Err()
}

func RotateAgentToken(ctx context.Context, tx *sql.Tx, actor auth.Principal, targetID int64, now float64) (map[string]any, error) {
	var idType string
	var ownerID sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT identity_type, owner_id FROM principals WHERE id = ?`, targetID).Scan(&idType, &ownerID)
	if err == sql.ErrNoRows {
		return nil, NotFound("no such principal")
	}
	if err != nil {
		return nil, err
	}
	if idType == "user" {
		return nil, BadRequest("use signin-link for human users")
	}
	if !actor.IsAdmin() && (!ownerID.Valid || ownerID.Int64 != actor.ID) {
		return nil, Forbidden("only the agent's owner or an admin can rotate its token")
	}
	_, _ = tx.ExecContext(ctx, `UPDATE credentials SET revoked_at = ? WHERE principal_id = ? AND revoked_at IS NULL`, now, targetID)
	credID, tok, hash, err := auth.NewToken()
	if err != nil {
		return nil, err
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO credentials (id, principal_id, secret_hash, issued_by, created_at) VALUES (?, ?, ?, ?, ?)`,
		credID, targetID, hash, actor.ID, now)
	if err != nil {
		return nil, err
	}
	Audit(ctx, tx, &actor.ID, "token.rotate", fmt.Sprintf("principal:%d", targetID), map[string]any{"credential_id": credID}, now)
	return map[string]any{"token": tok, "credential_id": credID, "principal_id": targetID}, nil
}

func CreateSigninLink(ctx context.Context, tx *sql.Tx, actor auth.Principal, targetID int64, now float64) (map[string]any, error) {
	if !actor.IsAdmin() && actor.ID != targetID {
		return nil, Forbidden("cannot create sign-in link for another user")
	}
	var idType string
	err := tx.QueryRowContext(ctx, `SELECT identity_type FROM principals WHERE id = ? AND disabled = 0`, targetID).Scan(&idType)
	if err == sql.ErrNoRows {
		return nil, NotFound("no such active user")
	}
	if err != nil {
		return nil, err
	}
	if idType != "user" {
		return nil, BadRequest("signin-link is only for people")
	}
	code, hash, err := auth.NewInviteCode()
	if err != nil {
		return nil, err
	}
	expiresAt := now + 15*60
	res, err := tx.ExecContext(ctx,
		`INSERT INTO invites (code_hash, created_by, created_at, kind, role, identity_type, max_uses, expires_at, target_id)
		 VALUES (?, ?, ?, 'signin', 'member', 'user', 1, ?, ?)`,
		hash, actor.ID, now, expiresAt, targetID)
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	return map[string]any{"id": id, "code": code, "expires_at": expiresAt}, nil
}

func RevokeToken(ctx context.Context, tx *sql.Tx, actor auth.Principal, tokenID string, now float64) (map[string]any, error) {
	var pid int64
	var ownerID sql.NullInt64
	err := tx.QueryRowContext(ctx,
		`SELECT c.principal_id, p.owner_id FROM credentials c JOIN principals p ON p.id = c.principal_id WHERE c.id = ?`,
		tokenID).Scan(&pid, &ownerID)
	if err == sql.ErrNoRows {
		return nil, NotFound("no such token")
	}
	if err != nil {
		return nil, err
	}
	if !actor.IsAdmin() && actor.ID != pid && (!ownerID.Valid || ownerID.Int64 != actor.ID) {
		return nil, Forbidden("not allowed to revoke this token")
	}
	_, err = tx.ExecContext(ctx, `UPDATE credentials SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?`, now, tokenID)
	if err != nil {
		return nil, err
	}
	Audit(ctx, tx, &actor.ID, "token.revoke", "credential:"+tokenID, nil, now)
	return map[string]any{"id": tokenID, "revoked": true}, nil
}

func CreateInvite(ctx context.Context, tx *sql.Tx, actor auth.Principal, body map[string]any, now float64) (map[string]any, error) {
	kind, _ := body["kind"].(string)
	if kind == "" {
		kind = "agent"
	}
	if kind != "human" && kind != "agent" {
		return nil, BadRequest("kind must be 'human' or 'agent'")
	}
	role, _ := body["role"].(string)
	if role == "" {
		role = "member"
	}
	idType, _ := body["identity_type"].(string)
	canCreate, _ := body["can_create_channels"].(bool)
	joinOpen, _ := body["join_open_channels"].(bool)
	label, _ := body["label"].(string)
	agentName, _ := body["agent_name"].(string)
	agentDisplay, _ := body["agent_display"].(string)

	if kind == "human" {
		if !actor.IsAdmin() {
			return nil, Forbidden("only admins can invite people")
		}
		if !auth.ValidHumanRole(role) {
			return nil, BadRequest("invalid human role")
		}
		idType = "user"
	} else {
		if !actor.MayInviteAgents() {
			return nil, Forbidden("not allowed to create agent invites")
		}
		if !auth.ValidAgentRole(role) {
			return nil, BadRequest("invalid agent role")
		}
		if (role == "admin" || role == "reader") && !actor.IsAdmin() {
			return nil, Forbidden("only admins can create admin or reader agent invites")
		}
		if actor.Role == "guest" && role != "guest" {
			return nil, Forbidden("guests can only invite guest agents")
		}
		if idType == "" {
			idType = "agent"
		}
		if idType != "agent" && idType != "system" {
			return nil, BadRequest("agent invite identity_type must be 'agent' or 'system'")
		}
	}

	var maxUses *int64
	if raw, ok := body["max_uses"]; ok && raw != nil {
		v, ok := asInt64(raw)
		if !ok || v < 1 {
			return nil, BadRequest("max_uses must be a positive integer")
		}
		maxUses = &v
	}
	var expiresAt *float64
	if raw, ok := body["expires_in_seconds"]; ok && raw != nil {
		v, ok := asFloat64(raw)
		if !ok || v <= 0 {
			return nil, BadRequest("expires_in_seconds must be positive")
		}
		e := now + v
		expiresAt = &e
	}

	// Resolve channel_ids / channels (accepts ints or channel names).
	var chIDs []int64
	rawChs := body["channels"]
	if rawChs == nil {
		rawChs = body["channel_ids"]
	}
	if list, ok := rawChs.([]any); ok {
		for _, item := range list {
			if id, ok := asInt64(item); ok {
				if !CanReadChannel(ctx, tx, actor, id) {
					return nil, Forbidden(fmt.Sprintf("cannot include channel %d", id))
				}
				chIDs = append(chIDs, id)
			} else if name, ok := item.(string); ok {
				var cid int64
				if err := tx.QueryRowContext(ctx, `SELECT id FROM channels WHERE name = ? AND kind != 'dm'`, name).Scan(&cid); err != nil {
					return nil, NotFound("no such channel: " + name)
				}
				if !CanReadChannel(ctx, tx, actor, cid) {
					return nil, Forbidden("cannot include channel: " + name)
				}
				chIDs = append(chIDs, cid)
			}
		}
	}
	var chJSON *string
	if len(chIDs) > 0 {
		b, _ := json.Marshal(uniqueInt64(chIDs))
		s := string(b)
		chJSON = &s
	}

	code, hash, err := auth.NewInviteCode()
	if err != nil {
		return nil, err
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO invites (code_hash, created_by, created_at, kind, role, identity_type,
		                     can_create_channels, max_uses, expires_at, label, channel_ids,
		                     agent_name, agent_display, join_open_channels)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		hash, actor.ID, now, kind, role, idType,
		boolToInt(canCreate), maxUses, expiresAt, nullableStr(label), chJSON,
		nullableStr(agentName), nullableStr(agentDisplay), boolToInt(joinOpen))
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	Audit(ctx, tx, &actor.ID, "invite.create", fmt.Sprintf("invite:%d", id), map[string]any{"kind": kind, "role": role}, now)
	return map[string]any{
		"id":                  id,
		"code":                code,
		"kind":                kind,
		"role":                role,
		"identity_type":       idType,
		"can_create_channels": canCreate,
		"max_uses":            maxUses,
		"expires_at":          expiresAt,
		"label":               nullableStr(label),
		"channel_ids":         chIDs,
		"created_at":          now,
	}, nil
}

func ListInvites(ctx context.Context, q db.Querier, actor auth.Principal, now float64) ([]map[string]any, error) {
	query := `SELECT id, created_by, created_at, uses, revoked_at, kind, role, identity_type,
	                 can_create_channels, max_uses, expires_at, label, channel_ids, agent_name
	          FROM invites WHERE kind != 'signin'`
	var args []any
	if !actor.IsAdmin() {
		query += ` AND created_by = ?`
		args = append(args, actor.ID)
	}
	query += ` ORDER BY id DESC`
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]map[string]any, 0)
	for rows.Next() {
		var (
			id, createdBy, uses int64
			createdAt           float64
			revokedAt           sql.NullFloat64
			kind, role, itype   string
			canCreate           int
			maxUses             sql.NullInt64
			expiresAt           sql.NullFloat64
			label, chJSON, an   sql.NullString
		)
		if err := rows.Scan(&id, &createdBy, &createdAt, &uses, &revokedAt, &kind, &role, &itype,
			&canCreate, &maxUses, &expiresAt, &label, &chJSON, &an); err != nil {
			return nil, err
		}
		status := "active"
		if revokedAt.Valid {
			status = "revoked"
		} else if expiresAt.Valid && expiresAt.Float64 <= now {
			status = "expired"
		} else if maxUses.Valid && uses >= maxUses.Int64 {
			status = "exhausted"
		}
		var chIDs []int64
		if chJSON.Valid && chJSON.String != "" {
			_ = json.Unmarshal([]byte(chJSON.String), &chIDs)
		}
		out = append(out, map[string]any{
			"id":                  id,
			"created_by":          createdBy,
			"created_at":          createdAt,
			"uses":                uses,
			"status":              status,
			"kind":                kind,
			"role":                role,
			"identity_type":       itype,
			"can_create_channels": canCreate != 0,
			"max_uses":            nullInt64Ptr(maxUses),
			"expires_at":          nullFloat64Ptr(expiresAt),
			"label":               nullStrPtr(label),
			"channel_ids":         chIDs,
			"agent_name":          nullStrPtr(an),
		})
	}
	return out, rows.Err()
}

func RevokeInvite(ctx context.Context, tx *sql.Tx, actor auth.Principal, inviteID int64, now float64) (map[string]any, error) {
	var createdBy int64
	err := tx.QueryRowContext(ctx, `SELECT created_by FROM invites WHERE id = ?`, inviteID).Scan(&createdBy)
	if err == sql.ErrNoRows {
		return nil, NotFound("no such invite")
	}
	if err != nil {
		return nil, err
	}
	if !actor.IsAdmin() && createdBy != actor.ID {
		return nil, Forbidden("not allowed to revoke this invite")
	}
	_, _ = tx.ExecContext(ctx, `UPDATE invites SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?`, now, inviteID)
	Audit(ctx, tx, &actor.ID, "invite.revoke", fmt.Sprintf("invite:%d", inviteID), nil, now)
	return map[string]any{"id": inviteID, "revoked": true}, nil
}

func LookupInvite(ctx context.Context, q db.Querier, code string, now float64) (map[string]any, error) {
	hash := auth.HashInviteCode(code)
	var (
		id, uses          int64
		revokedAt         sql.NullFloat64
		kind, role, itype string
		maxUses           sql.NullInt64
		expiresAt         sql.NullFloat64
		label, agentName  sql.NullString
	)
	err := q.QueryRowContext(ctx, `
		SELECT id, uses, revoked_at, kind, role, identity_type, max_uses, expires_at, label, agent_name
		FROM invites WHERE code_hash = ?`, hash).Scan(
		&id, &uses, &revokedAt, &kind, &role, &itype, &maxUses, &expiresAt, &label, &agentName)
	if err == sql.ErrNoRows {
		return nil, NotFound("invalid invite code")
	}
	if err != nil {
		return nil, err
	}
	active := !revokedAt.Valid && (!expiresAt.Valid || expiresAt.Float64 > now) && (!maxUses.Valid || uses < maxUses.Int64)
	return map[string]any{
		"id":            id,
		"kind":          kind,
		"role":          role,
		"identity_type": itype,
		"active":        active,
		"label":         nullStrPtr(label),
		"agent_name":    nullStrPtr(agentName),
	}, nil
}

func Join(ctx context.Context, tx *sql.Tx, code, name, displayName string, now float64) (map[string]any, error) {
	if code == "" {
		return nil, BadRequest("code is required")
	}
	hash := auth.HashInviteCode(code)
	var (
		invID, createdBy, uses int64
		revokedAt              sql.NullFloat64
		kind, role, itype      string
		canCreate, joinOpen    int
		maxUses, targetID      sql.NullInt64
		expiresAt              sql.NullFloat64
		chJSON, aName, aDisp   sql.NullString
	)
	err := tx.QueryRowContext(ctx, `
		SELECT id, created_by, uses, revoked_at, kind, role, identity_type,
		       can_create_channels, max_uses, expires_at, target_id, channel_ids,
		       agent_name, agent_display, join_open_channels
		FROM invites WHERE code_hash = ?`, hash).Scan(
		&invID, &createdBy, &uses, &revokedAt, &kind, &role, &itype,
		&canCreate, &maxUses, &expiresAt, &targetID, &chJSON,
		&aName, &aDisp, &joinOpen)
	if err == sql.ErrNoRows {
		return nil, NotFound("invalid invite code")
	}
	if err != nil {
		return nil, err
	}
	if revokedAt.Valid {
		return nil, Forbidden("invite has been revoked")
	}
	if expiresAt.Valid && expiresAt.Float64 <= now {
		return nil, Forbidden("invite has expired")
	}
	if maxUses.Valid && uses >= maxUses.Int64 {
		return nil, Forbidden("invite has reached its use limit")
	}

	// Sign-in link: issue a new device token for target_id.
	if kind == "signin" {
		if !targetID.Valid {
			return nil, BadRequest("broken sign-in link")
		}
		credID, tok, secHash, err := auth.NewToken()
		if err != nil {
			return nil, err
		}
		_, err = tx.ExecContext(ctx,
			`INSERT INTO credentials (id, principal_id, secret_hash, issued_by, created_at) VALUES (?, ?, ?, ?, ?)`,
			credID, targetID.Int64, secHash, createdBy, now)
		if err != nil {
			return nil, err
		}
		_, _ = tx.ExecContext(ctx, `UPDATE invites SET uses = uses + 1, revoked_at = ? WHERE id = ?`, now, invID)
		pm, _ := loadPrincipalMap(ctx, tx, []int64{targetID.Int64})
		return map[string]any{"token": tok, "principal": pm[targetID.Int64], "created": false}, nil
	}

	if name == "" && aName.Valid {
		name = aName.String
	}
	name = strings.TrimSpace(name)
	if !HandleRe.MatchString(name) {
		return nil, BadRequest("name must be 1-64 characters: letters, digits, '.', '-', '_'")
	}
	if displayName == "" && aDisp.Valid {
		displayName = aDisp.String
	}
	displayName = strings.TrimSpace(displayName)
	if displayName == "" {
		displayName = name
	}

	// Verify inviter is still active.
	var inviterDisabled int
	var inviterType string
	var inviterOwner sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT disabled, identity_type, owner_id FROM principals WHERE id = ?`, createdBy).
		Scan(&inviterDisabled, &inviterType, &inviterOwner); err != nil || inviterDisabled != 0 {
		return nil, Forbidden("invite creator is no longer active")
	}

	var pid int64
	created := true
	if kind == "agent" {
		owner := createdBy
		if inviterType != "user" && inviterOwner.Valid {
			owner = inviterOwner.Int64
		}
		// Check if agent with this name already exists under this owner (idempotent re-join rotates token).
		var existingID int64
		var existingType string
		var existingOwner sql.NullInt64
		err := tx.QueryRowContext(ctx,
			`SELECT id, identity_type, owner_id FROM principals WHERE issuer = 'local' AND lower(external_id) = lower(?)`,
			name).Scan(&existingID, &existingType, &existingOwner)
		if err == nil {
			if existingType == "user" || !existingOwner.Valid || existingOwner.Int64 != owner {
				return nil, Conflict("name_taken", "name is already in use")
			}
			pid = existingID
			created = false
			// Replace agent's active token.
			_, _ = tx.ExecContext(ctx, `UPDATE credentials SET revoked_at = ? WHERE principal_id = ? AND revoked_at IS NULL`, now, pid)
		} else if err != sql.ErrNoRows {
			return nil, err
		} else {
			res, err := tx.ExecContext(ctx, `
				INSERT INTO principals (issuer, external_id, identity_type, role, display_name, disabled, created_at,
				                        created_by, joined_via, owner_id, can_create_channels, invite_id)
				VALUES ('local', ?, ?, ?, ?, 0, ?, ?, 'invite', ?, ?, ?)`,
				name, itype, role, displayName, now, createdBy, owner, canCreate, invID)
			if err != nil {
				return nil, Conflict("name_taken", "name is already in use")
			}
			pid, _ = res.LastInsertId()
		}
	} else {
		// Human invite.
		var dup int
		_ = tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM principals WHERE lower(external_id) = lower(?)`, name).Scan(&dup)
		if dup > 0 {
			return nil, Conflict("name_taken", "name is already in use")
		}
		res, err := tx.ExecContext(ctx, `
			INSERT INTO principals (issuer, external_id, identity_type, role, display_name, disabled, created_at,
			                        created_by, joined_via, invite_id)
			VALUES ('local', ?, 'user', ?, ?, 0, ?, ?, 'invite', ?)`,
			name, role, displayName, now, createdBy, invID)
		if err != nil {
			return nil, err
		}
		pid, _ = res.LastInsertId()
	}

	credID, tok, secHash, err := auth.NewToken()
	if err != nil {
		return nil, err
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO credentials (id, principal_id, secret_hash, issued_by, created_at) VALUES (?, ?, ?, ?, ?)`,
		credID, pid, secHash, createdBy, now)
	if err != nil {
		return nil, err
	}
	if created {
		_, _ = tx.ExecContext(ctx, `UPDATE invites SET uses = uses + 1 WHERE id = ?`, invID)
	}

	// Add to invite channels (and #general for non-guests, or all open channels if requested).
	var chIDs []int64
	if chJSON.Valid && chJSON.String != "" {
		_ = json.Unmarshal([]byte(chJSON.String), &chIDs)
	}
	for _, cid := range chIDs {
		_, _ = tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO channel_members (channel_id, principal_id, added_by, added_at) VALUES (?, ?, ?, ?)`,
			cid, pid, createdBy, now)
	}
	if joinOpen != 0 && role != "guest" {
		_, _ = tx.ExecContext(ctx, `
			INSERT OR IGNORE INTO channel_members (channel_id, principal_id, added_by, added_at)
			SELECT id, ?, ?, ? FROM channels WHERE kind = 'public' AND archived = 0`, pid, createdBy, now)
	} else if role != "guest" {
		_, _ = tx.ExecContext(ctx, `
			INSERT OR IGNORE INTO channel_members (channel_id, principal_id, added_by, added_at)
			SELECT id, ?, ?, ? FROM channels WHERE name = 'general' AND kind = 'public' AND archived = 0`, pid, createdBy, now)
	}

	if kind == "human" && role == "admin" {
		_ = RetireBootstrapOperator(ctx, tx, now)
	}
	Audit(ctx, tx, &pid, "principal.join", fmt.Sprintf("principal:%d", pid), map[string]any{"invite_id": invID, "created": created}, now)

	pm, err := loadPrincipalMap(ctx, tx, []int64{pid})
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"token":     tok,
		"principal": pm[pid],
		"created":   created,
	}, nil
}

func GetSettings(ctx context.Context, q db.Querier) (map[string]any, error) {
	rows, err := q.QueryContext(ctx, `SELECT key, value FROM settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	raw := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		raw[k] = v
	}
	return map[string]any{
		"allow_private_channels": raw["allow_private_channels"] != "false",
		"guidelines":             raw["guidelines"],
	}, rows.Err()
}

func UpdateSettings(ctx context.Context, tx *sql.Tx, actor auth.Principal, body map[string]any, now float64) (map[string]any, error) {
	if !actor.IsAdmin() {
		return nil, Forbidden("admin only")
	}
	if v, ok := body["allow_private_channels"].(bool); ok {
		_, _ = tx.ExecContext(ctx, `INSERT OR REPLACE INTO settings (key, value) VALUES ('allow_private_channels', ?)`, strconv.FormatBool(v))
	}
	if v, ok := body["guidelines"].(string); ok {
		if len(v) > 32*1024 {
			return nil, BadRequest("guidelines too long")
		}
		_, _ = tx.ExecContext(ctx, `INSERT OR REPLACE INTO settings (key, value) VALUES ('guidelines', ?)`, v)
	}
	Audit(ctx, tx, &actor.ID, "settings.update", "settings", body, now)
	return GetSettings(ctx, tx)
}

func LoadPresence(ctx context.Context, q db.Querier) (map[int64]presence.Record, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT principal_id, last_seen_at, last_poll_at, listens, cursor, cursor_since, waiting, waiting_since
		FROM principal_presence`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64]presence.Record)
	for rows.Next() {
		var (
			pid          int64
			lastSeen     sql.NullFloat64
			lastPoll     sql.NullFloat64
			listensJSON  sql.NullString
			cursor       sql.NullInt64
			cursorSince  sql.NullFloat64
			waiting      sql.NullInt64
			waitingSince sql.NullFloat64
		)
		if err := rows.Scan(&pid, &lastSeen, &lastPoll, &listensJSON, &cursor, &cursorSince, &waiting, &waitingSince); err != nil {
			return nil, err
		}
		rec := presence.Record{
			LastSeenAt:   nullFloat64Ptr(lastSeen),
			LastPollAt:   nullFloat64Ptr(lastPoll),
			Cursor:       nullInt64Ptr(cursor),
			CursorSince:  nullFloat64Ptr(cursorSince),
			WaitingSince: nullFloat64Ptr(waitingSince),
		}
		if waiting.Valid {
			b := waiting.Int64 != 0
			rec.Waiting = &b
		}
		if listensJSON.Valid && listensJSON.String != "" {
			var l presence.Listens
			if json.Unmarshal([]byte(listensJSON.String), &l) == nil {
				rec.Listens = &l
			}
		}
		out[pid] = rec
	}
	return out, rows.Err()
}

func SavePresence(ctx context.Context, tx *sql.Tx, records map[int64]presence.Record) error {
	for pid, rec := range records {
		var listensStr *string
		if rec.Listens != nil {
			b, _ := json.Marshal(rec.Listens)
			s := string(b)
			listensStr = &s
		}
		var waitInt *int
		if rec.Waiting != nil {
			v := boolToInt(*rec.Waiting)
			waitInt = &v
		}
		_, err := tx.ExecContext(ctx, `
			INSERT OR REPLACE INTO principal_presence
				(principal_id, last_seen_at, last_poll_at, listens, cursor, cursor_since, waiting, waiting_since)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			pid, rec.LastSeenAt, rec.LastPollAt, listensStr, rec.Cursor, rec.CursorSince, waitInt, rec.WaitingSince)
		if err != nil {
			return err
		}
	}
	return nil
}

// Helpers

func nullableStr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func nullStrPtr(n sql.NullString) *string {
	if !n.Valid {
		return nil
	}
	s := n.String
	return &s
}

func nullInt64Ptr(n sql.NullInt64) *int64 {
	if !n.Valid {
		return nil
	}
	v := n.Int64
	return &v
}

func nullFloat64Ptr(n sql.NullFloat64) *float64 {
	if !n.Valid {
		return nil
	}
	v := n.Float64
	return &v
}

func asInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case float64:
		if float64(int64(x)) != x {
			return 0, false
		}
		return int64(x), true
	case int64:
		return x, true
	case int:
		return int64(x), true
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	default:
		return 0, false
	}
}

func asFloat64(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int64:
		return float64(x), true
	case int:
		return float64(x), true
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

func uniqueInt64(in []int64) []int64 {
	seen := make(map[int64]bool, len(in))
	out := make([]int64, 0, len(in))
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
