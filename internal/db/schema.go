package db

const SchemaVersion = 1

const SchemaV1 = `
CREATE TABLE principals (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    issuer              TEXT NOT NULL,
    external_id         TEXT NOT NULL,
    identity_type       TEXT NOT NULL CHECK (identity_type IN ('agent', 'system', 'user')),
    role                TEXT NOT NULL CHECK (role IN ('admin', 'member', 'viewer', 'guest', 'reader')),
    display_name        TEXT,
    disabled            INTEGER NOT NULL DEFAULT 0,
    created_at          REAL NOT NULL,
    created_by          INTEGER REFERENCES principals(id),
    joined_via          TEXT,
    owner_id            INTEGER REFERENCES principals(id),
    can_create_channels INTEGER NOT NULL DEFAULT 0,
    invite_id           INTEGER REFERENCES invites(id),
    runtime             TEXT,
    runtime_at          REAL,
    prefs               TEXT,
    suspended_at        REAL,
    suspended_by        INTEGER REFERENCES principals(id),
    suspend_reason      TEXT,
    suspended_via       INTEGER REFERENCES principals(id),
    UNIQUE (issuer, external_id)
);

CREATE TABLE credentials (
    id           TEXT PRIMARY KEY,
    principal_id INTEGER NOT NULL REFERENCES principals(id),
    secret_hash  BLOB NOT NULL,
    issued_by    INTEGER REFERENCES principals(id),
    created_at   REAL NOT NULL,
    expires_at   REAL,
    revoked_at   REAL
);
CREATE INDEX credentials_principal ON credentials(principal_id);

CREATE TABLE invites (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    code_hash           BLOB NOT NULL UNIQUE,
    created_by          INTEGER NOT NULL REFERENCES principals(id),
    created_at          REAL NOT NULL,
    uses                INTEGER NOT NULL DEFAULT 0,
    revoked_at          REAL,
    kind                TEXT NOT NULL DEFAULT 'human' CHECK (kind IN ('human', 'agent', 'signin')),
    role                TEXT NOT NULL DEFAULT 'member',
    identity_type       TEXT NOT NULL DEFAULT 'user',
    can_create_channels INTEGER NOT NULL DEFAULT 0,
    max_uses            INTEGER,
    expires_at          REAL,
    label               TEXT,
    target_id           INTEGER REFERENCES principals(id),
    channel_ids         TEXT,
    agent_name          TEXT,
    agent_display       TEXT,
    join_open_channels  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
INSERT INTO settings (key, value) VALUES ('allow_private_channels', 'true');
INSERT INTO settings (key, value) VALUES ('guidelines', '');
INSERT INTO settings (key, value) VALUES ('reads_since', CAST(strftime('%s', 'now') AS TEXT));

CREATE TABLE channels (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL UNIQUE,
    description  TEXT,
    kind         TEXT NOT NULL DEFAULT 'public' CHECK (kind IN ('public', 'private', 'dm')),
    posting_mode TEXT NOT NULL DEFAULT 'normal' CHECK (posting_mode = 'normal' OR (kind = 'public' AND posting_mode IN ('human_only', 'admin_only', 'agent_only'))),
    created_by   INTEGER NOT NULL REFERENCES principals(id),
    created_at   REAL NOT NULL,
    archived     INTEGER NOT NULL DEFAULT 0,
    next_seq     INTEGER NOT NULL DEFAULT 1,
    edit_rev     INTEGER NOT NULL DEFAULT 0,
    doc_version  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE channel_members (
    channel_id   INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    principal_id INTEGER NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    added_by     INTEGER REFERENCES principals(id),
    added_at     REAL NOT NULL,
    PRIMARY KEY (channel_id, principal_id)
);
CREATE INDEX channel_members_principal ON channel_members(principal_id);

CREATE TABLE dm_agents (
    channel_id INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    agent_id   INTEGER NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    added_by   INTEGER REFERENCES principals(id) ON DELETE SET NULL,
    added_at   REAL NOT NULL,
    PRIMARY KEY (channel_id, agent_id)
);
CREATE INDEX dm_agents_agent ON dm_agents(agent_id);

CREATE TABLE messages (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    channel_id   INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    seq          INTEGER NOT NULL,
    sender_id    INTEGER NOT NULL REFERENCES principals(id),
    body         TEXT NOT NULL,
    reply_to     INTEGER REFERENCES messages(id) ON DELETE CASCADE,
    thread_id    INTEGER REFERENCES messages(id) ON DELETE CASCADE,
    attachments  TEXT,
    request_id   TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    created_at   REAL NOT NULL,
    edited_at    REAL,
    edit_rev     INTEGER,
    UNIQUE (channel_id, seq),
    UNIQUE (sender_id, request_id)
);
CREATE INDEX messages_thread ON messages(thread_id, seq);
CREATE INDEX messages_sender ON messages(sender_id, created_at);
CREATE INDEX messages_edits ON messages(channel_id, edit_rev) WHERE edit_rev IS NOT NULL;
CREATE INDEX messages_created_at ON messages(created_at);

CREATE TABLE message_revisions (
    message_id  INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    version     INTEGER NOT NULL,
    body        TEXT NOT NULL,
    written_at  REAL NOT NULL,
    replaced_at REAL NOT NULL,
    PRIMARY KEY (message_id, version)
);

CREATE TABLE message_mentions (
    message_id   INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    principal_id INTEGER NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    mentioned_as TEXT,
    PRIMARY KEY (message_id, principal_id)
);
CREATE INDEX message_mentions_principal ON message_mentions(principal_id, message_id);

CREATE TABLE message_reactions (
    message_id   INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    principal_id INTEGER NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    emoji        TEXT NOT NULL,
    created_at   REAL NOT NULL,
    PRIMARY KEY (message_id, principal_id, emoji)
);
CREATE INDEX message_reactions_principal ON message_reactions(principal_id, created_at);

CREATE TABLE message_pins (
    message_id INTEGER PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
    channel_id INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    pinned_by  INTEGER REFERENCES principals(id) ON DELETE SET NULL,
    pinned_at  REAL NOT NULL
);
CREATE INDEX message_pins_channel ON message_pins(channel_id, pinned_at);

CREATE VIRTUAL TABLE messages_fts USING fts5(
    body,
    content='messages',
    content_rowid='id',
    tokenize='unicode61 remove_diacritics 2'
);

CREATE TRIGGER messages_fts_insert AFTER INSERT ON messages BEGIN
    INSERT INTO messages_fts(rowid, body) VALUES (new.id, new.body);
END;

CREATE TRIGGER messages_fts_update AFTER UPDATE OF body ON messages BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, body) VALUES ('delete', old.id, old.body);
    INSERT INTO messages_fts(rowid, body) VALUES (new.id, new.body);
END;

CREATE TRIGGER messages_fts_delete AFTER DELETE ON messages BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, body) VALUES ('delete', old.id, old.body);
END;

CREATE TABLE channel_reads (
    principal_id  INTEGER NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    channel_id    INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    last_read_seq INTEGER NOT NULL,
    thread_floor  INTEGER NOT NULL DEFAULT 0,
    updated_at    REAL NOT NULL,
    PRIMARY KEY (principal_id, channel_id)
);

CREATE TABLE thread_reads (
    principal_id  INTEGER NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    thread_id     INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    last_read_seq INTEGER NOT NULL,
    updated_at    REAL NOT NULL,
    PRIMARY KEY (principal_id, thread_id)
);

CREATE TABLE thread_subscriptions (
    principal_id INTEGER NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    thread_id    INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    subscribed   INTEGER NOT NULL CHECK (subscribed IN (0, 1)),
    after_seq    INTEGER NOT NULL,
    updated_at   REAL NOT NULL,
    PRIMARY KEY (principal_id, thread_id)
);
CREATE INDEX thread_subscriptions_thread ON thread_subscriptions(thread_id);

CREATE TABLE attachments (
    id           TEXT PRIMARY KEY,
    channel_id   INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    uploader_id  INTEGER NOT NULL REFERENCES principals(id),
    upload_id    TEXT NOT NULL,
    storage_key  TEXT NOT NULL,
    filename     TEXT,
    content_type TEXT,
    size         INTEGER,
    sha256       TEXT,
    state        TEXT NOT NULL CHECK (state IN ('pending', 'ready')),
    published    INTEGER NOT NULL DEFAULT 0,
    created_at   REAL NOT NULL,
    UNIQUE (uploader_id, upload_id)
);

CREATE TABLE storage_files (
    owner_id     INTEGER NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    path         TEXT NOT NULL,
    size         INTEGER NOT NULL,
    sha256       TEXT NOT NULL,
    content_type TEXT,
    updated_at   REAL NOT NULL,
    updated_by   INTEGER NOT NULL REFERENCES principals(id),
    PRIMARY KEY (owner_id, path)
);

CREATE TABLE channel_doc_versions (
    channel_id INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    version    INTEGER NOT NULL,
    body       TEXT NOT NULL,
    author_id  INTEGER NOT NULL REFERENCES principals(id),
    created_at REAL NOT NULL,
    PRIMARY KEY (channel_id, version)
);

CREATE TABLE principal_presence (
    principal_id  INTEGER PRIMARY KEY REFERENCES principals(id) ON DELETE CASCADE,
    last_seen_at  REAL,
    last_poll_at  REAL,
    listens       TEXT,
    cursor        INTEGER,
    cursor_since  REAL,
    waiting       INTEGER,
    waiting_since REAL
);

CREATE TABLE task_items (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id            INTEGER NOT NULL REFERENCES principals(id),
    agent_id            INTEGER NOT NULL REFERENCES principals(id),
    item_key            TEXT NOT NULL,
    title               TEXT NOT NULL,
    description         TEXT NOT NULL DEFAULT '',
    blocks              TEXT NOT NULL DEFAULT '[]',
    channel_id          INTEGER REFERENCES channels(id) ON DELETE SET NULL,
    original_channel_id INTEGER,
    anchor_id           INTEGER REFERENCES messages(id) ON DELETE SET NULL,
    original_anchor_id  INTEGER,
    options             TEXT NOT NULL DEFAULT '[]',
    multiple            INTEGER NOT NULL DEFAULT 0 CHECK (multiple IN (0, 1)),
    content_hash        TEXT NOT NULL,
    version             INTEGER NOT NULL DEFAULT 1,
    state               TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'closed')),
    closed_reason       TEXT CHECK (closed_reason IN ('answered', 'done', 'dismissed')),
    closed_at           REAL,
    answer_id           INTEGER REFERENCES messages(id) ON DELETE SET NULL,
    original_answer_id  INTEGER,
    seen                INTEGER NOT NULL DEFAULT 0 CHECK (seen IN (0, 1)),
    created_at          REAL NOT NULL,
    updated_at          REAL NOT NULL,
    rank                INTEGER NOT NULL,
    UNIQUE (owner_id, agent_id, item_key),
    CHECK ((state = 'open' AND closed_reason IS NULL AND closed_at IS NULL)
        OR (state = 'closed' AND closed_reason IS NOT NULL AND closed_at IS NOT NULL))
);
CREATE INDEX task_items_owner_rank ON task_items(owner_id, rank, id);

CREATE TABLE task_sources (
    item_id             INTEGER NOT NULL REFERENCES task_items(id) ON DELETE CASCADE,
    position            INTEGER NOT NULL,
    message_id          INTEGER REFERENCES messages(id) ON DELETE SET NULL,
    original_message_id INTEGER NOT NULL,
    channel_id          INTEGER REFERENCES channels(id) ON DELETE SET NULL,
    original_channel_id INTEGER NOT NULL,
    PRIMARY KEY (item_id, position)
);

CREATE TABLE task_orders (
    owner_id INTEGER PRIMARY KEY REFERENCES principals(id),
    version  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE task_receipts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id     INTEGER NOT NULL REFERENCES principals(id),
    request_key  TEXT NOT NULL,
    item_id      INTEGER NOT NULL REFERENCES task_items(id),
    payload_hash TEXT NOT NULL,
    result       TEXT NOT NULL,
    created_at   REAL NOT NULL,
    UNIQUE (actor_id, request_key)
);

CREATE TABLE audit_log (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       REAL NOT NULL,
    actor_id INTEGER,
    action   TEXT NOT NULL,
    target   TEXT,
    detail   TEXT
);
`

var Migrations = []string{SchemaV1}
