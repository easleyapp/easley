CREATE TABLE workspace_policies (
    workspace_id INTEGER PRIMARY KEY REFERENCES workspaces(id),
    scope TEXT NOT NULL CHECK (scope IN ('standard', 'managed', 'operator')),
    join_mode TEXT NOT NULL CHECK (join_mode IN ('email', 'link', 'domain')),
    admitted_domain TEXT UNIQUE,
    custom_domains_enabled INTEGER NOT NULL CHECK (custom_domains_enabled IN (0, 1)),
    revision INTEGER NOT NULL CHECK (typeof(revision) = 'integer' AND revision >= 0),
    CHECK ((join_mode = 'domain' AND admitted_domain IS NOT NULL AND admitted_domain <> '')
           OR (join_mode <> 'domain' AND admitted_domain IS NULL)),
    CHECK (scope <> 'operator' OR (join_mode = 'email' AND custom_domains_enabled = 0))
);
CREATE UNIQUE INDEX idx_workspace_single_operator_scope
    ON workspace_policies(scope) WHERE scope = 'operator';

CREATE TABLE custom_domain_connections (
    domain_id TEXT PRIMARY KEY REFERENCES custom_domains(id) ON DELETE CASCADE,
    connected_generation INTEGER NOT NULL
        CHECK (typeof(connected_generation) = 'integer' AND connected_generation > 0)
);

CREATE TABLE invite_metadata (
    token_hash TEXT PRIMARY KEY REFERENCES beta_invites(token_hash),
    id TEXT NOT NULL UNIQUE,
    issuer TEXT NOT NULL CHECK (issuer IN ('admin', 'owner', 'member')),
    delivery_email TEXT,
    revoked_at TEXT
);
CREATE INDEX idx_beta_invites_workspace_pending
    ON beta_invites(workspace_id) WHERE consumed_at IS NULL;

CREATE TABLE invite_proofs (
    token_hash TEXT PRIMARY KEY REFERENCES beta_invites(token_hash),
    email TEXT NOT NULL,
    browser_hash TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    tries INTEGER NOT NULL CHECK (typeof(tries) = 'integer' AND tries >= 0),
    created_at TEXT NOT NULL
);

CREATE TABLE workspace_admin_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    actor_id INTEGER NOT NULL REFERENCES users(id),
    action TEXT NOT NULL,
    detail TEXT NOT NULL,
    invite_id TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_workspace_admin_events_page ON workspace_admin_events(workspace_id, id DESC);
