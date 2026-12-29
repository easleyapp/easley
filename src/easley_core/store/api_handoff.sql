CREATE TABLE oauth_api_handoffs (
    code_hash TEXT PRIMARY KEY,
    parent_token_id INTEGER NOT NULL REFERENCES oauth_tokens(id),
    user_id INTEGER NOT NULL REFERENCES users(id),
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    scope TEXT NOT NULL CHECK (scope <> ''),
    consumed_at TEXT,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    CHECK (length(code_hash) = 64 AND code_hash NOT GLOB '*[^0-9a-f]*'),
    CHECK (consumed_at IS NULL OR consumed_at <> ''),
    FOREIGN KEY (workspace_id, user_id) REFERENCES users(workspace_id, id)
);
CREATE INDEX idx_oauth_api_handoffs_caller
    ON oauth_api_handoffs(workspace_id, user_id, consumed_at, expires_at);
CREATE INDEX idx_oauth_api_handoffs_parent
    ON oauth_api_handoffs(parent_token_id);
CREATE INDEX idx_oauth_api_handoffs_expiry
    ON oauth_api_handoffs(expires_at);
CREATE TABLE oauth_api_access_links (
    token_id INTEGER PRIMARY KEY REFERENCES oauth_tokens(id) ON DELETE CASCADE,
    parent_token_id INTEGER NOT NULL REFERENCES oauth_tokens(id),
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    created_at TEXT NOT NULL,
    CHECK (token_id <> parent_token_id)
);
CREATE INDEX idx_oauth_api_access_links_parent
    ON oauth_api_access_links(parent_token_id);
CREATE INDEX idx_oauth_api_access_links_workspace
    ON oauth_api_access_links(workspace_id);
CREATE TABLE oauth_api_app_key_links (
    key_hash TEXT PRIMARY KEY
        REFERENCES app_access_keys(key_hash) ON DELETE CASCADE,
    token_id INTEGER NOT NULL REFERENCES oauth_tokens(id) ON DELETE CASCADE,
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    created_at TEXT NOT NULL
);
CREATE INDEX idx_oauth_api_app_key_links_token
    ON oauth_api_app_key_links(token_id);
