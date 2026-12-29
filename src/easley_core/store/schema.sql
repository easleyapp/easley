-- Easley Core, schema 1.
CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    created_at TEXT NOT NULL
);

CREATE TABLE admin_passwords (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    password_hash TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE waitlist_signups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    use_case TEXT NOT NULL,
    team_size TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
, role TEXT NOT NULL DEFAULT '' CHECK (role IN ('', 'build-apps', 'it-security', 'both')));

CREATE TABLE workspace_admissions (
    workspace_id INTEGER PRIMARY KEY REFERENCES workspaces(id),
    actor_user_id INTEGER NOT NULL REFERENCES users(id),
    actor_email TEXT NOT NULL,
    waitlist_signup_id INTEGER REFERENCES waitlist_signups(id),
    created_at TEXT NOT NULL
);

CREATE TABLE login_requests (
    id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    code_hash TEXT NOT NULL,
    email TEXT NOT NULL,
    return_to TEXT NOT NULL DEFAULT '',
    oauth_request_id TEXT NOT NULL DEFAULT '',
    tries INTEGER NOT NULL DEFAULT 0,
    consumed_at TEXT,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    kind TEXT NOT NULL CHECK (kind IN ('app','site')),
    host TEXT NOT NULL DEFAULT '',
    csrf_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE oauth_clients (
    id TEXT PRIMARY KEY,
    redirect_uris TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE oauth_requests (
    id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES oauth_clients(id),
    redirect_uri TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT '',
    code_challenge TEXT NOT NULL,
    scope TEXT NOT NULL,
    resource TEXT NOT NULL,
    user_id INTEGER REFERENCES users(id),
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE oauth_codes (
    code_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES oauth_clients(id),
    redirect_uri TEXT NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id),
    resource TEXT NOT NULL,
    scope TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    consumed_at TEXT,
    expires_at TEXT NOT NULL
);

CREATE TABLE oauth_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT NOT NULL UNIQUE,
    family_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('access','refresh')),
    user_id INTEGER NOT NULL REFERENCES users(id),
    client_id TEXT NOT NULL REFERENCES oauth_clients(id),
    resource TEXT NOT NULL,
    scope TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE handoff_codes (
    code_hash TEXT PRIMARY KEY,
    host TEXT NOT NULL,
    path TEXT NOT NULL,
    browser_binding_hash TEXT NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id),
    consumed_at TEXT,
    expires_at TEXT NOT NULL
);

CREATE TABLE apps (
    id TEXT PRIMARY KEY,
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    creator_id INTEGER NOT NULL REFERENCES users(id),
    name TEXT NOT NULL,
    origin TEXT NOT NULL DEFAULT '',
    current_version INTEGER NOT NULL DEFAULT 0,
    digest TEXT NOT NULL DEFAULT '',
    public INTEGER NOT NULL DEFAULT 0 CHECK (public IN (0,1)),
    desired TEXT NOT NULL DEFAULT 'running' CHECK (desired IN ('running','stopped','deleted')),
    state TEXT NOT NULL DEFAULT 'running' CHECK (state IN ('running','starting','stopping','deleting','stopped','failed','deleted')),
    control_revision INTEGER NOT NULL DEFAULT 0,
    lifecycle_action_id INTEGER NOT NULL DEFAULT 0,
    lifecycle_action TEXT NOT NULL DEFAULT '',
    lifecycle_stage TEXT NOT NULL DEFAULT '',
    lifecycle_detail TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 0,
    provider_handle TEXT NOT NULL DEFAULT '',
    active_version INTEGER NOT NULL DEFAULT 0,
    active_digest TEXT NOT NULL DEFAULT '',
    active_image_id TEXT NOT NULL DEFAULT '',
    active_container_id TEXT NOT NULL DEFAULT '',
    observed_attempt_version INTEGER NOT NULL DEFAULT 0,
    observed_version INTEGER NOT NULL DEFAULT 0,
    observed_digest TEXT NOT NULL DEFAULT '',
    observed_image_id TEXT NOT NULL DEFAULT '',
    observed_container_id TEXT NOT NULL DEFAULT '',
    runtime_outcome TEXT NOT NULL DEFAULT '',
    runtime_detail TEXT NOT NULL DEFAULT '',
    runtime_updated_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT,
    delete_outcome TEXT NOT NULL DEFAULT '',
    delete_detail TEXT NOT NULL DEFAULT ''
, team_editing INTEGER NOT NULL DEFAULT 0 CHECK (team_editing IN (0,1)));

CREATE TABLE app_revisions (
    app_id TEXT NOT NULL REFERENCES apps(id),
    version INTEGER NOT NULL,
    author_id INTEGER NOT NULL REFERENCES users(id),
    digest TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    manifest_json TEXT NOT NULL DEFAULT '',
    snapshot_ref TEXT NOT NULL,
    source_state TEXT NOT NULL DEFAULT 'available' CHECK (source_state IN ('available','cleaned')),
    cleaned_at TEXT,
    created_at TEXT NOT NULL, git_commit TEXT NOT NULL DEFAULT '', summary TEXT NOT NULL DEFAULT '', restored_from_version INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (app_id, version)
);

CREATE TABLE app_operations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    app_id TEXT NOT NULL,
    workspace_id INTEGER NOT NULL,
    actor_id INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('create','deploy','retry','start','stop','delete')),
    source_version INTEGER NOT NULL DEFAULT 0,
    control_revision INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL CHECK (state IN ('queued','running','completed','failed','skipped','cancelled')),
    stage TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    logs TEXT NOT NULL DEFAULT '',
    stages TEXT NOT NULL DEFAULT '[]',
    request_hash TEXT NOT NULL DEFAULT '',
    request_fingerprint TEXT NOT NULL DEFAULT '',
    request_created_at TEXT,
    submission_id TEXT NOT NULL DEFAULT '',
    result_metadata TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    started_at TEXT,
    updated_at TEXT NOT NULL,
    finished_at TEXT
);

CREATE TABLE app_access_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key_hash TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    app_id TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE submission_operations (
    id TEXT PRIMARY KEY,
    workspace_id INTEGER NOT NULL,
    actor_id INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('begin','inline','starter')),
    app_id TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('full','incremental')),
    base_version INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL CHECK (state IN ('initializing','open','finalizing','published','cancelled','expired','conflicted','failed','recovery_required')),
    revision INTEGER NOT NULL DEFAULT 0,
    request_hash TEXT NOT NULL DEFAULT '',
    request_fingerprint TEXT NOT NULL DEFAULT '',
    request_created_at TEXT,
    receipt_count INTEGER NOT NULL DEFAULT 0,
    receipt_ttl_nanos INTEGER NOT NULL DEFAULT 0,
    tree_metadata TEXT NOT NULL DEFAULT '',
    upload_metadata TEXT NOT NULL DEFAULT '',
    validation_metadata TEXT NOT NULL DEFAULT '',
    reserved_bytes INTEGER NOT NULL DEFAULT 0,
    reserved_objects INTEGER NOT NULL DEFAULT 0,
    occupied_bytes INTEGER NOT NULL DEFAULT 0,
    occupied_objects INTEGER NOT NULL DEFAULT 0,
    payload_cleanup TEXT NOT NULL DEFAULT 'pending' CHECK (payload_cleanup IN ('pending','pinned','complete','blocked')),
    cleanup_reason TEXT NOT NULL DEFAULT '',
    cleanup_due_at TEXT,
    initial_at TEXT NOT NULL,
    idle_expires_at TEXT NOT NULL,
    absolute_expires_at TEXT NOT NULL,
    terminal_at TEXT,
    detail_expired INTEGER NOT NULL DEFAULT 0 CHECK (detail_expired IN (0,1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE submission_receipts (
    operation_id TEXT NOT NULL,
    method TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    success INTEGER NOT NULL DEFAULT 0 CHECK (success IN (0,1)),
    error_code TEXT NOT NULL DEFAULT '',
    revision INTEGER NOT NULL DEFAULT 0,
    result_metadata TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    PRIMARY KEY (operation_id, method, request_hash)
);

CREATE TABLE submission_validations (
    operation_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    success INTEGER NOT NULL DEFAULT 0 CHECK (success IN (0,1)),
    summary TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    PRIMARY KEY (operation_id, revision)
);

CREATE TABLE submission_cursors (
    handle_hash TEXT PRIMARY KEY,
    operation_id TEXT NOT NULL,
    actor_id INTEGER NOT NULL,
    workspace_id INTEGER NOT NULL,
    kind TEXT NOT NULL DEFAULT '',
    revision INTEGER NOT NULL DEFAULT 0,
    cursor_position TEXT NOT NULL DEFAULT '',
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE submission_cleanup_tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    operation_id TEXT NOT NULL DEFAULT '',
    app_id TEXT NOT NULL DEFAULT '',
    payload_ref TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','pinned','complete','blocked')),
    reason TEXT NOT NULL DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 0,
    reclaim_bytes INTEGER NOT NULL DEFAULT 0,
    reclaim_objects INTEGER NOT NULL DEFAULT 0,
    next_due_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    finished_at TEXT
);

CREATE TABLE snapshot_ownership (
    snapshot_ref TEXT PRIMARY KEY,
    app_id TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 0,
    relative_dir TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','committed','abandoned','cleaned')),
    operation_id TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE publication_journal (
    operation_id TEXT PRIMARY KEY,
    app_id TEXT NOT NULL,
    base_version INTEGER NOT NULL,
    new_version INTEGER NOT NULL DEFAULT 0,
    snapshot_ref TEXT NOT NULL,
    relative_dir TEXT NOT NULL,
    candidate_digest TEXT NOT NULL DEFAULT '',
    manifest_json TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT 'prepared' CHECK (state IN ('prepared','renamed','committed','abandoned')),
    request_hash TEXT NOT NULL DEFAULT '',
    request_fingerprint TEXT NOT NULL DEFAULT '',
    reconcile_attempts INTEGER NOT NULL DEFAULT 0,
    next_due_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
, git_commit TEXT NOT NULL DEFAULT '', summary TEXT NOT NULL DEFAULT '', restored_from_version INTEGER NOT NULL DEFAULT 0);

CREATE TABLE app_activity (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    workspace_id INTEGER NOT NULL,
    app_id TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL DEFAULT '',
    event TEXT NOT NULL CHECK (event IN ('request','visibility')),
    actor_user_id INTEGER NOT NULL DEFAULT 0,
    actor_email TEXT NOT NULL DEFAULT '',
    auth TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL DEFAULT '',
    status INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    bytes INTEGER NOT NULL DEFAULT 0,
    detail TEXT NOT NULL DEFAULT ''
);

CREATE TABLE member_passwords (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    password_hash TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE beta_invites (
    token_hash TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    actor_user_id INTEGER NOT NULL REFERENCES users(id),
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    consumed_at TEXT
);

CREATE TABLE "workspaces" (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL DEFAULT 'domain' CHECK (kind IN ('domain','personal')),
    domain TEXT UNIQUE,
    name TEXT NOT NULL DEFAULT '',
    owner_email TEXT NOT NULL DEFAULT '',
    host TEXT NOT NULL UNIQUE,
    plan TEXT NOT NULL DEFAULT 'free' CHECK (plan = 'free'),
    created_at TEXT NOT NULL
, name_key TEXT NOT NULL DEFAULT '', app_limit INTEGER
    CHECK (app_limit IS NULL OR (typeof(app_limit) = 'integer' AND app_limit > 0)), member_limit INTEGER
    CHECK (member_limit IS NULL OR (typeof(member_limit) = 'integer' AND member_limit > 0)), limits_revision INTEGER NOT NULL DEFAULT 0
    CHECK (typeof(limits_revision) = 'integer' AND limits_revision >= 0));

CREATE TABLE personal_workspace_admissions (
    email TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    actor_user_id INTEGER NOT NULL REFERENCES users(id),
    actor_email TEXT NOT NULL,
    waitlist_signup_id INTEGER REFERENCES waitlist_signups(id),
    activated_workspace_id INTEGER REFERENCES workspaces(id),
    created_at TEXT NOT NULL
);

CREATE TABLE signup_requests (
    id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    code_hash TEXT NOT NULL,
    email TEXT NOT NULL,
    return_to TEXT NOT NULL DEFAULT '',
    browser_binding_hash TEXT NOT NULL,
    tries INTEGER NOT NULL DEFAULT 0,
    consumed_at TEXT,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE signup_setups (
    id_hash TEXT PRIMARY KEY,
    source_request_id TEXT NOT NULL DEFAULT '',
    email TEXT NOT NULL,
    return_to TEXT NOT NULL DEFAULT '',
    browser_binding_hash TEXT NOT NULL,
    csrf_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    completed_at TEXT,
    completed_workspace_id INTEGER REFERENCES workspaces(id),
    completed_user_id INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL
);

CREATE TABLE password_reset_requests (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    return_to TEXT NOT NULL DEFAULT '',
    credential_fingerprint TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    consumed_at TEXT
);

CREATE TABLE custom_domain_groups (
    id TEXT PRIMARY KEY,
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    actor_id INTEGER NOT NULL REFERENCES users(id),
    claim_value TEXT NOT NULL,
    dns_provider TEXT NOT NULL DEFAULT 'unsure' CHECK (dns_provider IN ('cloudflare','other','unsure')),
    draft_expires_at TEXT NOT NULL,
    verified_at TEXT,
    verified_by INTEGER REFERENCES users(id),
    app_id TEXT REFERENCES apps(id),
    intent TEXT NOT NULL DEFAULT 'none' CHECK (intent IN ('none','prepare','connect')),
    generation INTEGER NOT NULL DEFAULT 0 CHECK (generation >= 0),
    revision INTEGER NOT NULL DEFAULT 0 CHECK (revision >= 0),
    removed_at TEXT,
    cleanup_state TEXT NOT NULL DEFAULT 'none' CHECK (cleanup_state IN ('none','pending','complete')),
    cleanup_attempts INTEGER NOT NULL DEFAULT 0 CHECK (cleanup_attempts >= 0),
    cleanup_next_at TEXT,
    cleanup_error_code TEXT NOT NULL DEFAULT '',
    cleanup_lease_owner TEXT NOT NULL DEFAULT '',
    cleanup_lease_expires_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE custom_domains (
    id TEXT PRIMARY KEY,
    group_id TEXT NOT NULL REFERENCES custom_domain_groups(id) ON DELETE CASCADE,
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    hostname TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('primary','www')),
    verified_at TEXT,
    verified_by INTEGER REFERENCES users(id),
    provider_hostname_id TEXT NOT NULL DEFAULT '',
    provider_create_state TEXT NOT NULL DEFAULT 'none' CHECK (provider_create_state IN ('none','attempted','ambiguous','owned')),
    provider_create_started_at TEXT,
    provider_create_generation INTEGER NOT NULL DEFAULT 0 CHECK (provider_create_generation >= 0),
    provider_status TEXT NOT NULL DEFAULT '',
    provider_ssl_status TEXT NOT NULL DEFAULT '',
    provider_error_code TEXT NOT NULL DEFAULT '',
    validation_json TEXT NOT NULL DEFAULT '[]',
    provider_observed_at TEXT,
    reconcile_owner TEXT NOT NULL DEFAULT '',
    reconcile_lease_expires_at TEXT,
    reconcile_next_at TEXT,
    reconcile_attempts INTEGER NOT NULL DEFAULT 0 CHECK (reconcile_attempts >= 0),
    reconcile_error_code TEXT NOT NULL DEFAULT '',
    serving_evidence_at TEXT,
    serving_evidence_generation INTEGER NOT NULL DEFAULT 0 CHECK (serving_evidence_generation >= 0),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE custom_domain_sessions (
    session_id TEXT PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    domain_id TEXT NOT NULL REFERENCES custom_domains(id) ON DELETE CASCADE,
    group_id TEXT NOT NULL REFERENCES custom_domain_groups(id) ON DELETE CASCADE,
    hostname TEXT NOT NULL,
    app_id TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation >= 0),
    created_at TEXT NOT NULL
);

CREATE TABLE custom_domain_handoff_codes (
    code_hash TEXT PRIMARY KEY REFERENCES handoff_codes(code_hash) ON DELETE CASCADE,
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    domain_id TEXT NOT NULL REFERENCES custom_domains(id) ON DELETE CASCADE,
    group_id TEXT NOT NULL REFERENCES custom_domain_groups(id) ON DELETE CASCADE,
    hostname TEXT NOT NULL,
    app_id TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation >= 0),
    created_at TEXT NOT NULL
);

CREATE TABLE custom_domain_probes (
    hostname TEXT PRIMARY KEY,
    domain_id TEXT NOT NULL REFERENCES custom_domains(id) ON DELETE CASCADE,
    group_id TEXT NOT NULL REFERENCES custom_domain_groups(id) ON DELETE CASCADE,
    app_id TEXT NOT NULL,
    generation INTEGER NOT NULL CHECK (generation >= 0),
    nonce_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE custom_domain_add_receipts (
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    actor_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    request_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    group_id TEXT REFERENCES custom_domain_groups(id) ON DELETE SET NULL,
    terminal_at TEXT,
    created_at TEXT NOT NULL,
    PRIMARY KEY (workspace_id, actor_id, request_id),
    CHECK ((group_id IS NULL) <> (terminal_at IS NULL))
);

CREATE TABLE directory_entries (
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    kind TEXT NOT NULL CHECK (kind IN ('person', 'company')),
    id TEXT NOT NULL CHECK (length(id) = 32 AND id NOT GLOB '*[^0-9a-f]*'),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    email TEXT NOT NULL CHECK (length(email) <= 254),
    phone TEXT NOT NULL CHECK (length(phone) <= 64),
    company_id TEXT CHECK (kind = 'person' OR company_id IS NULL),
    company_kind TEXT GENERATED ALWAYS AS ('company') VIRTUAL,
    revision INTEGER NOT NULL CHECK (revision > 0),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    archived_at TEXT,
    PRIMARY KEY (workspace_id, kind, id),
    FOREIGN KEY (workspace_id, company_kind, company_id)
        REFERENCES directory_entries(workspace_id, kind, id)
) STRICT;

CREATE TABLE help_desk_tickets (
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    id TEXT NOT NULL CHECK (length(id) = 32 AND id NOT GLOB '*[^0-9a-f]*'),
    subject TEXT NOT NULL CHECK (length(subject) BETWEEN 1 AND 200),
    requester_id TEXT NOT NULL,
    requester_kind TEXT GENERATED ALWAYS AS ('person') VIRTUAL,
    creator_id INTEGER NOT NULL,
    assignee_id INTEGER,
    status TEXT NOT NULL CHECK (status IN ('open', 'closed')),
    revision INTEGER NOT NULL CHECK (revision > 0),
    request_id TEXT NOT NULL CHECK (length(request_id) BETWEEN 1 AND 128),
    fingerprint TEXT NOT NULL CHECK (length(fingerprint) = 64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, creator_id, request_id),
    FOREIGN KEY (workspace_id, requester_kind, requester_id)
        REFERENCES directory_entries(workspace_id, kind, id),
    FOREIGN KEY (workspace_id, creator_id) REFERENCES users(workspace_id, id),
    FOREIGN KEY (workspace_id, assignee_id) REFERENCES users(workspace_id, id)
) STRICT;

CREATE TABLE help_desk_entries (
    workspace_id INTEGER NOT NULL,
    ticket_id TEXT NOT NULL,
    sequence INTEGER NOT NULL CHECK (sequence > 0),
    author_id INTEGER NOT NULL,
    body TEXT NOT NULL CHECK (length(body) BETWEEN 1 AND 16384),
    request_id TEXT CHECK (
        (sequence = 1 AND request_id IS NULL) OR
        (sequence > 1 AND request_id IS NOT NULL AND length(request_id) BETWEEN 1 AND 128)
    ),
    created_at TEXT NOT NULL,
    PRIMARY KEY (workspace_id, ticket_id, sequence),
    UNIQUE (workspace_id, ticket_id, author_id, request_id),
    FOREIGN KEY (workspace_id, ticket_id) REFERENCES help_desk_tickets(workspace_id, id),
    FOREIGN KEY (workspace_id, author_id) REFERENCES users(workspace_id, id)
) STRICT;

CREATE TABLE crm_deals (
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    id TEXT NOT NULL CHECK (length(id) = 32 AND id NOT GLOB '*[^0-9a-f]*'),
    title TEXT NOT NULL CHECK (length(CAST(title AS BLOB)) BETWEEN 1 AND 200),
    contact_id TEXT NOT NULL,
    contact_kind TEXT GENERATED ALWAYS AS ('person') VIRTUAL,
    stage TEXT NOT NULL CHECK (stage IN ('new', 'in_progress', 'won', 'lost')),
    note TEXT NOT NULL CHECK (length(CAST(note AS BLOB)) <= 4096),
    revision INTEGER NOT NULL CHECK (revision > 0),
    creator_id INTEGER NOT NULL,
    request_id TEXT NOT NULL CHECK (length(request_id) BETWEEN 1 AND 128),
    fingerprint TEXT NOT NULL CHECK (length(fingerprint) = 64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, creator_id, request_id),
    FOREIGN KEY (workspace_id, contact_kind, contact_id)
        REFERENCES directory_entries(workspace_id, kind, id),
    FOREIGN KEY (workspace_id, creator_id) REFERENCES users(workspace_id, id)
) STRICT;

CREATE INDEX idx_workspace_admissions_waitlist ON workspace_admissions(waitlist_signup_id);

CREATE INDEX idx_login_requests_email ON login_requests(email);

CREATE INDEX idx_sessions_user ON sessions(user_id);

CREATE INDEX idx_oauth_tokens_family ON oauth_tokens(family_id);

CREATE INDEX idx_apps_creator ON apps(creator_id);

CREATE UNIQUE INDEX idx_apps_live_name ON apps(workspace_id, name) WHERE deleted_at IS NULL;

CREATE UNIQUE INDEX idx_apps_origin ON apps(origin) WHERE origin != '';

CREATE UNIQUE INDEX idx_apps_port ON apps(port) WHERE port != 0;

CREATE UNIQUE INDEX idx_apps_provider_handle ON apps(provider_handle) WHERE provider_handle != '';

CREATE INDEX idx_app_revisions_author ON app_revisions(author_id);

CREATE INDEX idx_app_operations_app ON app_operations(app_id, id);

CREATE INDEX idx_app_operations_state ON app_operations(state, id);

CREATE UNIQUE INDEX idx_app_operations_submission
    ON app_operations(app_id, submission_id) WHERE submission_id != '';

CREATE UNIQUE INDEX idx_app_operations_create_request
    ON app_operations(workspace_id, actor_id, kind, request_hash)
    WHERE request_hash != '' AND kind = 'create';

CREATE UNIQUE INDEX idx_app_operations_target_request
    ON app_operations(workspace_id, actor_id, app_id, kind, request_hash)
    WHERE request_hash != '' AND kind != 'create';

CREATE INDEX idx_app_access_keys_hash ON app_access_keys(key_hash);

CREATE INDEX idx_app_access_keys_app ON app_access_keys(app_id);

CREATE UNIQUE INDEX idx_submission_operations_request
    ON submission_operations(workspace_id, actor_id, kind, request_hash)
    WHERE request_hash <> '';

CREATE INDEX idx_submission_operations_state
    ON submission_operations(state);

CREATE INDEX idx_submission_operations_expiry
    ON submission_operations(state, idle_expires_at, absolute_expires_at);

CREATE INDEX idx_submission_operations_app
    ON submission_operations(app_id);

CREATE INDEX idx_submission_receipts_expiry
    ON submission_receipts(expires_at);

CREATE INDEX idx_submission_cursors_expiry
    ON submission_cursors(expires_at);

CREATE INDEX idx_submission_cleanup_due
    ON submission_cleanup_tasks(state, next_due_at);

CREATE INDEX idx_submission_cleanup_operation
    ON submission_cleanup_tasks(operation_id);

CREATE INDEX idx_submission_cleanup_app
    ON submission_cleanup_tasks(app_id);

CREATE INDEX idx_snapshot_ownership_app ON snapshot_ownership(app_id);

CREATE UNIQUE INDEX idx_snapshot_ownership_dir ON snapshot_ownership(relative_dir);

CREATE INDEX idx_publication_journal_state ON publication_journal(state);

CREATE INDEX idx_publication_journal_app ON publication_journal(app_id);

CREATE INDEX idx_app_activity_workspace_time
    ON app_activity(workspace_id, created_at, id);

CREATE INDEX idx_app_activity_app_time
    ON app_activity(app_id, created_at, id);

CREATE INDEX idx_beta_invites_email ON beta_invites(email);

CREATE UNIQUE INDEX idx_workspaces_personal_owner
    ON workspaces(owner_email) WHERE kind = 'personal' AND owner_email <> '';

CREATE INDEX idx_personal_workspace_admissions_signup
    ON personal_workspace_admissions(waitlist_signup_id);

CREATE INDEX idx_workspaces_name_key
    ON workspaces(name_key) WHERE name_key <> '';

CREATE INDEX idx_signup_requests_email ON signup_requests(email);

CREATE INDEX idx_signup_setups_email ON signup_setups(email);

CREATE INDEX idx_signup_setups_expiry ON signup_setups(expires_at);

CREATE INDEX idx_password_reset_requests_email ON password_reset_requests(email);

CREATE INDEX idx_password_reset_requests_user ON password_reset_requests(user_id);

CREATE INDEX idx_custom_domain_groups_workspace
    ON custom_domain_groups(workspace_id, created_at, id);

CREATE INDEX idx_custom_domain_groups_app
    ON custom_domain_groups(app_id) WHERE app_id IS NOT NULL;

CREATE INDEX idx_custom_domain_groups_cleanup
    ON custom_domain_groups(cleanup_state, cleanup_next_at);

CREATE UNIQUE INDEX idx_custom_domain_groups_app_binding
    ON custom_domain_groups(app_id) WHERE app_id IS NOT NULL AND intent <> 'none';

CREATE UNIQUE INDEX idx_custom_domains_verified_host
    ON custom_domains(hostname) WHERE verified_at IS NOT NULL;

CREATE INDEX idx_custom_domains_group ON custom_domains(group_id);

CREATE INDEX idx_custom_domains_workspace ON custom_domains(workspace_id);

CREATE UNIQUE INDEX idx_custom_domains_provider
    ON custom_domains(provider_hostname_id) WHERE provider_hostname_id != '';

CREATE INDEX idx_custom_domains_reconcile ON custom_domains(reconcile_next_at);

CREATE INDEX idx_custom_domain_sessions_group ON custom_domain_sessions(group_id);

CREATE INDEX idx_custom_domain_sessions_domain ON custom_domain_sessions(domain_id);

CREATE INDEX idx_custom_domain_handoffs_group ON custom_domain_handoff_codes(group_id);

CREATE INDEX idx_custom_domain_handoffs_domain ON custom_domain_handoff_codes(domain_id);

CREATE INDEX idx_custom_domain_probes_group ON custom_domain_probes(group_id);

CREATE INDEX idx_custom_domain_add_receipts_group
    ON custom_domain_add_receipts(group_id);

CREATE INDEX idx_directory_active ON directory_entries(workspace_id, kind, id)
    WHERE archived_at IS NULL;

CREATE UNIQUE INDEX idx_users_workspace_id ON users(workspace_id, id);

CREATE INDEX idx_help_desk_tickets_status ON help_desk_tickets(workspace_id, status, id);

CREATE INDEX idx_help_desk_tickets_assignee ON help_desk_tickets(workspace_id, assignee_id, status, id);

CREATE INDEX idx_help_desk_tickets_requester ON help_desk_tickets(workspace_id, requester_id, id);

CREATE INDEX idx_crm_deals_stage ON crm_deals(workspace_id, stage, id);

CREATE INDEX idx_crm_deals_contact ON crm_deals(workspace_id, contact_id, id);

CREATE INDEX idx_directory_active_company ON directory_entries(workspace_id, kind, company_id, id)
    WHERE archived_at IS NULL;
