CREATE TABLE custom_domain_app_setups (
    group_id TEXT PRIMARY KEY REFERENCES custom_domain_groups(id) ON DELETE CASCADE,
    provider TEXT NOT NULL CHECK (provider IN ('cloudflare','godaddy','porkbun','other','unsure')),
    zone TEXT NOT NULL,
    routing_state TEXT NOT NULL CHECK (routing_state IN ('empty','in_use','unknown')),
    previous_cname TEXT NOT NULL,
    checked_at TEXT,
    ready_mail_generation INTEGER NOT NULL DEFAULT 0 CHECK (ready_mail_generation >= 0)
);
