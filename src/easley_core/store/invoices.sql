CREATE TABLE invoices (
    workspace_id INTEGER NOT NULL REFERENCES workspaces(id),
    id TEXT NOT NULL UNIQUE,
    creator_id INTEGER NOT NULL,
    contact_id TEXT NOT NULL,
    contact_kind TEXT GENERATED ALWAYS AS ('person') VIRTUAL,
    request_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    number INTEGER CHECK (number > 0),
    currency TEXT NOT NULL CHECK (length(currency) = 3),
    total_minor INTEGER NOT NULL CHECK (total_minor BETWEEN 1 AND 99999999),
    items_json TEXT NOT NULL CHECK (json_valid(items_json) AND json_type(items_json) = 'array'),
    issuer TEXT NOT NULL,
    payment_instructions TEXT NOT NULL,
    due_on TEXT NOT NULL,
    bill_to_name TEXT NOT NULL,
    bill_to_email TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision > 0),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    issued_at TEXT,
    PRIMARY KEY (workspace_id, id),
    UNIQUE (workspace_id, creator_id, request_id),
    UNIQUE (workspace_id, number),
    CHECK ((number IS NULL) = (issued_at IS NULL)),
    FOREIGN KEY (workspace_id, creator_id) REFERENCES users(workspace_id, id),
    FOREIGN KEY (workspace_id, contact_kind, contact_id)
        REFERENCES directory_entries(workspace_id, kind, id)
);

CREATE TABLE invoice_entries (
    workspace_id INTEGER NOT NULL,
    invoice_id TEXT NOT NULL,
    request_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('payment', 'credit')),
    amount_minor INTEGER NOT NULL CHECK (amount_minor BETWEEN 1 AND 99999999),
    note TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (workspace_id, invoice_id, request_id),
    FOREIGN KEY (workspace_id, invoice_id) REFERENCES invoices(workspace_id, id)
);

CREATE TABLE invoice_deliveries (
    workspace_id INTEGER NOT NULL,
    invoice_id TEXT NOT NULL,
    request_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('sending', 'sent', 'unknown')),
    created_at TEXT NOT NULL,
    PRIMARY KEY (workspace_id, invoice_id, request_id),
    FOREIGN KEY (workspace_id, invoice_id) REFERENCES invoices(workspace_id, id)
);
