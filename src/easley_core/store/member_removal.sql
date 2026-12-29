CREATE TABLE removed_members (
    user_id INTEGER PRIMARY KEY,
    workspace_id INTEGER NOT NULL,
    removed_by_id INTEGER NOT NULL REFERENCES users(id),
    removed_at TEXT NOT NULL,
    FOREIGN KEY (workspace_id, user_id) REFERENCES users(workspace_id, id),
    CHECK (removed_by_id <> user_id)
);
