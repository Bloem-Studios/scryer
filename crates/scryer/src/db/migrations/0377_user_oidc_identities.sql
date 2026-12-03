-- OpenID Connect provider accounts linked to Scryer users. A user has at most
-- one account per issuer, and a provider account belongs to at most one user.
--
-- Retention: one row per user per issuer, so the table grows only with the
-- user list. A row is removed when its user is deleted (ON DELETE CASCADE) or
-- when the user unlinks it; nothing else prunes it.
CREATE TABLE user_oidc_identities (
    id TEXT PRIMARY KEY NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    username TEXT,
    email TEXT,
    display_name TEXT,
    -- Scryer created the user from this account, so its administrator status
    -- follows the provider's groups.
    provisioned_user INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_login_at TEXT
);

-- Sign-in looks a provider account up by (issuer, subject).
CREATE UNIQUE INDEX idx_user_oidc_identities_issuer_subject
    ON user_oidc_identities (issuer, subject);
-- One account per issuer for each user. Its user_id prefix also serves a
-- user's list of linked accounts, the last-sign-in-method checks and the
-- cascade from users.
CREATE UNIQUE INDEX idx_user_oidc_identities_user_issuer
    ON user_oidc_identities (user_id, issuer);
