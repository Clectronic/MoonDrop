CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    mesh_network_name TEXT NOT NULL,
    mesh_secret TEXT NOT NULL,
    account_shared_secret TEXT NOT NULL,
    subnet_octet INTEGER UNIQUE NOT NULL CHECK (subnet_octet BETWEEN 1 AND 254),
    revocation_gen INTEGER NOT NULL DEFAULT 0 CHECK (revocation_gen >= 0),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS invites (
    code TEXT PRIMARY KEY,
    max_uses INTEGER NOT NULL CHECK (max_uses > 0),
    used_count INTEGER NOT NULL CHECK (used_count BETWEEN 0 AND max_uses),
    expires_at INTEGER,
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE devices (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id),
    name TEXT NOT NULL,
    os TEXT NOT NULL,
    cert_sha256 TEXT NOT NULL,
    device_token_hash TEXT NOT NULL UNIQUE,
    mesh_ipv4 TEXT NOT NULL UNIQUE,
    mesh_ip TEXT,
    public_ipv4 TEXT,
    transfer_port INTEGER NOT NULL CHECK (transfer_port BETWEEN 0 AND 65535),
    ipv6_addrs_json TEXT NOT NULL DEFAULT '[]' CHECK (json_type(ipv6_addrs_json) = 'array'),
    lan_addrs_json TEXT NOT NULL DEFAULT '[]' CHECK (json_type(lan_addrs_json) = 'array'),
    mac_addrs_json TEXT NOT NULL DEFAULT '[]' CHECK (json_type(mac_addrs_json) = 'array'),
    session_state TEXT NOT NULL DEFAULT 'PreLogin' CHECK (session_state IN ('PreLogin','Locked','Active')),
    capture_online INTEGER NOT NULL DEFAULT 0 CHECK (capture_online IN (0,1)),
    capture_port INTEGER NOT NULL DEFAULT 47989 CHECK (capture_port BETWEEN 0 AND 65535),
    capture_busy INTEGER NOT NULL DEFAULT 0 CHECK (capture_busy IN (0,1)),
    terminal_ready INTEGER NOT NULL DEFAULT 0 CHECK (terminal_ready IN (0,1)),
    active_controller_device_id TEXT,
    active_controller_name TEXT,
    allow_control INTEGER NOT NULL CHECK (allow_control IN (0,1)),
    allow_file_drop INTEGER NOT NULL CHECK (allow_file_drop IN (0,1)),
    wol_enabled INTEGER NOT NULL CHECK (wol_enabled IN (0,1)),
    revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0,1)),
    last_seen INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    proof_pubkey_b64 TEXT,
    capabilities_json TEXT CHECK (capabilities_json IS NULL OR json_type(capabilities_json) = 'object'),
    allow_clipboard_read INTEGER NOT NULL DEFAULT 0 CHECK (allow_clipboard_read IN (0,1)),
    allow_clipboard_write INTEGER NOT NULL DEFAULT 0 CHECK (allow_clipboard_write IN (0,1)),
    policy_gen INTEGER NOT NULL DEFAULT 0 CHECK (policy_gen >= 0),
    CHECK (transfer_port > 0 OR COALESCE(
        json_extract(capabilities_json, '$.version') = 1 AND
        json_type(capabilities_json, '$.can_host_capture') = 'false' AND
        json_type(capabilities_json, '$.can_host_terminal') = 'false' AND
        json_type(capabilities_json, '$.can_receive_drop') = 'false', 0))
) STRICT;

CREATE INDEX devices_by_user ON devices(user_id, revoked);

-- Only local refresh tokens persist across snapshot replacement.
CREATE TABLE IF NOT EXISTS refresh_tokens (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED,
    expires_at INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0,1)),
    created_at INTEGER NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS refresh_by_user ON refresh_tokens(user_id);

PRAGMA user_version = 4;
