//! Touch `last_seen` on activity. Soft-expired devices are not updated.
//! Soft-expire is cleared only via admin/agent TTL patch or re-enroll, not activity.

pub const SLIDE_ON_REGISTER: &str = concat!(
    "UPDATE devices SET last_seen = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') ",
    "WHERE endpoint_id = $1 AND expired_at IS NULL"
);

pub const SLIDE_ON_METADATA: &str = concat!(
    "UPDATE devices SET last_seen = strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), ",
    "metadata = json_patch(COALESCE(NULLIF(metadata, ''), '{}'), $2) ",
    "WHERE endpoint_id = $1 AND expired_at IS NULL"
);

pub const SLIDE_ON_CONNECT: &str = concat!(
    "UPDATE devices SET last_seen = strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), ",
    "agent_connected = 1, connected_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), ",
    "last_heartbeat_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), ",
    "public_ip = COALESCE($2, public_ip) ",
    "WHERE endpoint_id = $1 AND expired_at IS NULL"
);

pub const SLIDE_ON_HEARTBEAT: &str = concat!(
    "UPDATE devices SET last_seen = strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), ",
    "last_heartbeat_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now'), ",
    "agent_connected = 1 ",
    "WHERE endpoint_id = $1 AND expired_at IS NULL"
);
