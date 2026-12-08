-- Warp SQLite unified schema

CREATE TABLE IF NOT EXISTS "user" (
  id TEXT NOT NULL,
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  email_verified INTEGER DEFAULT 0 NOT NULL,
  image TEXT,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  role TEXT DEFAULT 'user',
  banned INTEGER DEFAULT 0,
  ban_reason TEXT,
  ban_expires TEXT,
  stripe_customer_id TEXT,
  UNIQUE (email),
  PRIMARY KEY (id)
);

CREATE TABLE IF NOT EXISTS "account" (
  id TEXT NOT NULL,
  account_id TEXT NOT NULL,
  provider_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  access_token TEXT,
  refresh_token TEXT,
  id_token TEXT,
  access_token_expires_at TEXT,
  refresh_token_expires_at TEXT,
  scope TEXT,
  password TEXT,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (id),
  FOREIGN KEY (user_id) REFERENCES "user"(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "api_keys" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  organization_id TEXT NOT NULL,
  name TEXT NOT NULL,
  secret_prefix TEXT,
  hashed_secret TEXT NOT NULL,
  scopes TEXT DEFAULT '[]' NOT NULL,
  network_ids TEXT,
  expires_at TEXT,
  revoked_at TEXT,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (id),
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "audit_events" (
  organization_id TEXT NOT NULL,
  sequence_number INTEGER NOT NULL,
  category_uid INTEGER NOT NULL,
  class_uid INTEGER NOT NULL,
  activity_id INTEGER NOT NULL,
  type_uid INTEGER NOT NULL,
  severity_id INTEGER DEFAULT 1 NOT NULL,
  status_id INTEGER DEFAULT 1 NOT NULL,
  "time" TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  message TEXT NOT NULL,
  actor_type TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  actor_name TEXT,
  actor_email TEXT,
  actor_ip TEXT,
  actor_ua TEXT,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  target_name TEXT,
  network_id TEXT,
  group_id TEXT,
  diff_before TEXT,
  diff_after TEXT,
  metadata TEXT DEFAULT '{}' NOT NULL,
  trace_id TEXT,
  prev_entry_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL,
  hmac_schema_version INTEGER DEFAULT 1 NOT NULL,
  PRIMARY KEY (organization_id, sequence_number, "time")
);

CREATE TABLE IF NOT EXISTS "auto_approvers" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  organization_id TEXT NOT NULL,
  network_id TEXT,
  slug TEXT NOT NULL,
  routes TEXT DEFAULT '{}' NOT NULL,
  exit_nodes TEXT DEFAULT '[]' NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  UNIQUE (organization_id, slug),
  PRIMARY KEY (id),
  FOREIGN KEY (network_id) REFERENCES networks(id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "device_code" (
  id TEXT NOT NULL,
  device_code TEXT NOT NULL,
  user_code TEXT NOT NULL,
  user_id TEXT,
  client_id TEXT,
  scope TEXT,
  status TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  last_polled_at TEXT,
  polling_interval INTEGER,
  PRIMARY KEY (id)
);

CREATE TABLE IF NOT EXISTS "device_presence_events" (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  endpoint_id TEXT NOT NULL,
  organization_id TEXT NOT NULL,
  network_id TEXT NOT NULL,
  event TEXT NOT NULL,
  public_ip TEXT,
  at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  FOREIGN KEY (endpoint_id) REFERENCES devices(endpoint_id) ON DELETE CASCADE,
  FOREIGN KEY (network_id) REFERENCES networks(id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "device_profiles" (
  endpoint_id TEXT NOT NULL,
  network_id TEXT NOT NULL,
  exit_node_endpoint_id TEXT,
  split_tunnel_mode TEXT DEFAULT 'exclude' NOT NULL,
  split_tunnel_cidrs TEXT DEFAULT '[]' NOT NULL,
  updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (endpoint_id),
  FOREIGN KEY (endpoint_id) REFERENCES devices(endpoint_id) ON DELETE CASCADE,
  FOREIGN KEY (exit_node_endpoint_id) REFERENCES devices(endpoint_id) ON DELETE SET NULL,
  FOREIGN KEY (network_id) REFERENCES networks(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "device_tags" (
  endpoint_id TEXT NOT NULL,
  tag TEXT NOT NULL,
  PRIMARY KEY (endpoint_id, tag),
  FOREIGN KEY (endpoint_id) REFERENCES devices(endpoint_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "devices" (
  endpoint_id TEXT NOT NULL,
  organization_id TEXT NOT NULL,
  tenant_ipv6 TEXT NOT NULL,
  ipv6_enabled INTEGER DEFAULT 0 NOT NULL,
  ipv6_enabled_at TEXT,
  public_ip TEXT,
  agent_connected INTEGER DEFAULT 0 NOT NULL,
  connected_at TEXT,
  disconnected_at TEXT,
  last_heartbeat_at TEXT,
  first_seen TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  last_seen TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  type TEXT DEFAULT 'agent' NOT NULL,
  name TEXT DEFAULT '' NOT NULL,
  metadata TEXT DEFAULT '{}' NOT NULL,
  labels TEXT DEFAULT '{}' NOT NULL,
  inactivity_ttl interval,
  expired_at TEXT,
  CONSTRAINT devices_endpoint_id_len CHECK ((length(endpoint_id) = 64)),
  CONSTRAINT devices_ipv6_enabled_at_check CHECK (((NOT ipv6_enabled) OR (ipv6_enabled_at IS NOT NULL))),
  PRIMARY KEY (endpoint_id),
  UNIQUE (tenant_ipv6),
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "edge_heartbeats" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  edge_id TEXT NOT NULL,
  active_tunnels INTEGER DEFAULT 0 NOT NULL,
  recorded_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (id),
  FOREIGN KEY (edge_id) REFERENCES edges(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "edge_registration_tokens" (
  token_hash TEXT NOT NULL,
  organization_id TEXT NOT NULL,
  edge_id TEXT NOT NULL,
  created_by TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (token_hash),
  FOREIGN KEY (created_by) REFERENCES "user"(id) ON DELETE CASCADE,
  FOREIGN KEY (edge_id) REFERENCES edges(id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "edges" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  organization_id TEXT NOT NULL,
  name TEXT NOT NULL,
  kind TEXT DEFAULT 'self_hosted' NOT NULL,
  region TEXT DEFAULT 'unknown' NOT NULL,
  public_ip TEXT,
  domain TEXT NOT NULL,
  capacity_limit INTEGER DEFAULT 100 NOT NULL,
  active_tunnels INTEGER DEFAULT 0 NOT NULL,
  status TEXT DEFAULT 'pending' NOT NULL,
  last_heartbeat_at TEXT,
  public_key TEXT,
  metadata TEXT DEFAULT '{}' NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  UNIQUE (organization_id, domain),
  UNIQUE (organization_id, name),
  PRIMARY KEY (id),
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "endpoint_send_settings" (
  endpoint_id TEXT NOT NULL,
  organization_id TEXT NOT NULL,
  consent_mode TEXT DEFAULT 'prompt' NOT NULL,
  inbox_path TEXT,
  pin_blobs INTEGER DEFAULT 0 NOT NULL,
  updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (endpoint_id),
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "enrollment_tokens" (
  token_hash TEXT NOT NULL,
  organization_id TEXT NOT NULL,
  network_id TEXT NOT NULL,
  created_by TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  tags TEXT DEFAULT '[]' NOT NULL,
  PRIMARY KEY (token_hash),
  FOREIGN KEY (created_by) REFERENCES "user"(id) ON DELETE CASCADE,
  FOREIGN KEY (network_id) REFERENCES networks(id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "exit_node_config" (
  endpoint_id TEXT NOT NULL,
  network_id TEXT NOT NULL,
  enabled INTEGER DEFAULT 1 NOT NULL,
  allowed_cidrs TEXT DEFAULT '["0.0.0.0/0"]' NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (endpoint_id),
  FOREIGN KEY (endpoint_id) REFERENCES devices(endpoint_id) ON DELETE CASCADE,
  FOREIGN KEY (network_id) REFERENCES networks(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "file_transfers" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  organization_id TEXT NOT NULL,
  network_id TEXT NOT NULL,
  sender_endpoint_id TEXT NOT NULL,
  receiver_endpoint_id TEXT,
  file_name TEXT NOT NULL,
  size_bytes INTEGER DEFAULT 0 NOT NULL,
  blake3_hash TEXT NOT NULL,
  status TEXT DEFAULT 'offered' NOT NULL,
  progress_pct INTEGER DEFAULT 0 NOT NULL,
  bytes_transferred INTEGER DEFAULT 0 NOT NULL,
  error TEXT,
  message TEXT,
  inbox_path TEXT,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  completed_at TEXT,
  PRIMARY KEY (id),
  FOREIGN KEY (network_id) REFERENCES networks(id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "grants" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  organization_id TEXT NOT NULL,
  network_id TEXT,
  slug TEXT NOT NULL,
  description TEXT,
  src_selectors TEXT DEFAULT '[]' NOT NULL,
  dst_selectors TEXT DEFAULT '[]' NOT NULL,
  ip_rules TEXT DEFAULT '[]' NOT NULL,
  app_capabilities TEXT DEFAULT '[]' NOT NULL,
  priority INTEGER DEFAULT 0 NOT NULL,
  enabled INTEGER DEFAULT 1 NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  UNIQUE (organization_id, slug),
  PRIMARY KEY (id),
  FOREIGN KEY (network_id) REFERENCES networks(id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "host_aliases" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  organization_id TEXT NOT NULL,
  name TEXT NOT NULL,
  target TEXT NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  UNIQUE (organization_id, name),
  PRIMARY KEY (id),
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "hostname_routes" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  endpoint_id TEXT NOT NULL,
  network_id TEXT NOT NULL,
  hostname TEXT NOT NULL,
  is_wildcard INTEGER DEFAULT 0 NOT NULL,
  target_ip TEXT,
  description TEXT,
  enabled INTEGER DEFAULT 1 NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  UNIQUE (network_id, hostname, is_wildcard),
  PRIMARY KEY (id),
  FOREIGN KEY (endpoint_id) REFERENCES devices(endpoint_id) ON DELETE CASCADE,
  FOREIGN KEY (network_id) REFERENCES networks(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "internal_certificates" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  organization_id TEXT NOT NULL,
  endpoint_id TEXT NOT NULL,
  hostname TEXT NOT NULL,
  certificate_pem TEXT NOT NULL,
  encrypted_private_key TEXT NOT NULL,
  fingerprint_sha256 TEXT NOT NULL,
  not_before TEXT NOT NULL,
  not_after TEXT NOT NULL,
  revoked_at TEXT,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  UNIQUE (endpoint_id, hostname),
  PRIMARY KEY (id),
  FOREIGN KEY (endpoint_id) REFERENCES devices(endpoint_id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "invitation" (
  id TEXT NOT NULL,
  organization_id TEXT NOT NULL,
  email TEXT NOT NULL,
  role TEXT,
  status TEXT DEFAULT 'pending' NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  inviter_id TEXT NOT NULL,
  PRIMARY KEY (id),
  FOREIGN KEY (inviter_id) REFERENCES "user"(id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "ip_sets" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  organization_id TEXT NOT NULL,
  name TEXT NOT NULL,
  entries TEXT DEFAULT '[]' NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  UNIQUE (organization_id, name),
  PRIMARY KEY (id),
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "jwks" (
  id TEXT NOT NULL,
  public_key TEXT NOT NULL,
  private_key TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT,
  alg TEXT,
  crv TEXT,
  PRIMARY KEY (id)
);

CREATE TABLE IF NOT EXISTS "member" (
  id TEXT NOT NULL,
  organization_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  role TEXT DEFAULT 'member' NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  UNIQUE (organization_id, user_id),
  PRIMARY KEY (id),
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES "user"(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "network_memberships" (
  endpoint_id TEXT NOT NULL,
  network_id TEXT NOT NULL,
  assigned_ip TEXT NOT NULL,
  status TEXT DEFAULT 'active' NOT NULL,
  first_seen TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  last_seen TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  allocated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (endpoint_id, network_id),
  UNIQUE (network_id, assigned_ip),
  FOREIGN KEY (endpoint_id) REFERENCES devices(endpoint_id) ON DELETE CASCADE,
  FOREIGN KEY (network_id) REFERENCES networks(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "networks" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  organization_id TEXT NOT NULL,
  name TEXT NOT NULL,
  cidr TEXT NOT NULL,
  mtu INTEGER DEFAULT 1280 NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  version INTEGER DEFAULT 0 NOT NULL,
  settings TEXT DEFAULT '{}' NOT NULL,
  default_action TEXT DEFAULT 'allow' NOT NULL,
  icmp_policy TEXT DEFAULT 'allow' NOT NULL,
  UNIQUE (organization_id, name),
  PRIMARY KEY (id),
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "node_attributes" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  organization_id TEXT NOT NULL,
  endpoint_id TEXT,
  key TEXT NOT NULL,
  value TEXT NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (id),
  FOREIGN KEY (endpoint_id) REFERENCES devices(endpoint_id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "node_group_members" (
  group_id TEXT NOT NULL,
  endpoint_id TEXT NOT NULL,
  priority INTEGER DEFAULT 100 NOT NULL,
  joined_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (group_id, endpoint_id),
  FOREIGN KEY (endpoint_id) REFERENCES devices(endpoint_id) ON DELETE CASCADE,
  FOREIGN KEY (group_id) REFERENCES node_groups(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "node_groups" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  network_id TEXT NOT NULL,
  name TEXT NOT NULL,
  ha_enabled INTEGER DEFAULT 1 NOT NULL,
  active_endpoint_id TEXT,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  UNIQUE (network_id, name),
  PRIMARY KEY (id),
  FOREIGN KEY (active_endpoint_id) REFERENCES devices(endpoint_id) ON DELETE SET NULL,
  FOREIGN KEY (network_id) REFERENCES networks(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "oauth_access_token" (
  id TEXT NOT NULL,
  token TEXT NOT NULL,
  client_id TEXT NOT NULL,
  session_id TEXT,
  user_id TEXT,
  reference_id TEXT,
  refresh_id TEXT,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  scopes TEXT NOT NULL,
  authorization_code_id TEXT,
  resources TEXT,
  requested_user_info_claims TEXT,
  revoked TEXT,
  confirmation TEXT,
  PRIMARY KEY (id),
  UNIQUE (token),
  FOREIGN KEY (client_id) REFERENCES oauth_client(client_id) ON DELETE CASCADE,
  FOREIGN KEY (refresh_id) REFERENCES oauth_refresh_token(id) ON DELETE SET NULL,
  FOREIGN KEY (session_id) REFERENCES session(id) ON DELETE SET NULL,
  FOREIGN KEY (user_id) REFERENCES "user"(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "oauth_access_tokens" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  client_id TEXT NOT NULL,
  organization_id TEXT NOT NULL,
  token_hash TEXT NOT NULL,
  scopes TEXT DEFAULT '[]' NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (id),
  UNIQUE (token_hash),
  FOREIGN KEY (client_id) REFERENCES oauth_clients(id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "oauth_client" (
  id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  client_secret TEXT,
  disabled INTEGER DEFAULT 0,
  skip_consent INTEGER,
  enable_end_session INTEGER,
  subject_type TEXT,
  scopes TEXT,
  user_id TEXT,
  created_at TEXT,
  updated_at TEXT,
  name TEXT,
  uri TEXT,
  icon TEXT,
  contacts TEXT,
  tos TEXT,
  policy TEXT,
  software_id TEXT,
  software_version TEXT,
  software_statement TEXT,
  redirect_uris TEXT NOT NULL,
  post_logout_redirect_uris TEXT,
  token_endpoint_auth_method TEXT,
  grant_types TEXT,
  response_types TEXT,
  require_pkce INTEGER,
  reference_id TEXT,
  metadata TEXT,
  client_discovery_id TEXT,
  client_credentials_scopes TEXT DEFAULT '[]',
  backchannel_logout_uri TEXT,
  backchannel_logout_session_required INTEGER,
  application_type TEXT,
  jwks TEXT,
  jwks_uri TEXT,
  dpop_bound_access_tokens INTEGER DEFAULT 0,
  UNIQUE (client_id),
  PRIMARY KEY (id),
  FOREIGN KEY (user_id) REFERENCES "user"(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS "oauth_client_assertion" (
  expires_at TEXT NOT NULL,
  id TEXT NOT NULL,
  PRIMARY KEY (id)
);

CREATE TABLE IF NOT EXISTS "oauth_client_resource" (
  client_id TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  metadata TEXT,
  created_at TEXT,
  id TEXT NOT NULL,
  PRIMARY KEY (id),
  FOREIGN KEY (client_id) REFERENCES oauth_client(client_id) ON DELETE CASCADE,
  FOREIGN KEY (resource_id) REFERENCES oauth_resource(identifier) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "oauth_clients" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  organization_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  hashed_secret TEXT NOT NULL,
  name TEXT NOT NULL,
  scopes TEXT DEFAULT '[]' NOT NULL,
  network_ids TEXT,
  revoked_at TEXT,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  UNIQUE (client_id),
  PRIMARY KEY (id),
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "oauth_consent" (
  id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  user_id TEXT,
  reference_id TEXT,
  scopes TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  resources TEXT,
  requested_user_info_claims TEXT,
  PRIMARY KEY (id),
  FOREIGN KEY (client_id) REFERENCES oauth_client(client_id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES "user"(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "oauth_refresh_token" (
  id TEXT NOT NULL,
  token TEXT NOT NULL,
  client_id TEXT NOT NULL,
  session_id TEXT,
  user_id TEXT NOT NULL,
  reference_id TEXT,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  revoked TEXT,
  auth_time TEXT,
  scopes TEXT NOT NULL,
  authorization_code_id TEXT,
  resources TEXT,
  requested_user_info_claims TEXT,
  rotated_at TEXT,
  rotation_replay_response TEXT,
  rotation_replay_expires_at TEXT,
  confirmation TEXT,
  PRIMARY KEY (id),
  UNIQUE (token),
  FOREIGN KEY (client_id) REFERENCES oauth_client(client_id) ON DELETE CASCADE,
  FOREIGN KEY (session_id) REFERENCES session(id) ON DELETE SET NULL,
  FOREIGN KEY (user_id) REFERENCES "user"(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "oauth_resource" (
  identifier TEXT NOT NULL,
  name TEXT NOT NULL,
  access_token_ttl INTEGER,
  refresh_token_ttl INTEGER,
  signing_algorithm TEXT,
  signing_key_id TEXT,
  allowed_scopes TEXT,
  custom_claims TEXT,
  dpop_bound_access_tokens_required INTEGER DEFAULT 0 NOT NULL,
  disabled INTEGER DEFAULT 0 NOT NULL,
  created_at TEXT,
  updated_at TEXT,
  policy_version INTEGER DEFAULT 1 NOT NULL,
  metadata TEXT,
  id TEXT NOT NULL,
  UNIQUE (identifier),
  PRIMARY KEY (id)
);

CREATE TABLE IF NOT EXISTS "org_usage_monthly" (
  organization_id TEXT NOT NULL,
  month INTEGER NOT NULL,
  relay_bytes INTEGER DEFAULT 0 NOT NULL,
  public_tunnel_bytes INTEGER DEFAULT 0 NOT NULL,
  updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (organization_id, month),
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "organization" (
  id TEXT NOT NULL,
  name TEXT NOT NULL,
  slug TEXT NOT NULL,
  logo TEXT,
  metadata TEXT,
  snapshot_version INTEGER DEFAULT 0 NOT NULL,
  quick_enroll_enabled INTEGER DEFAULT 1 NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  settings TEXT DEFAULT '{}' NOT NULL,
  stripe_customer_id TEXT,
  deleted_at TEXT,
  PRIMARY KEY (id),
  UNIQUE (slug)
);

CREATE TABLE IF NOT EXISTS "organization_cas" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  organization_id TEXT NOT NULL,
  status TEXT DEFAULT 'active' NOT NULL,
  certificate_pem TEXT NOT NULL,
  encrypted_private_key TEXT NOT NULL,
  fingerprint_sha256 TEXT NOT NULL,
  not_before TEXT NOT NULL,
  not_after TEXT NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  rotated_at TEXT,
  PRIMARY KEY (id),
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "organization_domains" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  organization_id TEXT NOT NULL,
  domain TEXT NOT NULL,
  edge_id TEXT,
  tls_mode TEXT DEFAULT 'acme_http01' NOT NULL,
  verified INTEGER DEFAULT 0 NOT NULL,
  cert_valid_until TEXT,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  UNIQUE (organization_id, domain),
  PRIMARY KEY (id),
  FOREIGN KEY (edge_id) REFERENCES edges(id) ON DELETE SET NULL,
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "organization_relay_settings" (
  organization_id TEXT NOT NULL,
  policy TEXT DEFAULT 'inherit' NOT NULL,
  updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (organization_id),
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "organization_role" (
  id TEXT NOT NULL,
  organization_id TEXT NOT NULL,
  role TEXT NOT NULL,
  permission TEXT NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  updated_at TEXT,
  "position" INTEGER DEFAULT 101 NOT NULL,
  color TEXT,
  UNIQUE (organization_id, role),
  PRIMARY KEY (id),
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "organization_tunnel_settings" (
  organization_id TEXT NOT NULL,
  default_edge_id TEXT,
  default_ttl_seconds INTEGER,
  max_tunnels_per_machine INTEGER DEFAULT 10 NOT NULL,
  peer_dns_suffix TEXT,
  custom_tunnel_domain TEXT,
  updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (organization_id),
  FOREIGN KEY (default_edge_id) REFERENCES edges(id) ON DELETE SET NULL,
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "peer_metrics" (
  network_id TEXT NOT NULL,
  from_endpoint_id TEXT NOT NULL,
  to_endpoint_id TEXT NOT NULL,
  latency_ms INTEGER,
  bytes_tx INTEGER DEFAULT 0 NOT NULL,
  bytes_rx INTEGER DEFAULT 0 NOT NULL,
  packet_loss_bps INTEGER,
  direct INTEGER,
  updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (network_id, from_endpoint_id, to_endpoint_id),
  FOREIGN KEY (from_endpoint_id) REFERENCES devices(endpoint_id) ON DELETE CASCADE,
  FOREIGN KEY (network_id) REFERENCES networks(id) ON DELETE CASCADE,
  FOREIGN KEY (to_endpoint_id) REFERENCES devices(endpoint_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "policies" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  organization_id TEXT NOT NULL,
  network_id TEXT,
  scope TEXT NOT NULL,
  src_selector TEXT NOT NULL,
  dst_selector TEXT NOT NULL,
  action TEXT NOT NULL,
  ports TEXT DEFAULT '[]' NOT NULL,
  protocol TEXT,
  priority INTEGER DEFAULT 0 NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  src_posture TEXT,
  slug TEXT,
  order_index INTEGER DEFAULT 0 NOT NULL,
  enabled INTEGER DEFAULT 1 NOT NULL,
  PRIMARY KEY (id),
  FOREIGN KEY (network_id) REFERENCES networks(id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "policy_revisions" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  organization_id TEXT NOT NULL,
  network_id TEXT,
  version INTEGER NOT NULL,
  content_hash TEXT NOT NULL,
  ir_snapshot TEXT,
  source TEXT NOT NULL,
  author_user_id TEXT,
  author_api_key_id TEXT,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (id),
  FOREIGN KEY (network_id) REFERENCES networks(id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "posture_attributes" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  endpoint_id TEXT NOT NULL,
  organization_id TEXT NOT NULL,
  namespace TEXT NOT NULL,
  key TEXT NOT NULL,
  value TEXT NOT NULL,
  collected_at TEXT NOT NULL,
  expires_at TEXT,
  source TEXT DEFAULT 'agent' NOT NULL,
  UNIQUE (endpoint_id, namespace, key),
  PRIMARY KEY (id),
  FOREIGN KEY (endpoint_id) REFERENCES devices(endpoint_id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "posture_definitions" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  organization_id TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT,
  assertions TEXT NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  network_id TEXT,
  PRIMARY KEY (id),
  FOREIGN KEY (network_id) REFERENCES networks(id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "posture_evaluations" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  endpoint_id TEXT NOT NULL,
  organization_id TEXT NOT NULL,
  posture_definition_id TEXT NOT NULL,
  passed INTEGER NOT NULL,
  failing_assertions TEXT,
  score INTEGER,
  evaluated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (id),
  FOREIGN KEY (endpoint_id) REFERENCES devices(endpoint_id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE,
  FOREIGN KEY (posture_definition_id) REFERENCES posture_definitions(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "posture_integrations" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  organization_id TEXT NOT NULL,
  provider TEXT NOT NULL,
  config TEXT DEFAULT '{}' NOT NULL,
  polling_interval_secs INTEGER DEFAULT 300 NOT NULL,
  enabled INTEGER DEFAULT 1 NOT NULL,
  last_synced_at TEXT,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (id),
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "posture_org_settings" (
  organization_id TEXT NOT NULL,
  mode TEXT DEFAULT 'monitor' NOT NULL,
  grace_period_minutes INTEGER DEFAULT 30 NOT NULL,
  recheck_on_fail_seconds INTEGER DEFAULT 60 NOT NULL,
  notify_user INTEGER DEFAULT 1 NOT NULL,
  notify_admin INTEGER DEFAULT 0 NOT NULL,
  auto_reauthorize INTEGER DEFAULT 1 NOT NULL,
  default_src_posture TEXT DEFAULT '[]' NOT NULL,
  scoring_weights TEXT,
  updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  network_id TEXT,
  PRIMARY KEY (id),
  FOREIGN KEY (network_id) REFERENCES networks(id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "posture_webhooks" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  organization_id TEXT NOT NULL,
  url TEXT NOT NULL,
  secret TEXT,
  events TEXT DEFAULT '[]' NOT NULL,
  enabled INTEGER DEFAULT 1 NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (id),
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "relay_heartbeats" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  relay_id TEXT NOT NULL,
  recorded_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  metrics TEXT,
  PRIMARY KEY (id),
  FOREIGN KEY (relay_id) REFERENCES relays(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "relay_registration_tokens" (
  token_hash TEXT NOT NULL,
  organization_id TEXT,
  relay_id TEXT NOT NULL,
  created_by TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (token_hash),
  FOREIGN KEY (created_by) REFERENCES "user"(id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE,
  FOREIGN KEY (relay_id) REFERENCES relays(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "relays" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  organization_id TEXT,
  name TEXT NOT NULL,
  region TEXT DEFAULT 'unknown' NOT NULL,
  status TEXT DEFAULT 'pending' NOT NULL,
  last_heartbeat_at TEXT,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  url TEXT NOT NULL,
  qad_enabled INTEGER DEFAULT 0 NOT NULL,
  metrics_url TEXT,
  access_mode TEXT DEFAULT 'open' NOT NULL,
  identity TEXT DEFAULT '{}' NOT NULL,
  suspended_at TEXT,
  PRIMARY KEY (id),
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "serve_sessions" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  serve_id TEXT NOT NULL,
  peer_endpoint_id TEXT NOT NULL,
  peer_hostname TEXT,
  connected_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  bytes_in INTEGER DEFAULT 0 NOT NULL,
  bytes_out INTEGER DEFAULT 0 NOT NULL,
  last_seen_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (id),
  UNIQUE (serve_id, peer_endpoint_id),
  FOREIGN KEY (serve_id) REFERENCES serves(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "serves" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  organization_id TEXT NOT NULL,
  network_id TEXT NOT NULL,
  endpoint_id TEXT NOT NULL,
  local_port INTEGER NOT NULL,
  protocol TEXT DEFAULT 'https' NOT NULL,
  internal_hostname TEXT NOT NULL,
  status TEXT DEFAULT 'starting' NOT NULL,
  access_mode TEXT DEFAULT 'all_peers' NOT NULL,
  allowed_tags TEXT DEFAULT '[]' NOT NULL,
  allowed_endpoint_ids TEXT DEFAULT '[]' NOT NULL,
  certificate_id TEXT,
  error_message TEXT,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  CONSTRAINT serves_local_port_check CHECK (((local_port > 0) AND (local_port <= 65535))),
  UNIQUE (endpoint_id, local_port),
  PRIMARY KEY (id),
  FOREIGN KEY (certificate_id) REFERENCES internal_certificates(id) ON DELETE SET NULL,
  FOREIGN KEY (endpoint_id) REFERENCES devices(endpoint_id) ON DELETE CASCADE,
  FOREIGN KEY (network_id) REFERENCES networks(id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "session" (
  id TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  token TEXT NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  ip_address TEXT,
  user_agent TEXT,
  user_id TEXT NOT NULL,
  active_organization_id TEXT,
  impersonated_by TEXT,
  PRIMARY KEY (id),
  UNIQUE (token),
  FOREIGN KEY (active_organization_id) REFERENCES organization(id) ON DELETE SET NULL,
  FOREIGN KEY (user_id) REFERENCES "user"(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "ssh_auth_challenges" (
  token TEXT NOT NULL,
  organization_id TEXT NOT NULL,
  network_id TEXT NOT NULL,
  endpoint_id TEXT NOT NULL,
  dst_endpoint_id TEXT NOT NULL,
  status TEXT DEFAULT 'pending' NOT NULL,
  proof_token TEXT,
  proof_expires_at TEXT,
  proof_consumed_at TEXT,
  expires_at TEXT NOT NULL,
  completed_at TEXT,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (token),
  FOREIGN KEY (network_id) REFERENCES networks(id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "ssh_auth_checks" (
  endpoint_id TEXT NOT NULL,
  organization_id TEXT NOT NULL,
  authenticated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  method TEXT DEFAULT 'oidc' NOT NULL,
  identity_email TEXT,
  updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (endpoint_id),
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "ssh_policies" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  network_id TEXT NOT NULL,
  src_selector TEXT NOT NULL,
  dst_selector TEXT NOT NULL,
  action TEXT NOT NULL,
  users TEXT DEFAULT '[]' NOT NULL,
  record INTEGER DEFAULT 0 NOT NULL,
  recorder TEXT,
  enforce_recorder INTEGER DEFAULT 0 NOT NULL,
  check_period_secs INTEGER,
  priority INTEGER DEFAULT 0 NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (id),
  FOREIGN KEY (network_id) REFERENCES networks(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "ssh_recordings" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  session_id TEXT NOT NULL,
  organization_id TEXT NOT NULL,
  network_id TEXT NOT NULL,
  recorder_endpoint_id TEXT NOT NULL,
  cast_text TEXT NOT NULL,
  content_sha256 TEXT NOT NULL,
  byte_size INTEGER NOT NULL,
  duration_ms INTEGER,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (id),
  UNIQUE (session_id),
  FOREIGN KEY (network_id) REFERENCES networks(id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE,
  FOREIGN KEY (session_id) REFERENCES ssh_sessions(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "ssh_sessions" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  organization_id TEXT NOT NULL,
  network_id TEXT NOT NULL,
  src_endpoint_id TEXT NOT NULL,
  dst_endpoint_id TEXT NOT NULL,
  src_hostname TEXT,
  dst_hostname TEXT,
  target_user TEXT NOT NULL,
  status TEXT DEFAULT 'active' NOT NULL,
  recorded INTEGER DEFAULT 0 NOT NULL,
  started_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  ended_at TEXT,
  duration_ms INTEGER,
  PRIMARY KEY (id),
  FOREIGN KEY (network_id) REFERENCES networks(id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "sso_provider" (
  id TEXT NOT NULL,
  issuer TEXT NOT NULL,
  oidc_config TEXT,
  saml_config TEXT,
  user_id TEXT,
  provider_id TEXT NOT NULL,
  organization_id TEXT,
  domain TEXT NOT NULL,
  PRIMARY KEY (id),
  UNIQUE (provider_id),
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES "user"(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "subnet_routes" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  endpoint_id TEXT NOT NULL,
  network_id TEXT NOT NULL,
  cidr TEXT NOT NULL,
  description TEXT,
  enabled INTEGER DEFAULT 1 NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  UNIQUE (network_id, cidr),
  PRIMARY KEY (id),
  FOREIGN KEY (endpoint_id) REFERENCES devices(endpoint_id) ON DELETE CASCADE,
  FOREIGN KEY (network_id) REFERENCES networks(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "subscription" (
  id TEXT NOT NULL,
  plan TEXT NOT NULL,
  reference_id TEXT NOT NULL,
  stripe_customer_id TEXT,
  stripe_subscription_id TEXT,
  status TEXT NOT NULL,
  period_start TEXT,
  period_end TEXT,
  cancel_at_period_end INTEGER,
  cancel_at TEXT,
  canceled_at TEXT,
  ended_at TEXT,
  seats INTEGER,
  trial_start TEXT,
  trial_end TEXT,
  billing_interval TEXT,
  stripe_schedule_id TEXT,
  PRIMARY KEY (id)
);

CREATE TABLE IF NOT EXISTS "tag_definitions" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  organization_id TEXT NOT NULL,
  name TEXT NOT NULL,
  owners TEXT DEFAULT '[]' NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  UNIQUE (organization_id, name),
  PRIMARY KEY (id),
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "tunnel_request_logs" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  tunnel_id TEXT NOT NULL,
  organization_id TEXT NOT NULL,
  method TEXT NOT NULL,
  path TEXT NOT NULL,
  status_code INTEGER NOT NULL,
  latency_ms INTEGER NOT NULL,
  source_ip TEXT,
  request_headers TEXT DEFAULT '{}' NOT NULL,
  response_headers TEXT DEFAULT '{}' NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (id),
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE,
  FOREIGN KEY (tunnel_id) REFERENCES tunnels(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "tunnel_routing_rules" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  tunnel_id TEXT NOT NULL,
  organization_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  priority INTEGER DEFAULT 0 NOT NULL,
  path_pattern TEXT,
  external_port INTEGER,
  target_endpoint_id TEXT,
  target_port INTEGER NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  CONSTRAINT tunnel_routing_rules_external_port_check CHECK (((external_port IS NULL) OR ((external_port > 0) AND (external_port <= 65535)))),
  CONSTRAINT tunnel_routing_rules_target_port_check CHECK (((target_port > 0) AND (target_port <= 65535))),
  PRIMARY KEY (id),
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE,
  FOREIGN KEY (tunnel_id) REFERENCES tunnels(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "tunnel_secrets" (
  tunnel_id TEXT NOT NULL,
  edge_auth_token TEXT CONSTRAINT tunnel_secrets_relay_auth_token_not_null NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  PRIMARY KEY (tunnel_id),
  FOREIGN KEY (tunnel_id) REFERENCES tunnels(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "tunnels" (
  id TEXT DEFAULT (lower(hex(randomblob(4)) || '-' || hex(randomblob(2)) || '-4' || substr(hex(randomblob(2)),2) || '-' || substr('89ab',abs(random())%4+1,1) || substr(hex(randomblob(2)),2) || '-' || hex(randomblob(6)))) NOT NULL,
  organization_id TEXT NOT NULL,
  network_id TEXT NOT NULL,
  endpoint_id TEXT NOT NULL,
  edge_id TEXT,
  local_port INTEGER NOT NULL,
  protocol TEXT DEFAULT 'https' NOT NULL,
  subdomain TEXT NOT NULL,
  public_hostname TEXT NOT NULL,
  status TEXT DEFAULT 'connecting' NOT NULL,
  edge_auth_hash TEXT,
  basic_auth_user TEXT,
  basic_auth_password_hash TEXT,
  error_message TEXT,
  expires_at TEXT,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  CONSTRAINT tunnels_local_port_check CHECK (((local_port > 0) AND (local_port <= 65535))),
  UNIQUE (organization_id, subdomain),
  PRIMARY KEY (id),
  FOREIGN KEY (edge_id) REFERENCES edges(id) ON DELETE SET NULL,
  FOREIGN KEY (endpoint_id) REFERENCES devices(endpoint_id) ON DELETE CASCADE,
  FOREIGN KEY (network_id) REFERENCES networks(id) ON DELETE CASCADE,
  FOREIGN KEY (organization_id) REFERENCES organization(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "verification" (
  id TEXT NOT NULL,
  identifier TEXT NOT NULL,
  value TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  updated_at TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) NOT NULL,
  UNIQUE (identifier, value),
  PRIMARY KEY (id)
);

CREATE TABLE IF NOT EXISTS "_warp_events" (
  "id" INTEGER PRIMARY KEY AUTOINCREMENT,
  "channel" TEXT NOT NULL,
  "payload" TEXT NOT NULL,
  "created_at" TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE UNIQUE INDEX IF NOT EXISTS "account_provider_account_id_uidx" ON "account" (provider_id, account_id);

CREATE INDEX IF NOT EXISTS "account_user_id_idx" ON "account" (user_id);

CREATE INDEX IF NOT EXISTS "auto_approvers_by_org_idx" ON "auto_approvers" (organization_id);

CREATE UNIQUE INDEX IF NOT EXISTS "device_code_device_code_uidx" ON "device_code" (device_code);

CREATE UNIQUE INDEX IF NOT EXISTS "device_code_user_code_uidx" ON "device_code" (user_code);

CREATE INDEX IF NOT EXISTS "device_presence_events_by_endpoint_at_idx" ON "device_presence_events" (endpoint_id, at);

CREATE INDEX IF NOT EXISTS "device_presence_events_by_organization_at_idx" ON "device_presence_events" (organization_id, at);

CREATE INDEX IF NOT EXISTS "device_profiles_by_network_idx" ON "device_profiles" (network_id);

CREATE INDEX IF NOT EXISTS "devices_by_agent_connected_idx" ON "devices" (agent_connected);

CREATE INDEX IF NOT EXISTS "devices_by_expired_at_idx" ON "devices" (expired_at);

CREATE INDEX IF NOT EXISTS "devices_by_last_seen_idx" ON "devices" (last_seen);

CREATE INDEX IF NOT EXISTS "devices_by_organization_idx" ON "devices" (organization_id);

CREATE INDEX IF NOT EXISTS "edge_heartbeats_by_edge_recorded_idx" ON "edge_heartbeats" (edge_id, recorded_at);

CREATE INDEX IF NOT EXISTS "edge_registration_tokens_by_expires_at_idx" ON "edge_registration_tokens" (expires_at);

CREATE INDEX IF NOT EXISTS "edges_by_organization_status_idx" ON "edges" (organization_id, status);

CREATE INDEX IF NOT EXISTS "endpoint_send_settings_by_org_idx" ON "endpoint_send_settings" (organization_id);

CREATE INDEX IF NOT EXISTS "enrollment_tokens_by_expires_at_idx" ON "enrollment_tokens" (expires_at);

CREATE INDEX IF NOT EXISTS "exit_node_config_by_network_enabled_idx" ON "exit_node_config" (network_id, enabled);

CREATE INDEX IF NOT EXISTS "file_transfers_by_network_created_idx" ON "file_transfers" (network_id, created_at);

CREATE INDEX IF NOT EXISTS "file_transfers_by_org_created_idx" ON "file_transfers" (organization_id, created_at);

CREATE INDEX IF NOT EXISTS "file_transfers_by_receiver_idx" ON "file_transfers" (receiver_endpoint_id);

CREATE INDEX IF NOT EXISTS "file_transfers_by_sender_idx" ON "file_transfers" (sender_endpoint_id);

CREATE INDEX IF NOT EXISTS "file_transfers_by_status_idx" ON "file_transfers" (status);

CREATE INDEX IF NOT EXISTS "grants_by_network_idx" ON "grants" (network_id);

CREATE INDEX IF NOT EXISTS "grants_by_org_idx" ON "grants" (organization_id);

CREATE INDEX IF NOT EXISTS "host_aliases_by_org_idx" ON "host_aliases" (organization_id);

CREATE INDEX IF NOT EXISTS "hostname_routes_by_endpoint_idx" ON "hostname_routes" (endpoint_id);

CREATE INDEX IF NOT EXISTS "hostname_routes_by_network_enabled_idx" ON "hostname_routes" (network_id, enabled);

CREATE INDEX IF NOT EXISTS "idx_audit_org_actor" ON "audit_events" (organization_id, actor_id, "time");

CREATE INDEX IF NOT EXISTS "idx_audit_org_class" ON "audit_events" (organization_id, class_uid, "time");

CREATE INDEX IF NOT EXISTS "idx_audit_org_target" ON "audit_events" (organization_id, target_type, target_id, "time");

CREATE INDEX IF NOT EXISTS "idx_audit_org_time" ON "audit_events" (organization_id, "time");

CREATE INDEX IF NOT EXISTS "internal_certificates_by_endpoint_idx" ON "internal_certificates" (endpoint_id);

CREATE INDEX IF NOT EXISTS "internal_certificates_by_organization_idx" ON "internal_certificates" (organization_id);

CREATE INDEX IF NOT EXISTS "invitation_email_idx" ON "invitation" (email);

CREATE INDEX IF NOT EXISTS "invitation_organization_id_idx" ON "invitation" (organization_id);

CREATE INDEX IF NOT EXISTS "ip_sets_by_org_idx" ON "ip_sets" (organization_id);

CREATE INDEX IF NOT EXISTS "member_organization_id_idx" ON "member" (organization_id);

CREATE INDEX IF NOT EXISTS "member_user_id_idx" ON "member" (user_id);

CREATE INDEX IF NOT EXISTS "network_memberships_by_last_seen_idx" ON "network_memberships" (last_seen);

CREATE INDEX IF NOT EXISTS "network_memberships_by_network_idx" ON "network_memberships" (network_id);

CREATE INDEX IF NOT EXISTS "node_attributes_by_endpoint_idx" ON "node_attributes" (endpoint_id);

CREATE INDEX IF NOT EXISTS "node_attributes_by_org_idx" ON "node_attributes" (organization_id);

CREATE INDEX IF NOT EXISTS "node_group_members_by_endpoint_idx" ON "node_group_members" (endpoint_id);

CREATE INDEX IF NOT EXISTS "node_groups_by_network_idx" ON "node_groups" (network_id);

CREATE INDEX IF NOT EXISTS "oauth_access_token_authorization_code_id_idx" ON "oauth_access_token" (authorization_code_id);

CREATE INDEX IF NOT EXISTS "oauth_access_token_client_id_idx" ON "oauth_access_token" (client_id);

CREATE INDEX IF NOT EXISTS "oauth_access_token_refresh_id_idx" ON "oauth_access_token" (refresh_id);

CREATE INDEX IF NOT EXISTS "oauth_access_token_session_id_idx" ON "oauth_access_token" (session_id);

CREATE INDEX IF NOT EXISTS "oauth_access_token_user_id_idx" ON "oauth_access_token" (user_id);

CREATE INDEX IF NOT EXISTS "oauth_access_tokens_by_client_idx" ON "oauth_access_tokens" (client_id);

CREATE INDEX IF NOT EXISTS "oauth_client_reference_id_idx" ON "oauth_client" (reference_id);

CREATE INDEX IF NOT EXISTS "oauth_client_resource_client_id_idx" ON "oauth_client_resource" (client_id);

CREATE UNIQUE INDEX IF NOT EXISTS "oauth_client_resource_client_resource_uidx" ON "oauth_client_resource" (client_id, resource_id);

CREATE INDEX IF NOT EXISTS "oauth_client_resource_resource_id_idx" ON "oauth_client_resource" (resource_id);

CREATE INDEX IF NOT EXISTS "oauth_client_user_id_idx" ON "oauth_client" (user_id);

CREATE INDEX IF NOT EXISTS "oauth_clients_by_org_idx" ON "oauth_clients" (organization_id);

CREATE INDEX IF NOT EXISTS "oauth_consent_client_id_idx" ON "oauth_consent" (client_id);

CREATE INDEX IF NOT EXISTS "oauth_consent_user_id_idx" ON "oauth_consent" (user_id);

CREATE INDEX IF NOT EXISTS "oauth_refresh_token_authorization_code_id_idx" ON "oauth_refresh_token" (authorization_code_id);

CREATE INDEX IF NOT EXISTS "oauth_refresh_token_client_id_idx" ON "oauth_refresh_token" (client_id);

CREATE INDEX IF NOT EXISTS "oauth_refresh_token_session_id_idx" ON "oauth_refresh_token" (session_id);

CREATE INDEX IF NOT EXISTS "oauth_refresh_token_user_id_idx" ON "oauth_refresh_token" (user_id);

CREATE INDEX IF NOT EXISTS "organization_cas_by_organization_idx" ON "organization_cas" (organization_id);

CREATE INDEX IF NOT EXISTS "organization_deleted_at_idx" ON "organization" (deleted_at);

CREATE INDEX IF NOT EXISTS "organization_domains_by_org_idx" ON "organization_domains" (organization_id);

CREATE INDEX IF NOT EXISTS "organization_role_organization_id_idx" ON "organization_role" (organization_id);

CREATE INDEX IF NOT EXISTS "organization_slug_idx" ON "organization" (slug);

CREATE INDEX IF NOT EXISTS "peer_metrics_by_network_updated_idx" ON "peer_metrics" (network_id, updated_at);

CREATE INDEX IF NOT EXISTS "policies_by_network_order_idx" ON "policies" (network_id, order_index) WHERE (network_id IS NOT NULL);

CREATE INDEX IF NOT EXISTS "policies_by_network_priority_idx" ON "policies" (network_id, priority) WHERE (network_id IS NOT NULL);

CREATE INDEX IF NOT EXISTS "policies_by_org_order_idx" ON "policies" (organization_id, order_index);

CREATE INDEX IF NOT EXISTS "policies_by_org_priority_idx" ON "policies" (organization_id, priority);

CREATE UNIQUE INDEX IF NOT EXISTS "policies_org_slug_unique" ON "policies" (organization_id, slug) WHERE (slug IS NOT NULL);

CREATE INDEX IF NOT EXISTS "policy_revisions_by_org_created_idx" ON "policy_revisions" (organization_id, created_at);

CREATE INDEX IF NOT EXISTS "posture_attributes_by_endpoint_idx" ON "posture_attributes" (endpoint_id);

CREATE INDEX IF NOT EXISTS "posture_attributes_by_expires_idx" ON "posture_attributes" (expires_at);

CREATE INDEX IF NOT EXISTS "posture_attributes_by_org_idx" ON "posture_attributes" (organization_id);

CREATE INDEX IF NOT EXISTS "posture_definitions_by_network_idx" ON "posture_definitions" (network_id);

CREATE UNIQUE INDEX IF NOT EXISTS "posture_definitions_network_name_uidx" ON "posture_definitions" (organization_id, network_id, name) WHERE (network_id IS NOT NULL);

CREATE UNIQUE INDEX IF NOT EXISTS "posture_definitions_org_name_uidx" ON "posture_definitions" (organization_id, name) WHERE (network_id IS NULL);

CREATE INDEX IF NOT EXISTS "posture_evaluations_by_endpoint_evaluated_idx" ON "posture_evaluations" (endpoint_id, evaluated_at);

CREATE INDEX IF NOT EXISTS "posture_evaluations_by_org_idx" ON "posture_evaluations" (organization_id);

CREATE INDEX IF NOT EXISTS "posture_integrations_by_org_idx" ON "posture_integrations" (organization_id);

CREATE INDEX IF NOT EXISTS "posture_org_settings_by_network_idx" ON "posture_org_settings" (network_id);

CREATE UNIQUE INDEX IF NOT EXISTS "posture_org_settings_network_uidx" ON "posture_org_settings" (organization_id, network_id) WHERE (network_id IS NOT NULL);

CREATE UNIQUE INDEX IF NOT EXISTS "posture_org_settings_org_default_uidx" ON "posture_org_settings" (organization_id) WHERE (network_id IS NULL);

CREATE INDEX IF NOT EXISTS "posture_webhooks_by_org_idx" ON "posture_webhooks" (organization_id);

CREATE INDEX IF NOT EXISTS "relay_heartbeats_by_relay_recorded_idx" ON "relay_heartbeats" (relay_id, recorded_at);

CREATE INDEX IF NOT EXISTS "relay_registration_tokens_by_expires_at_idx" ON "relay_registration_tokens" (expires_at);

CREATE INDEX IF NOT EXISTS "relays_by_deployment_status_idx" ON "relays" (status) WHERE (organization_id IS NULL);

CREATE INDEX IF NOT EXISTS "relays_by_organization_status_idx" ON "relays" (organization_id, status);

CREATE UNIQUE INDEX IF NOT EXISTS "relays_deployment_name_unique" ON "relays" (name) WHERE (organization_id IS NULL);

CREATE UNIQUE INDEX IF NOT EXISTS "relays_organization_name_unique" ON "relays" (organization_id, name) WHERE (organization_id IS NOT NULL);

CREATE INDEX IF NOT EXISTS "serve_sessions_by_serve_idx" ON "serve_sessions" (serve_id);

CREATE INDEX IF NOT EXISTS "serve_sessions_by_serve_last_seen_idx" ON "serve_sessions" (serve_id, last_seen_at);

CREATE INDEX IF NOT EXISTS "serves_by_endpoint_idx" ON "serves" (endpoint_id);

CREATE INDEX IF NOT EXISTS "serves_by_network_status_idx" ON "serves" (network_id, status);

CREATE INDEX IF NOT EXISTS "serves_by_organization_idx" ON "serves" (organization_id);

CREATE INDEX IF NOT EXISTS "session_active_organization_id_idx" ON "session" (active_organization_id);

CREATE INDEX IF NOT EXISTS "session_user_id_idx" ON "session" (user_id);

CREATE INDEX IF NOT EXISTS "ssh_auth_challenges_by_endpoint_idx" ON "ssh_auth_challenges" (endpoint_id);

CREATE INDEX IF NOT EXISTS "ssh_auth_challenges_by_expires_at_idx" ON "ssh_auth_challenges" (expires_at);

CREATE INDEX IF NOT EXISTS "ssh_auth_challenges_by_proof_idx" ON "ssh_auth_challenges" (proof_token);

CREATE INDEX IF NOT EXISTS "ssh_auth_checks_by_org_idx" ON "ssh_auth_checks" (organization_id);

CREATE INDEX IF NOT EXISTS "ssh_policies_by_network_priority_idx" ON "ssh_policies" (network_id, priority);

CREATE INDEX IF NOT EXISTS "ssh_recordings_by_network_created_idx" ON "ssh_recordings" (network_id, created_at);

CREATE INDEX IF NOT EXISTS "ssh_recordings_by_org_created_idx" ON "ssh_recordings" (organization_id, created_at);

CREATE INDEX IF NOT EXISTS "ssh_recordings_by_session_idx" ON "ssh_recordings" (session_id);

CREATE INDEX IF NOT EXISTS "ssh_sessions_by_dst_started_idx" ON "ssh_sessions" (dst_endpoint_id, started_at);

CREATE INDEX IF NOT EXISTS "ssh_sessions_by_network_started_idx" ON "ssh_sessions" (network_id, started_at);

CREATE INDEX IF NOT EXISTS "ssh_sessions_by_org_started_idx" ON "ssh_sessions" (organization_id, started_at);

CREATE INDEX IF NOT EXISTS "ssh_sessions_by_status_idx" ON "ssh_sessions" (status);

CREATE INDEX IF NOT EXISTS "sso_provider_organization_id_idx" ON "sso_provider" (organization_id);

CREATE INDEX IF NOT EXISTS "sso_provider_provider_id_idx" ON "sso_provider" (provider_id);

CREATE INDEX IF NOT EXISTS "subnet_routes_by_endpoint_idx" ON "subnet_routes" (endpoint_id);

CREATE INDEX IF NOT EXISTS "subnet_routes_by_network_enabled_idx" ON "subnet_routes" (network_id, enabled);

CREATE INDEX IF NOT EXISTS "subscription_reference_id_idx" ON "subscription" (reference_id);

CREATE INDEX IF NOT EXISTS "subscription_stripe_customer_id_idx" ON "subscription" (stripe_customer_id);

CREATE INDEX IF NOT EXISTS "tag_definitions_by_org_idx" ON "tag_definitions" (organization_id);

CREATE INDEX IF NOT EXISTS "tunnel_request_logs_by_created_idx" ON "tunnel_request_logs" (created_at);

CREATE INDEX IF NOT EXISTS "tunnel_request_logs_by_organization_created_idx" ON "tunnel_request_logs" (organization_id, created_at);

CREATE INDEX IF NOT EXISTS "tunnel_request_logs_by_tunnel_created_idx" ON "tunnel_request_logs" (tunnel_id, created_at);

CREATE INDEX IF NOT EXISTS "tunnel_routing_rules_by_organization_idx" ON "tunnel_routing_rules" (organization_id);

CREATE INDEX IF NOT EXISTS "tunnel_routing_rules_by_tunnel_priority_idx" ON "tunnel_routing_rules" (tunnel_id, priority);

CREATE INDEX IF NOT EXISTS "tunnels_by_edge_idx" ON "tunnels" (edge_id);

CREATE INDEX IF NOT EXISTS "tunnels_by_endpoint_idx" ON "tunnels" (endpoint_id);

CREATE INDEX IF NOT EXISTS "tunnels_by_expires_at_idx" ON "tunnels" (expires_at);

CREATE INDEX IF NOT EXISTS "tunnels_by_network_idx" ON "tunnels" (network_id);

CREATE INDEX IF NOT EXISTS "tunnels_by_organization_idx" ON "tunnels" (organization_id);

CREATE INDEX IF NOT EXISTS "tunnels_by_status_idx" ON "tunnels" (status);

CREATE INDEX IF NOT EXISTS "verification_identifier_idx" ON "verification" (identifier);

