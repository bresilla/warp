use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use axum::http::header::HeaderName;
use clap::Args as ClapArgs;
pub use oath::config::{LoadedProxyAuth, ProxyAuthConfig, parse_ip_or_cidr};
use secrecy::SecretString;
use serde::Deserialize;

pub const DEFAULT_BIND: &str = "0.0.0.0:8080";
pub const DEFAULT_INTERNAL_BIND: &str = "127.0.0.1:9090";
pub const DEFAULT_ADMIN_BIND: &str = "127.0.0.1:9091";
pub const DEFAULT_DATABASE_URL: &str = "sqlite:///var/lib/warp/warp.db?mode=rwc";

#[derive(ClapArgs, Debug, Clone)]
pub struct Args {
    /// Optional TOML server config file supporting [auth.token] and [auth.proxy].
    #[arg(long, env = "WARP_SERVER_CONFIG")]
    pub config: Option<PathBuf>,

    #[arg(long, env = "WARP_BIND")]
    pub bind: Option<String>,

    /// Internal bind for /metrics and /ready (do NOT expose publicly).
    #[arg(long, env = "WARP_INTERNAL_BIND")]
    pub internal_bind: Option<String>,

    /// Admin bind for HMAC-protected /internal/v1 (management service only).
    #[arg(long, env = "WARP_ADMIN_BIND")]
    pub admin_bind: Option<String>,

    /// Shared HMAC secret for management → control-plane internal API.
    #[arg(long, env = "WARP_SERVICE_SECRET")]
    pub service_secret: Option<SecretString>,

    /// AES-256 key for decrypting internal-CA leaf private keys (same as management).
    /// 64-char hex or 32-byte base64. Required when encrypted CA keys are used.
    #[arg(long, env = "WARP_CA_ENCRYPTION_KEY")]
    pub ca_encryption_key: Option<String>,

    /// Base64-encoded 32-byte Ed25519 policy signing key (shared across replicas).
    #[arg(long, env = "WARP_POLICY_KEY")]
    pub policy_key_env: Option<String>,

    /// SQLite database path or URL, e.g. sqlite:///var/lib/warp/warp.db?mode=rwc
    #[arg(long, env = "DATABASE_URL")]
    pub database_url: Option<String>,

    /// Path to policy signing key file when WARP_POLICY_KEY env is unset (dev only).
    #[arg(long, env = "WARP_POLICY_KEY_PATH", default_value = "./policy.key")]
    pub policy_key_path: String,

    /// Enable JSON structured logging (recommended in production).
    #[arg(long, env = "WARP_JSON_LOGS")]
    pub json_logs: bool,

    /// OTLP collector endpoint. When set, tracing is exported.
    #[arg(long, env = "WARP_OTLP_ENDPOINT")]
    pub otlp_endpoint: Option<String>,

    /// TTL (seconds) beyond which a device without heartbeats is evicted from its IP.
    #[arg(long, env = "WARP_STALE_TTL_SECS", default_value_t = 90)]
    pub stale_ttl_secs: u64,

    /// Rate limit for /v1/enroll (requests / minute / source).
    #[arg(long, env = "WARP_RL_ENROLL", default_value_t = 10)]
    pub rl_enroll_per_min: u32,

    /// Rate limit for other authenticated endpoints (requests / minute / source).
    #[arg(long, env = "WARP_RL_DEFAULT", default_value_t = 60)]
    pub rl_default_per_min: u32,

    /// HS512 token secret file fallback when not configured in TOML.
    #[arg(long, env = "WARP_TOKEN_HS512_SECRET_FILE")]
    pub token_hs512_secret_file: Option<PathBuf>,

    /// ML-DSA-65 token signing key file fallback when not configured in TOML.
    #[arg(long, env = "WARP_TOKEN_MLDSA65_SECRET_FILE")]
    pub token_mldsa65_secret_file: Option<PathBuf>,

    /// ML-DSA-65 verify-only public key file fallback when not configured in TOML.
    #[arg(long, env = "WARP_TOKEN_MLDSA65_PUBKEY_FILE")]
    pub token_mldsa65_pubkey_file: Option<PathBuf>,

    /// Legacy HS256 token secret file fallback when not configured in TOML.
    #[arg(long, env = "WARP_TOKEN_HS256_SECRET_FILE")]
    pub token_hs256_secret_file: Option<PathBuf>,

    /// Expected JWT issuer fallback when not configured in TOML.
    #[arg(long, env = "WARP_TOKEN_ISSUER")]
    pub token_issuer: Option<String>,

    /// Expected JWT audience fallback when not configured in TOML.
    #[arg(long, env = "WARP_TOKEN_AUDIENCE")]
    pub token_audience: Option<String>,

    /// Require every verified JWT jti to exist in the local auth_tokens ledger.
    #[arg(
        long,
        env = "WARP_TOKEN_REQUIRE_REGISTERED_JTI",
        default_value_t = false
    )]
    pub token_require_registered_jti: bool,
}

impl Args {
    pub fn apply_file_defaults(&mut self, file: &ServerFileConfig) {
        if self.bind.is_none() {
            self.bind = file.bind.clone().or_else(|| Some(DEFAULT_BIND.to_string()));
        }
        if self.internal_bind.is_none() {
            self.internal_bind = file
                .internal_bind
                .clone()
                .or_else(|| Some(DEFAULT_INTERNAL_BIND.to_string()));
        }
        if self.admin_bind.is_none() {
            self.admin_bind = file
                .admin_bind
                .clone()
                .or_else(|| Some(DEFAULT_ADMIN_BIND.to_string()));
        }
        if self.database_url.is_none() {
            self.database_url = file
                .database_url
                .clone()
                .or_else(|| Some(DEFAULT_DATABASE_URL.to_string()));
        }
    }

    pub fn bind_addr(&self) -> &str {
        self.bind.as_deref().unwrap_or(DEFAULT_BIND)
    }

    pub fn internal_bind_addr(&self) -> &str {
        self.internal_bind
            .as_deref()
            .unwrap_or(DEFAULT_INTERNAL_BIND)
    }

    pub fn admin_bind_addr(&self) -> &str {
        self.admin_bind.as_deref().unwrap_or(DEFAULT_ADMIN_BIND)
    }

    pub fn database_url_str(&self) -> &str {
        self.database_url.as_deref().unwrap_or(DEFAULT_DATABASE_URL)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ServerFileConfig {
    #[serde(default, alias = "database_url", rename = "database-url")]
    pub database_url: Option<String>,
    #[serde(default)]
    pub bind: Option<String>,
    #[serde(default, alias = "internal_bind", rename = "internal-bind")]
    pub internal_bind: Option<String>,
    #[serde(default, alias = "admin_bind", rename = "admin-bind")]
    pub admin_bind: Option<String>,
    #[serde(default)]
    pub auth: AuthFileConfig,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuthFileConfig {
    #[serde(default)]
    pub token: Option<TokenAuthConfig>,
    #[serde(default)]
    pub proxy: Option<ProxyAuthConfig>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TokenAuthConfig {
    #[serde(default, alias = "hs512_secret_file", rename = "hs512-secret-file")]
    pub hs512_secret_file: Option<PathBuf>,
    #[serde(default, alias = "mldsa65_secret_file", rename = "mldsa65-secret-file")]
    pub mldsa65_secret_file: Option<PathBuf>,
    #[serde(default, alias = "mldsa65_pubkey_file", rename = "mldsa65-pubkey-file")]
    pub mldsa65_pubkey_file: Option<PathBuf>,
    #[serde(default, alias = "hs256_secret_file", rename = "hs256-secret-file")]
    pub hs256_secret_file: Option<PathBuf>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(
        default,
        alias = "require_registered_jti",
        rename = "require-registered-jti"
    )]
    pub require_registered_jti: bool,
}

impl TokenAuthConfig {
    pub fn validate(&self) -> Result<()> {
        if let Some(aud) = &self.audience
            && aud.trim().is_empty()
        {
            bail!("[auth.token] audience must not be empty");
        }
        Ok(())
    }
}

pub fn validate_proxy_config(proxy: &ProxyAuthConfig) -> Result<()> {
    if proxy.trusted_unix_socket {
        bail!(
            "[auth.proxy] trusted-unix-socket is not supported; \
             http::serve currently binds TCP listeners only"
        );
    }
    proxy.validate()?;
    if proxy.header.trim().is_empty() {
        bail!("[auth.proxy] header must not be empty");
    }
    HeaderName::from_bytes(proxy.header.as_bytes())
        .with_context(|| format!("[auth.proxy] invalid header name {:?}", proxy.header))?;
    if proxy.groups_header.trim().is_empty() {
        bail!("[auth.proxy] groups-header must not be empty");
    }
    HeaderName::from_bytes(proxy.groups_header.as_bytes()).with_context(|| {
        format!(
            "[auth.proxy] invalid groups-header name {:?}",
            proxy.groups_header
        )
    })?;
    if proxy.admin_group.trim().is_empty() {
        bail!("[auth.proxy] admin-group must not be empty");
    }
    Ok(())
}

impl ServerFileConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read server config {}", path.display()))?;
        Self::parse_toml(&text)
    }

    pub fn parse_toml(text: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(text).context("parse server TOML config")?;
        if let Some(tok) = &cfg.auth.token {
            tok.validate()?;
        }
        if let Some(proxy) = &cfg.auth.proxy {
            validate_proxy_config(proxy)?;
        }
        Ok(cfg)
    }

    pub fn merge_env_fallbacks(&mut self, args: &Args) {
        let has_env_token = args.token_hs512_secret_file.is_some()
            || args.token_mldsa65_secret_file.is_some()
            || args.token_mldsa65_pubkey_file.is_some()
            || args.token_hs256_secret_file.is_some()
            || args.token_issuer.is_some()
            || args.token_audience.is_some()
            || args.token_require_registered_jti;
        if has_env_token {
            let tok = self.auth.token.get_or_insert_with(TokenAuthConfig::default);
            if tok.hs512_secret_file.is_none() {
                tok.hs512_secret_file = args.token_hs512_secret_file.clone();
            }
            if tok.mldsa65_secret_file.is_none() {
                tok.mldsa65_secret_file = args.token_mldsa65_secret_file.clone();
            }
            if tok.mldsa65_pubkey_file.is_none() {
                tok.mldsa65_pubkey_file = args.token_mldsa65_pubkey_file.clone();
            }
            if tok.hs256_secret_file.is_none() {
                tok.hs256_secret_file = args.token_hs256_secret_file.clone();
            }
            if tok.issuer.is_none() {
                tok.issuer = args.token_issuer.clone();
            }
            if tok.audience.is_none() {
                tok.audience = args.token_audience.clone();
            }
            if args.token_require_registered_jti {
                tok.require_registered_jti = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Wrapper {
        #[command(flatten)]
        serve: Args,
    }

    #[test]
    fn cli_explicit_default_overrides_toml() {
        let file = ServerFileConfig::parse_toml(
            r#"
bind = "127.0.0.1:9999"
internal-bind = "127.0.0.1:9990"
admin-bind = "127.0.0.1:9991"
database-url = "sqlite:///tmp/from-toml.db"
"#,
        )
        .unwrap();

        let mut explicit = Wrapper::parse_from(["warp", "--bind", DEFAULT_BIND]).serve;
        explicit.apply_file_defaults(&file);
        assert_eq!(explicit.bind_addr(), DEFAULT_BIND);
        assert_eq!(explicit.internal_bind_addr(), "127.0.0.1:9990");
        assert_eq!(explicit.admin_bind_addr(), "127.0.0.1:9991");
        assert_eq!(explicit.database_url_str(), "sqlite:///tmp/from-toml.db");

        let mut omitted = Wrapper::parse_from(["warp"]).serve;
        omitted.apply_file_defaults(&file);
        assert_eq!(omitted.bind_addr(), "127.0.0.1:9999");

        let mut empty = Wrapper::parse_from(["warp"]).serve;
        empty.apply_file_defaults(&ServerFileConfig::default());
        assert_eq!(empty.bind_addr(), DEFAULT_BIND);
        assert_eq!(empty.database_url_str(), DEFAULT_DATABASE_URL);
    }

    #[test]
    fn rejects_empty_audience_and_invalid_proxy_config() {
        assert!(
            ServerFileConfig::parse_toml(
                r#"
[auth.token]
audience = "   "
"#
            )
            .is_err()
        );
        assert!(
            ServerFileConfig::parse_toml(
                r#"
[auth.proxy]
trusted-unix-socket = true
"#
            )
            .is_err()
        );
        assert!(
            ServerFileConfig::parse_toml(
                r#"
[auth.proxy]
trusted-proxies = ["127.0.0.1"]
header = "bad header"
"#
            )
            .is_err()
        );
        assert!(
            ServerFileConfig::parse_toml(
                r#"
[auth.proxy]
trusted-proxies = ["127.0.0.1"]
admin-group = " "
"#
            )
            .is_err()
        );
    }
}
