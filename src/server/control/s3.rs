//! Generic pure-Rust S3 SigV4 HTTP client for SSH recording offload and audit archives.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use hmac::{Hmac, KeyInit, Mac};
use jiff::Timestamp;
use jiff::tz::TimeZone;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HOST, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Method, Url};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use zeroize::Zeroizing;

use crate::server::control::config::{S3StorageConfig, load_secret_file};

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
struct S3Credentials {
    access_key: Zeroizing<String>,
    secret_key: Zeroizing<String>,
    session_token: Option<Zeroizing<String>>,
    expires_at: Option<u64>,
}

enum CredentialSource {
    Static(S3Credentials),
    Ephemeral {
        credentials_url: String,
        token_file: Option<PathBuf>,
        cached: Arc<RwLock<Option<S3Credentials>>>,
    },
}

#[derive(Deserialize)]
struct EphemeralCredsResponse {
    access_key_id: String,
    secret_access_key: String,
    #[serde(default)]
    session_token: Option<String>,
    #[serde(default)]
    expires_at: Option<u64>,
}

#[derive(Clone)]
pub struct S3Client {
    endpoint: Url,
    bucket: String,
    prefix: String,
    region: String,
    force_path_style: bool,
    credentials: Arc<CredentialSource>,
    http: Client,
}

impl S3Client {
    pub fn from_config(cfg: &S3StorageConfig) -> Result<Self> {
        cfg.validate()?;
        let endpoint = Url::parse(cfg.endpoint.trim())
            .with_context(|| format!("invalid [storage.s3] endpoint {:?}", cfg.endpoint))?;
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(60))
            .build()
            .context("build S3 HTTP client")?;

        let source =
            if let (Some(ak_path), Some(sk_path)) = (&cfg.access_key_file, &cfg.secret_key_file) {
                let access_key = load_secret_file(ak_path, "s3 access_key_file")?;
                let secret_key = load_secret_file(sk_path, "s3 secret_key_file")?;
                CredentialSource::Static(S3Credentials {
                    access_key,
                    secret_key,
                    session_token: None,
                    expires_at: None,
                })
            } else if let Some(ref url) = cfg.credentials_url {
                CredentialSource::Ephemeral {
                    credentials_url: url.trim().to_string(),
                    token_file: cfg.token_file.clone(),
                    cached: Arc::new(RwLock::new(None)),
                }
            } else {
                bail!("[storage.s3] requires static key files or credentials_url");
            };

        Ok(Self {
            endpoint,
            bucket: cfg.bucket.trim().to_string(),
            prefix: cfg.prefix.trim().trim_matches('/').to_string(),
            region: cfg.region.trim().to_string(),
            force_path_style: cfg.force_path_style,
            credentials: Arc::new(source),
            http,
        })
    }

    pub fn from_static(
        endpoint: &str,
        bucket: impl Into<String>,
        prefix: impl Into<String>,
        region: impl Into<String>,
        force_path_style: bool,
        access_key: impl Into<String>,
        secret_key: impl Into<String>,
    ) -> Result<Self> {
        let endpoint = Url::parse(endpoint).context("parse S3 endpoint")?;
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30))
            .build()
            .context("build S3 HTTP client")?;
        Ok(Self {
            endpoint,
            bucket: bucket.into(),
            prefix: prefix.into().trim_matches('/').to_string(),
            region: region.into(),
            force_path_style,
            credentials: Arc::new(CredentialSource::Static(S3Credentials {
                access_key: Zeroizing::new(access_key.into()),
                secret_key: Zeroizing::new(secret_key.into()),
                session_token: None,
                expires_at: None,
            })),
            http,
        })
    }

    pub fn object_key(&self, rel: &str) -> String {
        let rel = rel.trim_start_matches('/');
        if self.prefix.is_empty() {
            rel.to_string()
        } else {
            format!("{}/{rel}", self.prefix)
        }
    }

    async fn resolve_credentials(&self) -> Result<S3Credentials> {
        match &*self.credentials {
            CredentialSource::Static(c) => Ok(c.clone()),
            CredentialSource::Ephemeral {
                credentials_url,
                token_file,
                cached,
            } => {
                let now = oath::token::unix_now();
                if let Some(ref c) = *cached.read().await
                    && c.expires_at.is_none_or(|exp| now.saturating_add(30) < exp)
                {
                    return Ok(c.clone());
                }
                let mut req = self.http.post(credentials_url);
                if let Some(path) = token_file {
                    let tok = load_secret_file(path, "s3 token_file")?;
                    req = req.bearer_auth(tok.as_str());
                }
                let resp = req
                    .send()
                    .await
                    .with_context(|| format!("POST {credentials_url}"))?;
                let status = resp.status();
                if !status.is_success() {
                    let text = resp.text().await.unwrap_or_default();
                    bail!("S3 credential exchange failed ({status}): {text}");
                }
                let parsed: EphemeralCredsResponse =
                    resp.json().await.context("parse S3 credential exchange")?;
                let creds = S3Credentials {
                    access_key: Zeroizing::new(parsed.access_key_id),
                    secret_key: Zeroizing::new(parsed.secret_access_key),
                    session_token: parsed.session_token.map(Zeroizing::new),
                    expires_at: parsed.expires_at.or(Some(now.saturating_add(300))),
                };
                *cached.write().await = Some(creds.clone());
                Ok(creds)
            }
        }
    }

    fn build_object_url(&self, key: &str) -> Result<(Url, String, String)> {
        let clean_key = key.trim_start_matches('/');
        let encoded_key = encode_s3_path(clean_key);
        let mut url = self.endpoint.clone();
        let canonical_uri = if self.force_path_style {
            let base = self.endpoint.path().trim_end_matches('/');
            let path = format!("{base}/{}/{encoded_key}", encode_uri_segment(&self.bucket));
            url.set_path(&path);
            path
        } else {
            let host = self
                .endpoint
                .host_str()
                .ok_or_else(|| anyhow!("S3 endpoint missing host"))?;
            let vhost = format!("{}.{host}", self.bucket);
            url.set_host(Some(&vhost))
                .context("set virtual-hosted S3 bucket")?;
            let path = format!("/{encoded_key}");
            url.set_path(&path);
            path
        };
        let host_header = match url.port() {
            Some(p) => format!("{}:{p}", url.host_str().unwrap_or_default()),
            None => url.host_str().unwrap_or_default().to_string(),
        };
        Ok((url, canonical_uri, host_header))
    }

    pub async fn put_object(&self, key: &str, body: &[u8], content_type: &str) -> Result<()> {
        let creds = self.resolve_credentials().await?;
        let (url, canonical_uri, host_header) = self.build_object_url(key)?;
        let headers = sign_sigv4(
            "PUT",
            &canonical_uri,
            "",
            &host_header,
            body,
            &self.region,
            &creds,
            Timestamp::now(),
        )?;
        let mut req = self.http.request(Method::PUT, url);
        req = req.header(CONTENT_TYPE, content_type);
        for (k, v) in &headers {
            req = req.header(k, v);
        }
        let resp = req
            .body(body.to_vec())
            .send()
            .await
            .with_context(|| format!("S3 PUT {key}"))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            bail!("S3 PUT {key} failed ({status}): {text}");
        }
        Ok(())
    }

    pub async fn get_object(&self, key: &str) -> Result<Vec<u8>> {
        let creds = self.resolve_credentials().await?;
        let (url, canonical_uri, host_header) = self.build_object_url(key)?;
        let headers = sign_sigv4(
            "GET",
            &canonical_uri,
            "",
            &host_header,
            &[],
            &self.region,
            &creds,
            Timestamp::now(),
        )?;
        let mut req = self.http.request(Method::GET, url);
        for (k, v) in &headers {
            req = req.header(k, v);
        }
        let resp = req.send().await.with_context(|| format!("S3 GET {key}"))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            bail!("S3 GET {key} failed ({status}): {text}");
        }
        Ok(resp.bytes().await.context("read S3 GET body")?.to_vec())
    }
}

#[allow(clippy::too_many_arguments)]
fn sign_sigv4(
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
    host: &str,
    payload: &[u8],
    region: &str,
    creds: &S3Credentials,
    now: Timestamp,
) -> Result<HeaderMap> {
    let zoned = now.to_zoned(TimeZone::UTC);
    let amz_date = zoned.strftime("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = zoned.strftime("%Y%m%d").to_string();
    let payload_hash = hex::encode(Sha256::digest(payload));

    let mut canonical_headers_list: Vec<(&str, &str)> = vec![
        ("host", host),
        ("x-amz-content-sha256", &payload_hash),
        ("x-amz-date", &amz_date),
    ];
    if let Some(ref tok) = creds.session_token {
        canonical_headers_list.push(("x-amz-security-token", tok.as_str()));
    }
    canonical_headers_list.sort_by(|a, b| a.0.cmp(b.0));

    let mut canonical_headers = String::new();
    let mut signed_headers_parts = Vec::with_capacity(canonical_headers_list.len());
    for (k, v) in &canonical_headers_list {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v.trim());
        canonical_headers.push('\n');
        signed_headers_parts.push(*k);
    }
    let signed_headers = signed_headers_parts.join(";");

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );

    let k_secret = format!("AWS4{}", creds.secret_key.as_str());
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, b"s3")?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

    let auth_header = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        creds.access_key.as_str()
    );

    let mut out = HeaderMap::new();
    out.insert(HOST, HeaderValue::from_str(host)?);
    out.insert(
        HeaderName::from_static("x-amz-content-sha256"),
        HeaderValue::from_str(&payload_hash)?,
    );
    out.insert(
        HeaderName::from_static("x-amz-date"),
        HeaderValue::from_str(&amz_date)?,
    );
    if let Some(ref tok) = creds.session_token {
        out.insert(
            HeaderName::from_static("x-amz-security-token"),
            HeaderValue::from_str(tok.as_str())?,
        );
    }
    out.insert(AUTHORIZATION, HeaderValue::from_str(&auth_header)?);
    Ok(out)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key)?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn encode_uri_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn encode_s3_path(key: &str) -> String {
    key.split('/')
        .map(encode_uri_segment)
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sigv4_signing_is_deterministic_and_formats_expected_headers() {
        let creds = S3Credentials {
            access_key: Zeroizing::new("TESTACCESSKEY".into()),
            secret_key: Zeroizing::new("TESTSECRETKEY".into()),
            session_token: Some(Zeroizing::new("SESSIONTOK".into())),
            expires_at: None,
        };
        let ts: Timestamp = "2026-12-12T01:02:03Z".parse().unwrap();
        let headers = sign_sigv4(
            "PUT",
            "/warp-recordings/ssh/test.cast",
            "",
            "127.0.0.1:9000",
            b"hello world",
            "us-east-1",
            &creds,
            ts,
        )
        .unwrap();
        assert_eq!(
            headers.get("x-amz-date").unwrap().to_str().unwrap(),
            "20261212T010203Z"
        );
        assert_eq!(
            headers
                .get("x-amz-security-token")
                .unwrap()
                .to_str()
                .unwrap(),
            "SESSIONTOK"
        );
        let auth = headers.get(AUTHORIZATION).unwrap().to_str().unwrap();
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=TESTACCESSKEY/20261212/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token, Signature="
        ));
    }
}
