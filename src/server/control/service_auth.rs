//! HMAC authentication for management → control-plane internal API.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use dashmap::DashMap;
use hmac::{Hmac, KeyInit, Mac};
use jiff::{SignedDuration, Timestamp};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const HDR_TIMESTAMP: &str = "x-warp-timestamp";
const HDR_NONCE: &str = "x-warp-nonce";
const HDR_SIGNATURE: &str = "x-warp-signature";
const MAX_SKEW: SignedDuration = SignedDuration::from_secs(60);
const NONCE_TTL: SignedDuration = SignedDuration::from_mins(5);
const MAX_SEEN_NONCES: usize = 50_000;
const MAX_NONCE_LEN: usize = 128;
const PRUNE_INTERVAL_SECS: i64 = 30;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct ServiceAuth {
    secret: Zeroizing<Vec<u8>>,
    seen_nonces: Arc<DashMap<String, Timestamp>>,
    last_prune: Arc<AtomicI64>,
}

impl ServiceAuth {
    pub fn new(secret: &str) -> anyhow::Result<Self> {
        if secret.len() < 32 {
            anyhow::bail!("WARP_SERVICE_SECRET must be at least 32 characters");
        }
        Ok(Self {
            secret: Zeroizing::new(secret.as_bytes().to_vec()),
            seen_nonces: Arc::new(DashMap::new()),
            last_prune: Arc::new(AtomicI64::new(0)),
        })
    }

    pub async fn verify(
        &self,
        method: &str,
        path: &str,
        headers: &HeaderMap,
        body: &Bytes,
    ) -> Result<(), ServiceAuthError> {
        let timestamp = headers
            .get(HDR_TIMESTAMP)
            .and_then(|v| v.to_str().ok())
            .ok_or(ServiceAuthError::MissingHeader)?;
        let nonce = headers
            .get(HDR_NONCE)
            .and_then(|v| v.to_str().ok())
            .ok_or(ServiceAuthError::MissingHeader)?;
        let signature = headers
            .get(HDR_SIGNATURE)
            .and_then(|v| v.to_str().ok())
            .ok_or(ServiceAuthError::MissingHeader)?;

        if nonce.is_empty() || nonce.len() > MAX_NONCE_LEN {
            return Err(ServiceAuthError::BadSignature);
        }

        let ts = timestamp
            .parse()
            .ok()
            .and_then(|seconds| Timestamp::from_second(seconds).ok())
            .ok_or(ServiceAuthError::InvalidTimestamp)?;
        let now = Timestamp::now();
        if now.duration_since(ts).abs() > MAX_SKEW {
            return Err(ServiceAuthError::StaleTimestamp);
        }

        let mut hasher = Sha256::new();
        hasher.update(body);
        let body_hash = hex::encode(hasher.finalize());
        let canonical = format!("{method}\n{path}\n{timestamp}\n{nonce}\n{body_hash}");

        let mut mac = HmacSha256::new_from_slice(self.secret.as_slice())
            .map_err(|_| ServiceAuthError::BadSignature)?;
        mac.update(canonical.as_bytes());
        let expected = mac.finalize().into_bytes();

        let provided = hex::decode(signature).map_err(|_| ServiceAuthError::BadSignature)?;
        if provided.len() != expected.len()
            || provided.as_slice().ct_eq(expected.as_slice()).unwrap_u8() != 1
        {
            return Err(ServiceAuthError::BadSignature);
        }

        if self.seen_nonces.len() >= MAX_SEEN_NONCES {
            self.maybe_prune_nonces(now, true);
            if self.seen_nonces.len() >= MAX_SEEN_NONCES && !self.seen_nonces.contains_key(nonce) {
                return Err(ServiceAuthError::TooManyRequests);
            }
        } else {
            self.maybe_prune_nonces(now, false);
        }

        if self.seen_nonces.insert(nonce.to_string(), now).is_some() {
            return Err(ServiceAuthError::Replay);
        }

        Ok(())
    }

    fn maybe_prune_nonces(&self, now: Timestamp, force: bool) {
        let now_secs = now.as_second();
        let prev = self.last_prune.load(Ordering::Relaxed);
        if !force && now_secs.saturating_sub(prev) < PRUNE_INTERVAL_SECS {
            return;
        }
        if force
            || self
                .last_prune
                .compare_exchange(prev, now_secs, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.last_prune.store(now_secs, Ordering::Relaxed);
            self.seen_nonces
                .retain(|_, timestamp| now.duration_since(*timestamp) <= NONCE_TTL);
        }
    }
}

#[derive(Debug)]
pub enum ServiceAuthError {
    MissingHeader,
    InvalidTimestamp,
    StaleTimestamp,
    Replay,
    BadSignature,
    TooManyRequests,
}

impl IntoResponse for ServiceAuthError {
    fn into_response(self) -> Response {
        let (status, msg) = match self {
            Self::MissingHeader => (StatusCode::UNAUTHORIZED, "missing service auth headers"),
            Self::InvalidTimestamp | Self::StaleTimestamp => {
                (StatusCode::UNAUTHORIZED, "stale timestamp")
            }
            Self::Replay => (StatusCode::UNAUTHORIZED, "replay detected"),
            Self::BadSignature => (StatusCode::UNAUTHORIZED, "bad signature"),
            Self::TooManyRequests => (StatusCode::TOO_MANY_REQUESTS, "nonce cache full"),
        };
        crate::server::control::http::json_error(status, msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn sign_headers(
        secret: &str,
        method: &str,
        path: &str,
        ts: i64,
        nonce: &str,
        body: &[u8],
    ) -> HeaderMap {
        let body_hash = hex::encode(Sha256::digest(body));
        let canonical = format!("{method}\n{path}\n{ts}\n{nonce}\n{body_hash}");
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(canonical.as_bytes());
        let sig = hex::encode(mac.finalize().into_bytes());

        let mut headers = HeaderMap::new();
        headers.insert(
            HDR_TIMESTAMP,
            HeaderValue::from_str(&ts.to_string()).unwrap(),
        );
        headers.insert(HDR_NONCE, HeaderValue::from_str(nonce).unwrap());
        headers.insert(HDR_SIGNATURE, HeaderValue::from_str(&sig).unwrap());
        headers
    }

    #[tokio::test]
    async fn invalid_signature_does_not_burn_nonce_and_replay_is_rejected() {
        let secret = "s".repeat(48);
        let auth = ServiceAuth::new(&secret).unwrap();
        let body = Bytes::from_static(b"{}");
        let ts = Timestamp::now().as_second();

        let mut bad_headers =
            sign_headers(&secret, "POST", "/internal/v1/test", ts, "nonce-1", &body);
        bad_headers.insert(HDR_SIGNATURE, HeaderValue::from_static("0000"));
        assert!(matches!(
            auth.verify("POST", "/internal/v1/test", &bad_headers, &body)
                .await,
            Err(ServiceAuthError::BadSignature)
        ));

        let good_headers = sign_headers(&secret, "POST", "/internal/v1/test", ts, "nonce-1", &body);
        assert!(
            auth.verify("POST", "/internal/v1/test", &good_headers, &body)
                .await
                .is_ok()
        );

        assert!(matches!(
            auth.verify("POST", "/internal/v1/test", &good_headers, &body)
                .await,
            Err(ServiceAuthError::Replay)
        ));
    }
}
