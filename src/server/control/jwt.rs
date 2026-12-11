use anyhow::{Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;

pub use oath::claims::{
    Audience, ReadWriteAdmin, SERVWORKS_CLAIMS_KEY, ServworksClaims, WarpAccess, glob_matches,
};
pub use oath::token::{
    Claims, TokenAlg, TokenVerifier, generate_hs512_key_b64, generate_mldsa65_keypair_b64,
    load_hmac_key_file, load_mldsa65_pubkey_file, load_mldsa65_secret_file, parse_hmac_key_bytes,
    parse_mldsa65_pubkey_bytes, parse_mldsa65_secret_bytes, unix_now,
};

pub const HS512_MIN_KEY_LEN: usize = 64;
pub const HS256_MIN_KEY_LEN: usize = 32;

#[derive(Debug, Deserialize)]
struct RawSubPayload {
    sub: Option<String>,
}

pub fn verify_token(verifier: &TokenVerifier, token: &str) -> Result<Claims> {
    verify_token_at(verifier, token, unix_now())
}

pub fn verify_token_at(verifier: &TokenVerifier, token: &str, now: u64) -> Result<Claims> {
    let claims = verifier.verify_at(token, now)?;
    validate_warp_claims(token, &claims)?;
    Ok(claims)
}

fn validate_warp_claims(token: &str, claims: &Claims) -> Result<()> {
    if claims.nbf > claims.exp {
        bail!("nbf must not exceed exp");
    }
    if claims.sub.len() > 256 || claims.sub.chars().any(char::is_control) {
        bail!("invalid sub claim");
    }
    if let Some(payload_b64) = token.split('.').nth(1)
        && let Ok(bytes) = URL_SAFE_NO_PAD.decode(payload_b64)
        && let Ok(raw) = serde_json::from_slice::<RawSubPayload>(&bytes)
        && let Some(raw_sub) = raw.sub
        && raw_sub != raw_sub.trim()
    {
        bail!("invalid sub claim");
    }
    Ok(())
}

pub fn org_perms(claims: &Claims, org: &str) -> ReadWriteAdmin {
    if claims.servworks.admin {
        return ReadWriteAdmin::full();
    }
    claims
        .servworks
        .warp
        .as_ref()
        .map(|w| w.org_perms(false, org))
        .unwrap_or_default()
}

pub fn network_perms(claims: &Claims, network: &str) -> ReadWriteAdmin {
    if claims.servworks.admin {
        return ReadWriteAdmin::full();
    }
    claims
        .servworks
        .warp
        .as_ref()
        .map(|w| w.network_perms(false, network))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use oath::golden::{
        GOLDEN_HS512_KEY_HEX, GOLDEN_HS512_TOKEN, GOLDEN_MLDSA65_PK_B64, GOLDEN_MLDSA65_SEED_HEX,
        GOLDEN_MLDSA65_TOKEN,
    };

    use super::*;

    const GOLDEN_NOW: u64 = 1_763_308_800;

    fn hs512_golden_verifier() -> TokenVerifier {
        let key = hex::decode(GOLDEN_HS512_KEY_HEX).unwrap();
        TokenVerifier::from_materials(
            Some(key),
            None,
            None,
            None,
            Some("https://auth.servworks.dev/".into()),
            Some("warp".into()),
        )
        .unwrap()
    }

    #[test]
    fn golden_mldsa65_pubkey_matches_seed() {
        let seed = hex::decode(GOLDEN_MLDSA65_SEED_HEX).unwrap();
        let sk = parse_mldsa65_secret_bytes(&seed).unwrap();
        let v = TokenVerifier::from_materials(None, Some(sk), None, None, None, None).unwrap();
        assert_eq!(
            v.mldsa65_public_key_b64().as_deref(),
            Some(GOLDEN_MLDSA65_PK_B64)
        );
    }

    #[test]
    fn golden_hs512_token_verifies() {
        let verifier = hs512_golden_verifier();
        let claims = verify_token_at(&verifier, GOLDEN_HS512_TOKEN, GOLDEN_NOW).unwrap();
        assert_eq!(claims.sub, "alice");
        assert_eq!(claims.jti, "0195f3a4-0000-7000-8000-000000000001");
        assert!(!claims.servworks.admin);
        assert_eq!(
            org_perms(&claims, "servworks"),
            ReadWriteAdmin {
                read: true,
                write: true,
                admin: false,
            }
        );
        assert_eq!(
            network_perms(&claims, "prod"),
            ReadWriteAdmin {
                read: true,
                write: false,
                admin: false,
            }
        );
    }

    #[test]
    fn golden_mldsa65_token_verifies_with_pubkey_only() {
        let pk = parse_mldsa65_pubkey_bytes(GOLDEN_MLDSA65_PK_B64.as_bytes()).unwrap();
        let verifier = TokenVerifier::from_materials(
            None,
            None,
            Some(pk),
            None,
            Some("https://auth.servworks.dev/".into()),
            Some("warp".into()),
        )
        .unwrap();
        let claims = verify_token_at(&verifier, GOLDEN_MLDSA65_TOKEN, GOLDEN_NOW).unwrap();
        assert_eq!(claims.sub, "alice");
        assert!(org_perms(&claims, "servworks").write);
        assert!(network_perms(&claims, "prod").read);
        assert!(!network_perms(&claims, "prod").write);
    }

    #[test]
    fn negative_jws_cases_are_rejected() {
        let verifier = hs512_golden_verifier();

        let parts: Vec<&str> = GOLDEN_HS512_TOKEN.split('.').collect();
        let none_hdr = URL_SAFE_NO_PAD.encode(br#"{"typ":"JWT","alg":"none"}"#);
        let none_tok = format!("{none_hdr}.{}.{}", parts[1], parts[2]);
        assert!(verify_token_at(&verifier, &none_tok, GOLDEN_NOW).is_err());

        let mut tampered_payload = URL_SAFE_NO_PAD.decode(parts[1]).unwrap();
        tampered_payload[0] ^= 0x01;
        let tampered_tok = format!(
            "{}.{}.{}",
            parts[0],
            URL_SAFE_NO_PAD.encode(&tampered_payload),
            parts[2]
        );
        assert!(verify_token_at(&verifier, &tampered_tok, GOLDEN_NOW).is_err());

        assert!(verify_token_at(&verifier, GOLDEN_HS512_TOKEN, 4_102_444_800).is_err());
        assert!(verify_token_at(&verifier, GOLDEN_HS512_TOKEN, 1_763_308_799).is_err());

        let mut bad_iss = verifier.clone();
        bad_iss.issuer = Some("https://wrong.example/".into());
        assert!(verify_token_at(&bad_iss, GOLDEN_HS512_TOKEN, GOLDEN_NOW).is_err());

        let mut bad_aud = verifier;
        bad_aud.audience = Some("other".into());
        assert!(verify_token_at(&bad_aud, GOLDEN_HS512_TOKEN, GOLDEN_NOW).is_err());
    }

    #[test]
    fn glob_permissions_or_merge_across_all_matching_patterns() {
        let mut orgs = BTreeMap::new();
        orgs.insert(
            "*".into(),
            ReadWriteAdmin {
                read: true,
                write: false,
                admin: false,
            },
        );
        orgs.insert(
            "prod*".into(),
            ReadWriteAdmin {
                read: false,
                write: true,
                admin: false,
            },
        );
        let claims = Claims {
            sub: "bob".into(),
            iss: None,
            aud: Some(Audience::One("warp".into())),
            iat: 100,
            nbf: 100,
            exp: 200,
            jti: String::new(),
            servworks: ServworksClaims {
                admin: false,
                warp: Some(WarpAccess {
                    orgs,
                    networks: BTreeMap::new(),
                }),
                ..Default::default()
            },
        };
        let p = org_perms(&claims, "prod-eu");
        assert!(p.read && p.write && !p.admin);
        let staging = org_perms(&claims, "staging");
        assert!(staging.read && !staging.write);
    }

    #[test]
    fn roundtrip_sign_and_verify_hs512_and_mldsa65() {
        let hs = generate_hs512_key_b64();
        let (seed_b64, _pk_b64) = generate_mldsa65_keypair_b64();
        let hs_bytes = parse_hmac_key_bytes(hs.as_bytes(), HS512_MIN_KEY_LEN).unwrap();
        let sk = parse_mldsa65_secret_bytes(seed_b64.as_bytes()).unwrap();
        let verifier = TokenVerifier::from_materials(
            Some(hs_bytes),
            Some(sk),
            None,
            None,
            Some("https://auth.servworks.dev/".into()),
            Some("warp".into()),
        )
        .unwrap();

        let claims = Claims {
            sub: "alice".into(),
            iss: Some("https://auth.servworks.dev/".into()),
            aud: Some(Audience::One("warp".into())),
            iat: 1000,
            nbf: 1000,
            exp: 2000,
            jti: "jti-1".into(),
            servworks: ServworksClaims {
                admin: true,
                ..Default::default()
            },
        };
        for alg in [TokenAlg::Hs512, TokenAlg::MlDsa65] {
            let tok = verifier.sign_claims(&claims, alg).unwrap();
            let decoded = verify_token_at(&verifier, &tok, 1500).unwrap();
            assert_eq!(decoded.sub, claims.sub);
            assert_eq!(decoded.jti, claims.jti);
            assert_eq!(decoded.servworks, claims.servworks);
        }
    }

    #[test]
    fn rejects_invalid_sub_and_nbf_after_exp() {
        let hs = generate_hs512_key_b64();
        let hs_bytes = parse_hmac_key_bytes(hs.as_bytes(), HS512_MIN_KEY_LEN).unwrap();
        let verifier = TokenVerifier::from_materials(
            Some(hs_bytes),
            None,
            None,
            None,
            None,
            Some("warp".into()),
        )
        .unwrap();

        for bad_sub in [" alice", "alice ", "ali\nce", &"a".repeat(257)] {
            let claims = Claims {
                sub: bad_sub.into(),
                iss: None,
                aud: Some(Audience::One("warp".into())),
                iat: 1000,
                nbf: 1000,
                exp: 2000,
                jti: String::new(),
                servworks: ServworksClaims::default(),
            };
            let tok = verifier.sign_claims(&claims, TokenAlg::Hs512).unwrap();
            assert!(verify_token_at(&verifier, &tok, 1500).is_err());
        }

        let inverted = Claims {
            sub: "alice".into(),
            iss: None,
            aud: Some(Audience::One("warp".into())),
            iat: 1000,
            nbf: 2500,
            exp: 2000,
            jti: String::new(),
            servworks: ServworksClaims::default(),
        };
        let tok = verifier.sign_claims(&inverted, TokenAlg::Hs512).unwrap();
        assert!(verify_token_at(&verifier, &tok, 1500).is_err());
    }
}
