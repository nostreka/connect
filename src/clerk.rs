// SPDX-License-Identifier: MPL-2.0
use crate::{
    BASE64, digest,
    error::{Error, Result, ensure},
    now,
};
use base64::Engine;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use serde::Deserialize;
use std::{collections::HashMap, time::Duration};
use tokio::sync::Mutex;

const MAX_AGE: i64 = 300;
const CLOCK_SKEW: i64 = 5;
pub const DENY_MS: i64 = (MAX_AGE + CLOCK_SKEW) * 1000;

pub fn account_id(issuer: &str, subject: &str) -> String {
    digest(format!("{issuer}\0{subject}"))
}

// A short denial covers every JWT still valid after Clerk has removed a user.
pub fn closed_account(account: &str) -> String {
    digest(format!("closed\0{account}"))
}

pub fn issuer(key: &str) -> Option<String> {
    let encoded = key
        .strip_prefix("pk_live_")
        .or_else(|| key.strip_prefix("pk_test_"))?;
    let domain = String::from_utf8(BASE64.decode(encoded.trim_end_matches('=')).ok()?).ok()?;
    let host = domain.strip_suffix('$')?;
    if !host.contains('.')
        || host.split('.').any(|label| {
            label.is_empty()
                || !label
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
    {
        return None;
    }
    Some(format!("https://{host}"))
}

#[derive(Clone)]
pub struct Identity {
    pub account: String,
    pub session: String,
    pub expires: i64,
    pub issued: i64,
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    sid: String,
    azp: String,
    exp: i64,
    iat: i64,
    sts: Option<String>,
    act: Option<serde_json::Value>,
}

#[derive(Default)]
struct Keys {
    set: Option<JwkSet>,
    fetched: i64,
    attempted: i64,
}

pub struct Clerk {
    issuer: String,
    origin: String,
    validation: Validation,
    client: reqwest::Client,
    keys: Mutex<Keys>,
    verified: Mutex<HashMap<String, Identity>>,
}

impl Clerk {
    pub fn new(issuer: &str, origin: &str, audience: Option<&str>) -> Self {
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_required_spec_claims(&["sub", "exp", "iss", "nbf"]);
        validation.set_issuer(&[issuer]);
        validation.validate_nbf = true;
        validation.leeway = CLOCK_SKEW as u64;
        if let Some(aud) = audience {
            validation.required_spec_claims.insert("aud".into());
            validation.set_audience(&[aud]);
        } else {
            validation.validate_aud = false;
        }
        Self {
            issuer: issuer.to_owned(),
            origin: origin.to_owned(),
            validation,
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(5))
                .build()
                .expect("TLS unavailable"),
            keys: Mutex::default(),
            verified: Mutex::default(),
        }
    }

    #[cfg(test)]
    pub fn fixture(&mut self, set: JwkSet) {
        *self.keys.get_mut() = Keys {
            set: Some(set),
            fetched: now(),
            attempted: now(),
        };
    }

    async fn key(&self, kid: &str) -> Result<DecodingKey> {
        // A single outstanding refresh per issuer, including during key rotation.
        let mut keys = self.keys.lock().await;
        let time = now();
        if time - keys.fetched >= 600_000 || keys.set.as_ref().and_then(|s| s.find(kid)).is_none() {
            if time - keys.attempted < 30_000 {
                return Err(Error(if keys.fetched < keys.attempted {
                    503
                } else {
                    401
                }));
            }
            keys.attempted = time;
            let mut response = self
                .client
                .get(format!("{}/.well-known/jwks.json", self.issuer))
                .send()
                .await
                .map_err(|_| Error(503))?;
            ensure(response.status().is_success(), 503)?;
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|_| Error(503))? {
                ensure(bytes.len() + chunk.len() <= 256 * 1024, 503)?;
                bytes.extend_from_slice(&chunk);
            }
            keys.set = Some(serde_json::from_slice(&bytes).map_err(|_| Error(503))?);
            keys.fetched = time;
        }
        let jwk = keys
            .set
            .as_ref()
            .and_then(|set| set.find(kid))
            .ok_or(Error(401))?;
        DecodingKey::from_jwk(jwk).map_err(|_| Error(401))
    }

    pub async fn verify(&self, token: &str) -> Result<Identity> {
        let hash = digest(token);
        if let Some(identity) = self
            .verified
            .lock()
            .await
            .get(&hash)
            .filter(|id| id.expires > now())
        {
            return Ok(identity.clone());
        }
        let header = decode_header(token).map_err(|_| Error(401))?;
        ensure(header.alg == Algorithm::RS256, 401)?;
        let key = self.key(header.kid.as_deref().ok_or(Error(401))?).await?;
        let c = decode::<Claims>(token, &key, &self.validation)
            .map_err(|_| Error(401))?
            .claims;
        let time = now();
        ensure(
            c.azp == self.origin
                && !c.sub.is_empty()
                && !c.sid.is_empty()
                && c.sts.as_deref() != Some("pending")
                && c.act.is_none()
                && c.exp > c.iat
                && c.iat >= time / 1000 - MAX_AGE
                && c.iat <= time / 1000 + CLOCK_SKEW,
            401,
        )?;
        let expires = c.exp.min(c.iat + MAX_AGE) * 1000;
        ensure(expires > time, 401)?;
        let account = account_id(&self.issuer, &c.sub);
        let session = digest(format!("{}\0{}", account, c.sid));
        let identity = Identity {
            account,
            session,
            expires,
            issued: c.iat * 1000,
        };
        let mut cache = self.verified.lock().await;
        if cache.len() >= 1024 {
            cache.retain(|_, c| c.expires > time);
            if cache.len() >= 1024 {
                cache.clear();
            }
        }
        cache.insert(hash, identity.clone());
        Ok(identity)
    }
}
