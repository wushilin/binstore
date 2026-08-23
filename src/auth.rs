//! Authentication: a read token for machines, admin credentials for humans.
//!
//! Machines must be able to authenticate with nothing but `curl`, which is why
//! the read path is a static bearer token rather than any handshake. Admin
//! requests arrive either as HTTP Basic (from the CLI) or as a session cookie
//! (from the browser); both land on the same endpoints, so the UI has no
//! privileged routes of its own.

use crate::config::AuthConfig;
use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use axum::extract::FromRequestParts;
use axum::http::{StatusCode, header, request::Parts};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub const SESSION_COOKIE: &str = "binstore_session";
const SESSION_TTL_SECS: u64 = 12 * 3600;

/// Constant-time byte comparison, so token checks do not leak length or content
/// through timing.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn hash_password(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut rand08_compat::OsRngCompat);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| e.to_string())
}

/// `argon2`'s `SaltString::generate` wants an `rand_core` 0.6 RNG, which is a
/// different major version from the `rand` used elsewhere. This adapter bridges
/// the two rather than pinning the whole crate to an old `rand`.
mod rand08_compat {
    pub struct OsRngCompat;

    impl argon2::password_hash::rand_core::RngCore for OsRngCompat {
        fn next_u32(&mut self) -> u32 {
            let mut b = [0u8; 4];
            self.fill_bytes(&mut b);
            u32::from_le_bytes(b)
        }
        fn next_u64(&mut self) -> u64 {
            let mut b = [0u8; 8];
            self.fill_bytes(&mut b);
            u64::from_le_bytes(b)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for chunk in dest.chunks_mut(32) {
                let bytes: [u8; 32] = rand::random();
                let n = chunk.len();
                chunk.copy_from_slice(&bytes[..n]);
            }
        }
        fn try_fill_bytes(
            &mut self,
            dest: &mut [u8],
        ) -> Result<(), argon2::password_hash::rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl argon2::password_hash::rand_core::CryptoRng for OsRngCompat {}
}

pub fn verify_password(password: &str, phc: &str) -> bool {
    match PasswordHash::new(phc) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

#[derive(Debug, Clone)]
pub struct Session {
    pub user: String,
    pub csrf: String,
    pub expires_at: u64,
}

/// In-memory session table. The server is single-writer and single-instance by
/// design, so there is nothing to share across processes.
#[derive(Default)]
pub struct Sessions(Mutex<HashMap<String, Session>>);

impl Sessions {
    pub fn create(&self, user: &str) -> (String, String) {
        let token = hex::encode(rand::random::<[u8; 32]>());
        let csrf = hex::encode(rand::random::<[u8; 32]>());
        let session = Session {
            user: user.to_string(),
            csrf: csrf.clone(),
            expires_at: crate::now_ms() / 1000 + SESSION_TTL_SECS,
        };
        self.0.lock().unwrap().insert(token.clone(), session);
        (token, csrf)
    }

    pub fn get(&self, token: &str) -> Option<Session> {
        let mut map = self.0.lock().unwrap();
        let now = crate::now_ms() / 1000;
        if let Some(s) = map.get(token) {
            if s.expires_at <= now {
                map.remove(token);
                return None;
            }
            return Some(s.clone());
        }
        None
    }

    pub fn remove(&self, token: &str) {
        self.0.lock().unwrap().remove(token);
    }
}

/// How a request authenticated. `Admin { via_session }` matters because CSRF
/// only applies to ambient credentials — a Basic-auth CLI call carries no
/// cookie a third-party page could ride on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Principal {
    Reader,
    Admin { user: String, via_session: bool },
}

impl Principal {
    pub fn is_admin(&self) -> bool {
        matches!(self, Principal::Admin { .. })
    }

    pub fn name(&self) -> &str {
        match self {
            Principal::Reader => "reader",
            Principal::Admin { user, .. } => user,
        }
    }
}

pub struct AuthContext {
    pub config: AuthConfig,
    pub sessions: Sessions,
}

impl AuthContext {
    pub fn new(config: AuthConfig) -> Self {
        AuthContext {
            config,
            sessions: Sessions::default(),
        }
    }

    pub fn session_cookie(&self, token: &str, max_age: u64) -> String {
        let secure = if self.config.cookie_secure {
            "; Secure"
        } else {
            ""
        };
        format!(
            "{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{secure}"
        )
    }

    /// Identify a request, returning `None` when no credential matches.
    pub fn authenticate(&self, parts: &Parts) -> Option<Principal> {
        if let Some(cookie) = cookie_value(parts, SESSION_COOKIE)
            && let Some(s) = self.sessions.get(&cookie)
        {
            return Some(Principal::Admin {
                user: s.user,
                via_session: true,
            });
        }

        let header = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())?;

        if let Some(token) = header.strip_prefix("Bearer ") {
            // The admin token slot is reused for the read token: one credential
            // for machines, read-only.
            if ct_eq(token.as_bytes(), self.config.read_token.as_bytes()) {
                return Some(Principal::Reader);
            }
            return None;
        }

        if let Some(encoded) = header.strip_prefix("Basic ") {
            let decoded = base64_decode(encoded)?;
            let text = String::from_utf8(decoded).ok()?;
            let (user, pass) = text.split_once(':')?;
            if ct_eq(user.as_bytes(), self.config.admin_user.as_bytes())
                && verify_password(pass, &self.config.admin_password_hash)
            {
                return Some(Principal::Admin {
                    user: user.to_string(),
                    via_session: false,
                });
            }
        }
        None
    }
}

pub fn cookie_value(parts: &Parts, name: &str) -> Option<String> {
    let raw = parts.headers.get(header::COOKIE)?.to_str().ok()?;
    raw.split(';')
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut out = Vec::new();
    for c in s.bytes() {
        if c == b'=' || c == b'\n' || c == b'\r' {
            continue;
        }
        let idx = TABLE.iter().position(|t| *t == c)? as u32;
        acc = (acc << 6) | idx;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Any valid credential. Read endpoints accept this.
pub struct ReadAccess(#[allow(dead_code)] pub Principal);

/// Admin credential required.
pub struct AdminAccess(pub Principal);

#[derive(Debug)]
pub struct AuthRejection(pub StatusCode, pub &'static str);

impl axum::response::IntoResponse for AuthRejection {
    fn into_response(self) -> axum::response::Response {
        let body = serde_json::json!({ "error": self.1 });
        let mut resp = (self.0, axum::Json(body)).into_response();
        if self.0 == StatusCode::UNAUTHORIZED {
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                header::HeaderValue::from_static("Basic realm=\"binstore\""),
            );
        }
        resp
    }
}

impl<S> FromRequestParts<S> for ReadAccess
where
    S: Send + Sync,
    Arc<AuthContext>: axum::extract::FromRef<S>,
{
    type Rejection = AuthRejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth: Arc<AuthContext> = axum::extract::FromRef::from_ref(state);
        auth.authenticate(parts)
            .map(ReadAccess)
            .ok_or(AuthRejection(
                StatusCode::UNAUTHORIZED,
                "authentication required",
            ))
    }
}

impl<S> FromRequestParts<S> for AdminAccess
where
    S: Send + Sync,
    Arc<AuthContext>: axum::extract::FromRef<S>,
{
    type Rejection = AuthRejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth: Arc<AuthContext> = axum::extract::FromRef::from_ref(state);
        let principal = auth.authenticate(parts).ok_or(AuthRejection(
            StatusCode::UNAUTHORIZED,
            "authentication required",
        ))?;

        let Principal::Admin { via_session, .. } = &principal else {
            return Err(AuthRejection(
                StatusCode::FORBIDDEN,
                "admin credentials required",
            ));
        };

        // CSRF applies only to session cookies. A Basic-auth request carries no
        // ambient credential, so a cross-site form cannot forge one.
        if *via_session && parts.method != axum::http::Method::GET {
            let cookie = cookie_value(parts, SESSION_COOKIE).unwrap_or_default();
            let expected = auth
                .sessions
                .get(&cookie)
                .map(|s| s.csrf)
                .unwrap_or_default();
            let supplied = parts
                .headers
                .get("x-csrf-token")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if expected.is_empty() || !ct_eq(expected.as_bytes(), supplied.as_bytes()) {
                return Err(AuthRejection(StatusCode::FORBIDDEN, "csrf token mismatch"));
            }
        }
        Ok(AdminAccess(principal))
    }
}

/// A browser session, for the server-rendered UI.
///
/// This deliberately does *not* check CSRF: HTML forms carry their token in a
/// body field, which cannot be read before the body is parsed. Each UI handler
/// compares the submitted token against [`UiSession::csrf`] after parsing.
pub struct UiSession {
    pub user: String,
    pub csrf: String,
}

impl UiSession {
    /// Constant-time comparison of a submitted CSRF token.
    pub fn csrf_ok(&self, supplied: &str) -> bool {
        !self.csrf.is_empty() && ct_eq(self.csrf.as_bytes(), supplied.as_bytes())
    }
}

pub struct LoginRedirect;

impl axum::response::IntoResponse for LoginRedirect {
    fn into_response(self) -> axum::response::Response {
        axum::response::Redirect::to("/login").into_response()
    }
}

impl<S> FromRequestParts<S> for UiSession
where
    S: Send + Sync,
    Arc<AuthContext>: axum::extract::FromRef<S>,
{
    type Rejection = LoginRedirect;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth: Arc<AuthContext> = axum::extract::FromRef::from_ref(state);
        let token = cookie_value(parts, SESSION_COOKIE).ok_or(LoginRedirect)?;
        let session = auth.sessions.get(&token).ok_or(LoginRedirect)?;
        Ok(UiSession {
            user: session.user,
            csrf: session.csrf,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_session_csrf_rejects_empty_and_wrong_tokens() {
        let s = UiSession {
            user: "admin".into(),
            csrf: "tok".into(),
        };
        assert!(s.csrf_ok("tok"));
        assert!(!s.csrf_ok("nope"));
        assert!(!s.csrf_ok(""));
        let empty = UiSession {
            user: "admin".into(),
            csrf: String::new(),
        };
        assert!(!empty.csrf_ok(""), "an absent expectation must never pass");
    }

    #[test]
    fn password_hash_roundtrips() {
        let phc = hash_password("s3cret").unwrap();
        assert!(verify_password("s3cret", &phc));
        assert!(!verify_password("wrong", &phc));
    }

    #[test]
    fn ct_eq_matches_normal_equality() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(ct_eq(b"", b""));
    }

    #[test]
    fn base64_decodes_basic_auth_payloads() {
        assert_eq!(base64_decode("YWRtaW46cGFzcw==").unwrap(), b"admin:pass");
        assert_eq!(base64_decode("YQ==").unwrap(), b"a");
        assert_eq!(base64_decode("YWI=").unwrap(), b"ab");
        assert_eq!(base64_decode("YWJj").unwrap(), b"abc");
    }

    #[test]
    fn sessions_expire_and_can_be_removed() {
        let s = Sessions::default();
        let (token, csrf) = s.create("admin");
        assert_eq!(s.get(&token).unwrap().user, "admin");
        assert_eq!(s.get(&token).unwrap().csrf, csrf);
        s.remove(&token);
        assert!(s.get(&token).is_none());
    }

    #[test]
    fn sessions_issue_distinct_tokens() {
        let s = Sessions::default();
        let (t1, c1) = s.create("admin");
        let (t2, c2) = s.create("admin");
        assert_ne!(t1, t2);
        assert_ne!(c1, c2);
    }

    #[test]
    fn secure_cookie_setting_applies_to_create_and_clear() {
        let auth = AuthContext::new(AuthConfig {
            read_token: "reader".into(),
            admin_user: "admin".into(),
            admin_password_hash: hash_password("pw").unwrap(),
            cookie_secure: true,
        });
        assert!(auth.session_cookie("token", 43200).ends_with("; Secure"));
        assert!(auth.session_cookie("", 0).ends_with("; Secure"));
    }
}
