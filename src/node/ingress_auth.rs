//! Shared bearer-token gate for the write-surface HTTP ingress endpoints
//! (withdrawal #184, transfer #194).
//!
//! Both endpoints *trigger consensus*, so they are a write surface. They
//! default to disabled and are meant for a loopback/management interface, but
//! when an operator exposes one beyond loopback they can configure a shared
//! token (`bridge.ingress_token`); a request without a matching
//! `Authorization: Bearer <token>` is then refused. With no token configured
//! the gate is a no-op, preserving the historical behaviour.
//!
//! The ingress servers speak plaintext HTTP only — there is no native TLS.
//! A token therefore only protects an ingress that stays on loopback (or a
//! genuinely private management network): exposed beyond loopback over
//! plaintext, the static token and the request body cross the network in
//! cleartext, so an on-path attacker can steal the token and rewrite
//! unbound fields (e.g. the delivered-note `ciphertexts`). Beyond-loopback
//! exposure requires a TLS-terminating proxy (or an encrypted tunnel) in
//! front of the ingress, with the ingress itself bound to loopback/private
//! interface behind it. [`plaintext_exposure_warning`] makes the unsafe
//! combination loud at start-up instead of silent (#1829).

use axum::http::{header::AUTHORIZATION, HeaderMap, StatusCode};
use std::net::SocketAddr;
use std::sync::Arc;

/// The optional shared secret an ingress requires. `None` = no auth (only safe
/// on a loopback/management interface); `Some` = every request must present it.
pub type IngressToken = Option<Arc<str>>;

/// Build an [`IngressToken`] from a configured string: an empty string (the
/// default) means no authentication, any other value is the required token.
pub fn token_from_config(configured: &str) -> IngressToken {
    let t = configured.trim();
    if t.is_empty() {
        None
    } else {
        Some(Arc::from(t))
    }
}

/// Start-up warning for the one combination that silently defeats the token
/// gate (#1829): binding a non-loopback address while a token is configured,
/// over the ingress's plaintext-HTTP-only transport. The token is static (no
/// expiry/rotation/scoping), so a single observed request hands an on-path
/// attacker the write surface permanently, and the unbound `ciphertexts`
/// can be swapped in flight. Returns `None` for loopback binds (the safe
/// deployment, including behind a local TLS-terminating proxy) and when no
/// token is configured (exposing an unauthenticated ingress is #1511's
/// separate concern). The warning never contains the token itself.
///
/// This warns rather than refuses: a non-loopback bind can still be a
/// private management interface or sit behind a TLS terminator/tunnel on
/// another host, which the bind address alone cannot distinguish from a
/// public exposure — but the operator must make that call explicitly, with
/// the consequence in front of them, not by accident.
pub fn plaintext_exposure_warning(addr: SocketAddr, token: &IngressToken) -> Option<String> {
    if token.is_none() || addr.ip().is_loopback() {
        return None;
    }
    Some(format!(
        "ingress bound to non-loopback address {addr} with a bearer <redacted> \
         configured, but the ingress serves plaintext HTTP only (no native TLS): \
         the static token and request bodies will cross the network in cleartext \
         and can be stolen/rewritten by an on-path attacker. Keep the ingress on \
         loopback (or a private management network) and put a TLS-terminating \
         proxy or encrypted tunnel in front of it for beyond-loopback access."
    ))
}

/// `Ok` if no token is configured, or the request carries the matching bearer
/// token; otherwise `401`. The token is compared in constant time so it cannot
/// be recovered byte-by-byte through a timing side channel.
pub fn check_bearer(headers: &HeaderMap, token: &IngressToken) -> Result<(), (StatusCode, String)> {
    let Some(expected) = token.as_ref() else {
        return Ok(());
    };
    let presented = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    match presented {
        Some(t) if ct_eq(t.as_bytes(), expected.as_bytes()) => Ok(()),
        _ => Err((
            StatusCode::UNAUTHORIZED,
            "missing or invalid bearer token".to_string(),
        )),
    }
}

/// Constant-time byte-slice equality. The length is not treated as secret (a
/// bearer token's length is low-entropy), but the content comparison does not
/// short-circuit on the first mismatch, so it does not leak the token through
/// per-byte timing.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers_with(auth: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(a) = auth {
            h.insert(AUTHORIZATION, a.parse().unwrap());
        }
        h
    }

    #[test]
    fn no_token_configured_allows_any_request() {
        let token = token_from_config("");
        assert!(token.is_none());
        assert!(check_bearer(&headers_with(None), &token).is_ok());
        assert!(check_bearer(&headers_with(Some("Bearer whatever")), &token).is_ok());
    }

    #[test]
    fn configured_token_requires_a_matching_bearer() {
        let token = token_from_config("  s3cret  "); // trimmed
        assert_eq!(token.as_deref(), Some("s3cret"));

        // Correct token passes.
        assert!(check_bearer(&headers_with(Some("Bearer s3cret")), &token).is_ok());

        // Missing, wrong, or malformed headers are all 401.
        for bad in [
            None,
            Some("Bearer wrong"),
            Some("s3cret"),
            Some("Basic s3cret"),
        ] {
            let err = check_bearer(&headers_with(bad), &token).unwrap_err();
            assert_eq!(err.0, StatusCode::UNAUTHORIZED);
        }
    }

    #[test]
    fn plaintext_warning_fires_only_for_non_loopback_with_token() {
        let token = token_from_config("s3cret");
        // The unsafe combination (#1829): non-loopback (incl. wildcard and
        // IPv6) with a token over plaintext HTTP.
        for addr in [
            "0.0.0.0:8080",
            "192.168.1.10:8080",
            "[::]:8080",
            "[2001:db8::1]:8080",
        ] {
            let addr: SocketAddr = addr.parse().unwrap();
            let warning = plaintext_exposure_warning(addr, &token)
                .unwrap_or_else(|| panic!("expected warning for {addr}"));
            assert!(warning.contains("plaintext"), "{warning}");
            assert!(warning.contains("TLS"), "{warning}");
            assert!(warning.contains(&addr.to_string()), "{warning}");
            // The warning must never leak the credential it protects.
            assert!(!warning.contains("s3cret"), "{warning}");
        }
        // Loopback with a token is the safe deployment (e.g. behind a local
        // TLS-terminating proxy): no warning, v4 or v6.
        for addr in ["127.0.0.1:8080", "[::1]:8080"] {
            let addr: SocketAddr = addr.parse().unwrap();
            assert!(plaintext_exposure_warning(addr, &token).is_none(), "{addr}");
        }
        // No token configured: this warning is specifically about the token
        // being defeated by the transport; unauthenticated exposure is
        // tracked separately (#1511).
        let addr: SocketAddr = "0.0.0.0:8080".parse().unwrap();
        assert!(plaintext_exposure_warning(addr, &token_from_config("")).is_none());
    }
}
