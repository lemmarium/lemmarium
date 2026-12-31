//! Admin RPC authentication, CSPRNG token generation, constant-time bearer verification,
//! loopback `Host`/`Origin`/CSRF header guards, and request body framing limits (`P3C-03`, `P3C-04`).

use axum::http::{HeaderMap, HeaderName, StatusCode, header};
use lemmarium_crypto::sha256;

use super::zeroize_bytes;

pub(super) const MAX_ADMIN_BODY_BYTES: usize = 64 * 1024;

pub(super) fn generate_256bit_token_hex_bytes() -> Result<Vec<u8>, String> {
    let mut raw = [0u8; 32];
    if let Err(e) = getrandom::fill(&mut raw) {
        zeroize_bytes(&mut raw);
        return Err(format!("OS CSPRNG failed: {e}"));
    }
    let hex_bytes = hex::encode(raw).into_bytes();
    zeroize_bytes(&mut raw);
    Ok(hex_bytes)
}

/// Fixed-32-byte constant-time digest equality using `black_box` XOR accumulation (`P3C-04`).
fn constant_time_hash_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= core::hint::black_box(x ^ y);
    }
    core::hint::black_box(diff) == 0
}

pub(super) fn constant_time_token_matches(
    provided: &[u8],
    expected_token_sha256: &[u8; 32],
) -> bool {
    let provided_hash = sha256(provided);
    constant_time_hash_eq(&provided_hash, expected_token_sha256)
}

fn parse_strict_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    port_str.parse::<u16>().ok()
}

/// Strictly validate `Host` against loopback (`127.0.0.1` | `localhost` | `[::1]`) AND exact `expected_port` (`P3C-04`).
fn is_exact_loopback_host(host_header: &str, expected_port: u16) -> bool {
    if host_header.is_empty()
        || host_header != host_header.trim()
        || host_header
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || matches!(b, b'@' | b'/' | b'?' | b'#'))
    {
        return false;
    }
    if let Some(rest) = host_header.strip_prefix("[::1]") {
        if rest.is_empty() {
            return expected_port == 80;
        }
        return rest
            .strip_prefix(':')
            .and_then(parse_strict_port)
            .is_some_and(|p| p == expected_port);
    }
    if let Some((host, port_str)) = host_header.split_once(':') {
        let host_ok = host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost");
        host_ok && parse_strict_port(port_str).is_some_and(|p| p == expected_port)
    } else {
        let host_ok = host_header == "127.0.0.1" || host_header.eq_ignore_ascii_case("localhost");
        host_ok && expected_port == 80
    }
}

/// Strictly bind `Origin` to `http://` scheme + loopback host + exact `expected_port` (`P3C-04`).
fn is_exact_loopback_origin(origin: &str, expected_port: u16) -> bool {
    let Some(rest) = origin.strip_prefix("http://") else {
        return false;
    };
    is_exact_loopback_host(rest, expected_port)
}

pub(super) fn validate_admin_request_headers(
    headers: &HeaderMap,
    local_port: u16,
    expected_token_hash: &[u8; 32],
) -> Result<(), (StatusCode, &'static str)> {
    // Reject duplicate security-sensitive headers (`P3C-04`)
    for name in [
        header::HOST,
        header::ORIGIN,
        HeaderName::from_static("sec-fetch-site"),
        header::AUTHORIZATION,
    ] {
        if headers.get_all(&name).iter().count() > 1 {
            return Err((StatusCode::FORBIDDEN, "duplicate security header forbidden"));
        }
    }

    // Defense 1: Strict `Host` whitelist bound to loopback + exact local port (anti-DNS-Rebinding)
    let Some(raw_host) = headers.get(header::HOST) else {
        return Err((StatusCode::FORBIDDEN, "missing Host header"));
    };
    let Ok(host_val) = raw_host.to_str() else {
        return Err((StatusCode::FORBIDDEN, "non-ASCII Host header forbidden"));
    };
    if !is_exact_loopback_host(host_val, local_port) {
        return Err((
            StatusCode::FORBIDDEN,
            "Host header rejected (must match loopback and bound port)",
        ));
    }

    // Defense 2: Fail-closed `Origin` / `Sec-Fetch-Site` anti-CSRF checks
    if let Some(raw_origin) = headers.get(header::ORIGIN) {
        let Ok(origin) = raw_origin.to_str() else {
            return Err((StatusCode::FORBIDDEN, "non-ASCII Origin header forbidden"));
        };
        if !is_exact_loopback_origin(origin, local_port) {
            return Err((StatusCode::FORBIDDEN, "cross-origin request forbidden"));
        }
    }
    if let Some(raw_sfs) = headers.get("sec-fetch-site") {
        let Ok(sfs) = raw_sfs.to_str() else {
            return Err((
                StatusCode::FORBIDDEN,
                "non-ASCII Sec-Fetch-Site header forbidden",
            ));
        };
        if !matches!(sfs, "same-origin" | "none") {
            return Err((StatusCode::FORBIDDEN, "cross-site fetch forbidden"));
        }
    }

    // Defense 3: Constant-time fixed-32-byte `sha256` `Authorization: Bearer <token>` check
    let Some(raw_auth) = headers.get(header::AUTHORIZATION) else {
        return Err((StatusCode::UNAUTHORIZED, "missing Authorization Bearer token"));
    };
    let Ok(auth) = raw_auth.to_str() else {
        return Err((StatusCode::UNAUTHORIZED, "invalid Authorization header"));
    };
    let Some(provided) = auth.strip_prefix("Bearer ") else {
        return Err((StatusCode::UNAUTHORIZED, "invalid Authorization scheme"));
    };
    if !constant_time_token_matches(provided.as_bytes(), expected_token_hash) {
        return Err((StatusCode::UNAUTHORIZED, "invalid Bearer token"));
    }

    Ok(())
}
