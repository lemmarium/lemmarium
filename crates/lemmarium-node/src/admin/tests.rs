use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use lemmarium_crypto::sha256;

use super::auth::{constant_time_token_matches, validate_admin_request_headers};

const TEST_PORT: u16 = 8546;

fn valid_headers(token: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        header::HOST,
        HeaderValue::from_str(&format!("127.0.0.1:{TEST_PORT}")).unwrap(),
    );
    h.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    h
}

#[test]
fn csrf_rejects_non_ascii_origin_and_sec_fetch_site_fail_closed() {
    let tok = "a".repeat(64);
    let tok_hash = sha256(tok.as_bytes());

    // Non-ASCII Origin MUST fail closed with 403 Forbidden (never skipped!)
    let mut h = valid_headers(&tok);
    h.insert(
        header::ORIGIN,
        HeaderValue::from_bytes(b"http://127.0.0.1:8546\xff").unwrap(),
    );
    let err = validate_admin_request_headers(&h, TEST_PORT, &tok_hash).unwrap_err();
    assert_eq!(err.0, StatusCode::FORBIDDEN);

    // Non-ASCII Sec-Fetch-Site MUST fail closed with 403 Forbidden!
    let mut h2 = valid_headers(&tok);
    h2.insert(
        HeaderName::from_static("sec-fetch-site"),
        HeaderValue::from_bytes(b"same-origin\x80").unwrap(),
    );
    let err2 = validate_admin_request_headers(&h2, TEST_PORT, &tok_hash).unwrap_err();
    assert_eq!(err2.0, StatusCode::FORBIDDEN);
}

#[test]
fn csrf_rejects_duplicate_security_headers() {
    let tok = "b".repeat(64);
    let tok_hash = sha256(tok.as_bytes());

    for name in [
        header::HOST,
        header::ORIGIN,
        HeaderName::from_static("sec-fetch-site"),
        header::AUTHORIZATION,
    ] {
        let mut h = valid_headers(&tok);
        h.append(
            name.clone(),
            HeaderValue::from_static("same-origin"),
        );
        h.append(name, HeaderValue::from_static("same-origin"));
        let err = validate_admin_request_headers(&h, TEST_PORT, &tok_hash).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }
}

#[test]
fn host_and_origin_enforce_exact_loopback_scheme_and_bound_port() {
    let tok = "c".repeat(64);
    let tok_hash = sha256(tok.as_bytes());

    // Valid Host & Origin forms
    for host in [
        format!("127.0.0.1:{TEST_PORT}"),
        format!("localhost:{TEST_PORT}"),
        format!("[::1]:{TEST_PORT}"),
    ] {
        let mut h = valid_headers(&tok);
        h.insert(header::HOST, HeaderValue::from_str(&host).unwrap());
        h.insert(
            header::ORIGIN,
            HeaderValue::from_str(&format!("http://{host}")).unwrap(),
        );
        h.insert(
            HeaderName::from_static("sec-fetch-site"),
            HeaderValue::from_static("same-origin"),
        );
        assert!(validate_admin_request_headers(&h, TEST_PORT, &tok_hash).is_ok());
    }

    // Malformed / wrong-port Host values MUST fail with 403
    for bad_host in [
        "localhost:evil",
        "127.0.0.1:80@evil.com",
        "[::1]:",
        "127.0.0.1",
        "127.0.0.1:8547",
        "localhost:08546",
        "127.0.0.1:8546/path",
        "evil.com:8546",
    ] {
        let mut h = valid_headers(&tok);
        h.insert(header::HOST, HeaderValue::from_str(bad_host).unwrap());
        let err = validate_admin_request_headers(&h, TEST_PORT, &tok_hash).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN, "host '{bad_host}' must be rejected");
    }

    // Wrong-scheme / wrong-port / trailing-path Origin values MUST fail with 403
    for bad_origin in [
        "https://127.0.0.1:8546",
        "http://127.0.0.1:9999",
        "http://localhost:evil",
        "http://127.0.0.1:8546/",
        "http://[::1]:",
        "null",
    ] {
        let mut h = valid_headers(&tok);
        h.insert(header::ORIGIN, HeaderValue::from_str(bad_origin).unwrap());
        let err = validate_admin_request_headers(&h, TEST_PORT, &tok_hash).unwrap_err();
        assert_eq!(
            err.0,
            StatusCode::FORBIDDEN,
            "origin '{bad_origin}' must be rejected"
        );
    }
}

#[test]
fn constant_time_sha256_token_check_handles_arbitrary_lengths() {
    let tok = "d".repeat(64);
    let tok_hash = sha256(tok.as_bytes());
    assert!(constant_time_token_matches(tok.as_bytes(), &tok_hash));
    assert!(!constant_time_token_matches(b"", &tok_hash));
    assert!(!constant_time_token_matches(b"short", &tok_hash));
    assert!(!constant_time_token_matches(&"d".repeat(63).into_bytes(), &tok_hash));
    assert!(!constant_time_token_matches(&"e".repeat(64).into_bytes(), &tok_hash));
}
