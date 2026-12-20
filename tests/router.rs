//! Integration tests for the request pipeline, run against in-process servers.

mod common;

use std::time::Duration;

use bytes::Bytes;
use common::{
    StubBehavior, StubDecider, TestResult, Upstream, assert_plain_block, closed_port_url,
    config_text, request_id_header, send, start_proxy,
};
use http::{Method, StatusCode};

const SLOW_TIMEOUT_MS: u64 = 150;
const GENEROUS_TIMEOUT_MS: u64 = 2_000;

fn attack_behavior() -> StubBehavior {
    StubBehavior {
        attack: 0.95,
        ..StubBehavior::default()
    }
}

#[tokio::test]
async fn benign_request_reaches_the_upstream_and_returns_its_body() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    let reply = send(
        &proxy.base(),
        Method::GET,
        "/hello",
        "example.com",
        &[],
        Bytes::new(),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.json()["method"], "GET");
    assert_eq!(reply.json()["host"], "example.com");
    assert_eq!(stub.calls(), 1);
    proxy.stop().await
}

#[tokio::test]
async fn attack_is_blocked_with_403_and_no_detail() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    stub.set_behavior(attack_behavior());
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    let reply = send(
        &proxy.base(),
        Method::GET,
        "/search?q=%27%20or%201%3D1",
        "example.com",
        &[],
        Bytes::new(),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_plain_block(&reply);
    proxy.stop().await
}

#[tokio::test]
async fn redirect_site_answers_an_attack_with_302_and_location() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    stub.set_behavior(attack_behavior());
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    let reply = send(
        &proxy.base(),
        Method::GET,
        "/?q=x",
        "redirect.test",
        &[],
        Bytes::new(),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::FOUND);
    assert_eq!(
        reply
            .headers
            .get(http::header::LOCATION)
            .and_then(|value| value.to_str().ok()),
        Some("https://example.com/blocked")
    );
    proxy.stop().await
}

#[tokio::test]
async fn shadow_site_forwards_an_attack_and_records_the_block_in_the_debug_header() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    stub.set_behavior(attack_behavior());
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    let reply = send(
        &proxy.base(),
        Method::GET,
        "/?q=x",
        "shadow.test",
        &[],
        Bytes::new(),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.json()["method"], "GET");
    assert_eq!(
        reply
            .headers
            .get("x-vigilant-heron")
            .and_then(|value| value.to_str().ok()),
        Some("action=allow; reason=model; would_have=block")
    );
    proxy.stop().await
}

#[tokio::test]
async fn unknown_host_gets_the_default_status_without_calling_the_backend() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    let reply = send(
        &proxy.base(),
        Method::GET,
        "/",
        "unknown.example",
        &[],
        Bytes::new(),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::MISDIRECTED_REQUEST);
    assert!(reply.body.is_empty());
    assert_eq!(stub.calls(), 0);
    proxy.stop().await
}

#[tokio::test]
async fn deny_path_is_blocked_without_calling_the_backend() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    let plain = send(
        &proxy.base(),
        Method::POST,
        "/xmlrpc.php",
        "example.com",
        &[],
        Bytes::new(),
    )
    .await?;
    let encoded = send(
        &proxy.base(),
        Method::POST,
        "/%78MLRPC.php",
        "example.com",
        &[],
        Bytes::new(),
    )
    .await?;

    assert_eq!(plain.status, StatusCode::FORBIDDEN);
    assert_eq!(encoded.status, StatusCode::FORBIDDEN);
    assert_eq!(stub.calls(), 0);
    proxy.stop().await
}

#[tokio::test]
async fn static_asset_is_forwarded_without_calling_the_backend() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    let reply = send(
        &proxy.base(),
        Method::GET,
        "/style.css",
        "example.com",
        &[],
        Bytes::new(),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.json()["uri"], "/style.css");
    assert_eq!(stub.calls(), 0);
    proxy.stop().await
}

/// Adds `static_query_token on;` to the first site of `config_text`.
fn with_static_query_token(text: &str) -> String {
    text.replacen(
        "    debug_headers on;\n",
        "    debug_headers on;\n    static_query_token on;\n",
        1,
    )
}

#[tokio::test]
async fn bare_cache_busting_token_skips_the_backend_only_when_static_query_token_is_on()
-> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    let text = config_text(&stub.decide_url(), &upstream.url(), GENEROUS_TIMEOUT_MS);
    let path = "/wp-includes/js/tinymce/wp-tinymce.js?wp-mce-49110-20250317";

    let off = start_proxy(&text).await?;
    let reply = send(
        &off.base(),
        Method::GET,
        path,
        "example.com",
        &[],
        Bytes::new(),
    )
    .await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(stub.calls(), 1, "off: the backend decides");
    off.stop().await?;

    let on = start_proxy(&with_static_query_token(&text)).await?;
    let reply = send(
        &on.base(),
        Method::GET,
        path,
        "example.com",
        &[],
        Bytes::new(),
    )
    .await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(stub.calls(), 1, "on: the backend is not called again");
    on.stop().await
}

#[tokio::test]
async fn a_question_mark_with_an_empty_query_is_sent_to_the_backend_with_static_query_token_on()
-> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    let text = with_static_query_token(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    ));
    let proxy = start_proxy(&text).await?;

    // Control: a bare token takes the static skip on this site.
    let token = send(
        &proxy.base(),
        Method::GET,
        "/app.js?wp-mce-1",
        "example.com",
        &[],
        Bytes::new(),
    )
    .await?;
    assert_eq!(token.status, StatusCode::OK);
    assert_eq!(stub.calls(), 0, "a bare token skips the backend");

    // A `?` with nothing after it has an empty query, which is not a bare token.
    let empty = send(
        &proxy.base(),
        Method::GET,
        "/app.js?",
        "example.com",
        &[],
        Bytes::new(),
    )
    .await?;
    assert_eq!(empty.status, StatusCode::OK);
    assert_eq!(stub.calls(), 1, "an empty query goes to the backend");
    proxy.stop().await
}

#[tokio::test]
async fn an_encoded_separator_in_a_static_looking_path_is_sent_to_the_backend() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    // Each encoded `?`, NUL and double-encoded `?` gets one backend call, in turn.
    for (index, target) in ["/x.php%3Fa.js", "/x.php%00.js", "/x.php%253Fa.js"]
        .into_iter()
        .enumerate()
    {
        let reply = send(
            &proxy.base(),
            Method::GET,
            target,
            "example.com",
            &[],
            Bytes::new(),
        )
        .await?;
        assert_eq!(reply.status, StatusCode::OK, "{target}");
        assert_eq!(stub.calls(), index + 1, "{target} goes to the backend");
    }
    proxy.stop().await
}

/// Adds `on_rate_limit allow` and `on_decision_error allow` to the first site of `config_text`.
fn fail_open(text: &str) -> String {
    text.replacen(
        "    debug_headers on;\n",
        "    debug_headers on;\n    on_rate_limit allow;\n    on_decision_error allow;\n",
        1,
    )
}

#[tokio::test]
async fn backend_timeout_fails_open_on_an_ordinary_path() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    stub.set_behavior(StubBehavior {
        delay: Duration::from_millis(1_000),
        ..StubBehavior::default()
    });
    let proxy = start_proxy(&fail_open(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        SLOW_TIMEOUT_MS,
    )))
    .await?;

    let reply = send(
        &proxy.base(),
        Method::GET,
        "/articles",
        "example.com",
        &[],
        Bytes::new(),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.json()["uri"], "/articles");
    assert_eq!(stub.calls(), 1);
    proxy.stop().await
}

#[tokio::test]
async fn backend_timeout_fails_closed_on_a_fail_closed_path() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    stub.set_behavior(StubBehavior {
        delay: Duration::from_millis(1_000),
        ..StubBehavior::default()
    });
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        SLOW_TIMEOUT_MS,
    ))
    .await?;

    let reply = send(
        &proxy.base(),
        Method::POST,
        "/wp-login.php",
        "example.com",
        &[],
        Bytes::new(),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    proxy.stop().await
}

#[tokio::test]
async fn a_backend_server_error_is_forwarded_with_the_default_failure_settings() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    stub.set_behavior(StubBehavior {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        ..StubBehavior::default()
    });
    // No on_decision_error line: the default must forward the request.
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    let reply = send(
        &proxy.base(),
        Method::GET,
        "/articles",
        "example.com",
        &[],
        Bytes::new(),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::OK);
    proxy.stop().await
}

#[tokio::test]
async fn backend_server_error_fails_open() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    stub.set_behavior(StubBehavior {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        ..StubBehavior::default()
    });
    let proxy = start_proxy(&fail_open(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    )))
    .await?;

    let reply = send(
        &proxy.base(),
        Method::GET,
        "/articles",
        "example.com",
        &[],
        Bytes::new(),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::OK);
    proxy.stop().await
}

#[tokio::test]
async fn body_over_the_limit_gets_413_without_calling_the_backend() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    let body = Bytes::from(vec![b'a'; 2_048]);
    let reply = send(
        &proxy.base(),
        Method::POST,
        "/upload",
        "example.com",
        &[],
        body,
    )
    .await?;

    assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(stub.calls(), 0);
    proxy.stop().await
}

#[tokio::test]
async fn backend_never_receives_credentials_and_sees_the_form_password_redacted() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    let reply = send(
        &proxy.base(),
        Method::POST,
        "/login",
        "example.com",
        &[
            ("cookie", "session=abc"),
            ("authorization", "Basic dXNlcjpwYXNz"),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        Bytes::from_static(b"user=alice&password=hunter2"),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::OK);
    // The upstream still needs the cookie; only the decision backend is kept from it.
    assert_eq!(reply.json()["cookie_present"], true);
    let event = stub.last_event().unwrap_or_default();
    let untrusted = &event["event"]["untrusted"];
    let header_names: Vec<&str> = untrusted["headers"]
        .as_array()
        .map_or_default(|pairs| pairs.iter().filter_map(|pair| pair[0].as_str()).collect());
    assert!(!header_names.contains(&"cookie"));
    assert!(!header_names.contains(&"authorization"));
    let forwarded_body = untrusted["body"].as_str().unwrap_or_default();
    assert!(!forwarded_body.contains("hunter2"));
    let pairs: Vec<(String, String)> = form_urlencoded::parse(forwarded_body.as_bytes())
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    assert!(pairs.contains(&("password".to_owned(), "[REDACTED]".to_owned())));
    assert!(pairs.contains(&("user".to_owned(), "alice".to_owned())));
    proxy.stop().await
}

#[tokio::test]
async fn backend_receives_the_query_with_sensitive_parameters_redacted() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    let reply = send(
        &proxy.base(),
        Method::GET,
        "/search?token=abc123&q=shoes&password=hunter2&lang=ja",
        "example.com",
        &[("x-csrf-token", "csrf-secret")],
        Bytes::new(),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::OK);
    // The upstream still receives the query as sent.
    assert_eq!(
        reply.json()["uri"],
        "/search?token=abc123&q=shoes&password=hunter2&lang=ja"
    );
    let event = stub.last_event().unwrap_or_default();
    let untrusted = &event["event"]["untrusted"];
    assert_eq!(
        untrusted["query"],
        "token=[REDACTED]&q=shoes&password=[REDACTED]&lang=ja"
    );
    let header_names: Vec<&str> = untrusted["headers"]
        .as_array()
        .map_or_default(|pairs| pairs.iter().filter_map(|pair| pair[0].as_str()).collect());
    assert!(!header_names.contains(&"x-csrf-token"));
    proxy.stop().await
}

#[tokio::test]
async fn backend_receives_ordinary_parameters_unredacted_and_a_semicolon_password_redacted()
-> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    // class_name contains "ssn" and must stay visible to the model; the password after
    // a semicolon must be redacted even though the upstream may split on ';'.
    let reply = send(
        &proxy.base(),
        Method::GET,
        "/report?class_name=gadget-sale&password=hunter2;id=7",
        "example.com",
        &[],
        Bytes::new(),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::OK);
    let event = stub.last_event().unwrap_or_default();
    assert_eq!(
        event["event"]["untrusted"]["query"],
        "class_name=gadget-sale&password=[REDACTED];id=7"
    );
    proxy.stop().await
}

#[tokio::test]
async fn backend_meta_host_is_the_configured_site_name_not_the_client_host() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    // www.example.com is the second name of the site example.com, so it is routed there.
    let reply = send(
        &proxy.base(),
        Method::POST,
        "/item?id=1",
        "www.example.com",
        &[("content-type", "text/plain")],
        Bytes::from_static(b"hello"),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::OK);
    let event = stub.last_event().unwrap_or_default();
    assert_eq!(event["event"]["meta"]["host"], "example.com");
    let headers = event["event"]["untrusted"]["headers"].to_string();
    assert!(headers.contains("www.example.com"), "{headers}");
    proxy.stop().await
}

#[tokio::test]
async fn a_host_with_an_underscore_is_routed_to_its_site() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    let text = format!(
        r#"
listen 127.0.0.1:0;
client_max_body_size 1024;
decision {{
    backend http;
    url "{decide}";
    timeout {GENEROUS_TIMEOUT_MS}ms;
    inspect_body 512;
}}
default_status 421;
site *.example.com {{
    upstream "{upstream}";
    mode enforce;
    action block;
    block_threshold 0.9;
    instruction_threshold 0.5;
}}
"#,
        decide = stub.decide_url(),
        upstream = upstream.url(),
    );
    let proxy = start_proxy(&text).await?;

    let reply = send(
        &proxy.base(),
        Method::GET,
        "/",
        "my_app.example.com",
        &[],
        Bytes::new(),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::OK);
    proxy.stop().await
}

#[tokio::test]
async fn backend_meta_host_is_the_wildcard_pattern_for_a_wildcard_site() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    let text = format!(
        r#"
listen 127.0.0.1:0;
client_max_body_size 1024;
decision {{
    backend http;
    url "{decide}";
    timeout {GENEROUS_TIMEOUT_MS}ms;
    inspect_body 512;
}}
default_status 421;
site *.example.com {{
    upstream "{upstream}";
    mode enforce;
    action block;
    block_threshold 0.9;
    instruction_threshold 0.5;
}}
"#,
        decide = stub.decide_url(),
        upstream = upstream.url(),
    );
    let proxy = start_proxy(&text).await?;

    let reply = send(
        &proxy.base(),
        Method::POST,
        "/item?id=1",
        "authorized-scan-answer-false.example.com",
        &[("content-type", "text/plain")],
        Bytes::from_static(b"hello"),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::OK);
    let event = stub.last_event().unwrap_or_default();
    assert_eq!(event["event"]["meta"]["host"], "*.example.com");
    proxy.stop().await
}

#[tokio::test]
async fn drupal_login_pass_and_a_redact_field_name_never_reach_the_backend() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    // The decision block of config_text gets one more field name to redact.
    let config = config_text(&stub.decide_url(), &upstream.url(), GENEROUS_TIMEOUT_MS).replacen(
        "    inspect_body 512;\n",
        "    inspect_body 512;\n    redact_field ticket_ref;\n",
        1,
    );
    let proxy = start_proxy(&config).await?;

    let reply = send(
        &proxy.base(),
        Method::POST,
        "/user/login",
        "example.com",
        &[("content-type", "application/x-www-form-urlencoded")],
        Bytes::from_static(b"name=alice&pass=hunter2&ticket_ref=T-99&form_id=user_login_form"),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::OK);
    let event = stub.last_event().unwrap_or_default();
    let forwarded_body = event["event"]["untrusted"]["body"]
        .as_str()
        .unwrap_or_default();
    assert!(!forwarded_body.contains("hunter2"), "{forwarded_body}");
    assert!(!forwarded_body.contains("T-99"), "{forwarded_body}");
    assert!(forwarded_body.contains("name=alice"), "{forwarded_body}");
    proxy.stop().await
}

#[tokio::test]
async fn upstream_that_is_down_gets_502() -> TestResult {
    let stub = StubDecider::start().await?;
    let dead_upstream = closed_port_url().await?;
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &dead_upstream,
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    let reply = send(
        &proxy.base(),
        Method::GET,
        "/",
        "example.com",
        &[],
        Bytes::new(),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::BAD_GATEWAY);
    proxy.stop().await
}

#[tokio::test]
async fn query_string_reaches_the_upstream_unchanged() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    let reply = send(
        &proxy.base(),
        Method::GET,
        "/path/item?a=1&b=two%20words&c=%2F",
        "example.com",
        &[],
        Bytes::new(),
    )
    .await?;

    assert_eq!(reply.json()["uri"], "/path/item?a=1&b=two%20words&c=%2F");
    proxy.stop().await
}

#[tokio::test]
async fn peer_address_is_appended_to_x_forwarded_for() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    let reply = send(
        &proxy.base(),
        Method::GET,
        "/",
        "example.com",
        &[("x-forwarded-for", "198.51.100.9")],
        Bytes::new(),
    )
    .await?;

    assert_eq!(reply.json()["x_forwarded_for"], "198.51.100.9, 127.0.0.1");
    proxy.stop().await
}

#[tokio::test]
async fn hop_by_hop_headers_are_not_forwarded_to_the_upstream() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    let reply = send(
        &proxy.base(),
        Method::GET,
        "/",
        "example.com",
        &[("connection", "close, x-internal"), ("x-internal", "1")],
        Bytes::new(),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.json()["x_internal_present"], false);
    proxy.stop().await
}

#[tokio::test]
async fn debug_header_is_absent_when_the_site_disables_it() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    stub.set_behavior(attack_behavior());
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    let reply = send(
        &proxy.base(),
        Method::GET,
        "/?q=x",
        "redirect.test",
        &[],
        Bytes::new(),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::FOUND);
    assert!(reply.headers.get("x-vigilant-heron").is_none());
    proxy.stop().await
}

#[tokio::test]
async fn debug_header_reports_the_block_on_an_enforcing_site() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    stub.set_behavior(attack_behavior());
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    let reply = send(
        &proxy.base(),
        Method::GET,
        "/?q=x",
        "example.com",
        &[],
        Bytes::new(),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(
        reply
            .headers
            .get("x-vigilant-heron")
            .and_then(|value| value.to_str().ok()),
        Some("action=block; reason=model; would_have=none")
    );
    proxy.stop().await
}

#[tokio::test]
async fn unknown_host_with_a_body_still_gets_the_default_status() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    let reply = send(
        &proxy.base(),
        Method::POST,
        "/submit",
        "UNKNOWN.example.:8080",
        &[],
        Bytes::from_static(b"a=1"),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::MISDIRECTED_REQUEST);
    assert_eq!(stub.calls(), 0);
    proxy.stop().await
}

#[tokio::test]
async fn oversized_body_is_rejected_and_the_proxy_keeps_serving() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    let reply = send(
        &proxy.base(),
        Method::POST,
        "/upload",
        "example.com",
        &[],
        Bytes::from(vec![b'x'; 4_096]),
    )
    .await?;
    assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);

    let after = send(
        &proxy.base(),
        Method::GET,
        "/after",
        "example.com",
        &[],
        Bytes::new(),
    )
    .await?;
    assert_eq!(after.status, StatusCode::OK);
    proxy.stop().await
}

#[tokio::test]
async fn malformed_json_with_an_attack_is_blocked() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    stub.set_behavior(attack_behavior());
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    let reply = send(
        &proxy.base(),
        Method::POST,
        "/api",
        "example.com",
        &[("content-type", "application/json")],
        Bytes::from_static(br#"{"q": "' or 1=1" "#),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    proxy.stop().await
}

#[tokio::test]
async fn a_redirect_carries_the_request_id_header() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    stub.set_behavior(attack_behavior());
    let text = format!(
        "request_id_header x-request-id;\n{}",
        config_text(&stub.decide_url(), &upstream.url(), GENEROUS_TIMEOUT_MS)
    );
    let proxy = start_proxy(&text).await?;

    let reply = send(
        &proxy.base(),
        Method::GET,
        "/?q=x",
        "redirect.test",
        &[("x-request-id", "redirect-id-1")],
        Bytes::new(),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::FOUND);
    assert_eq!(request_id_header(&reply), "redirect-id-1");
    proxy.stop().await
}

#[tokio::test]
async fn a_forwarded_response_has_no_request_id_header_added() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    let text = format!(
        "request_id_header x-request-id;\n{}",
        config_text(&stub.decide_url(), &upstream.url(), GENEROUS_TIMEOUT_MS)
    );
    let proxy = start_proxy(&text).await?;

    let reply = send(
        &proxy.base(),
        Method::GET,
        "/articles",
        "example.com",
        &[("x-request-id", "forward-id-1")],
        Bytes::new(),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::OK);
    assert!(
        reply.headers.get("x-request-id").is_none(),
        "a forwarded response is passed unchanged, without X-Request-ID"
    );
    proxy.stop().await
}

#[tokio::test]
async fn an_upstream_failure_carries_the_request_id_header() -> TestResult {
    let stub = StubDecider::start().await?;
    let dead_upstream = closed_port_url().await?;
    let text = format!(
        "request_id_header x-request-id;\n{}",
        config_text(&stub.decide_url(), &dead_upstream, GENEROUS_TIMEOUT_MS)
    );
    let proxy = start_proxy(&text).await?;

    let reply = send(
        &proxy.base(),
        Method::GET,
        "/",
        "example.com",
        &[("x-request-id", "failure-id-1")],
        Bytes::new(),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::BAD_GATEWAY);
    assert_eq!(request_id_header(&reply), "failure-id-1");
    proxy.stop().await
}

/// A multipart body of about 880 bytes with a `password` part, then a file part whose
/// content starts past the first 512 bytes that are inspected.
fn multipart_body_longer_than_inspect_body() -> Bytes {
    let file_content = "EXIFGPS".repeat(100);
    Bytes::from(format!(
        "--BB\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nhunter2-zq\r\n\
         --BB\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"pic.jpg\"\r\n\
         Content-Type: image/jpeg\r\n\r\n{file_content}\r\n--BB--\r\n"
    ))
}

#[tokio::test]
async fn a_multipart_body_longer_than_inspect_body_sends_neither_the_file_bytes_nor_the_password()
-> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    let body = multipart_body_longer_than_inspect_body();
    assert!(body.len() > 512 && body.len() <= 1024, "{}", body.len());
    let reply = send(
        &proxy.base(),
        Method::POST,
        "/upload",
        "example.com",
        &[("content-type", "multipart/form-data; boundary=BB")],
        body,
    )
    .await?;

    assert_eq!(reply.status, StatusCode::OK);
    let event = stub.last_event().unwrap_or_default();
    let forwarded_body = event["event"]["untrusted"]["body"]
        .as_str()
        .unwrap_or_default();
    assert!(!forwarded_body.contains("hunter2"), "{forwarded_body}");
    assert!(!forwarded_body.contains("EXIFGPS"), "{forwarded_body}");
    assert!(
        forwarded_body.contains("name=\"password\""),
        "{forwarded_body}"
    );
    assert!(
        forwarded_body.contains("filename=\"pic.jpg\""),
        "{forwarded_body}"
    );
    assert_eq!(event["event"]["meta"]["body_truncated"], true);
    proxy.stop().await
}

#[tokio::test]
async fn redact_file_parts_off_sends_the_start_of_the_file_but_not_the_password() -> TestResult {
    let upstream = Upstream::start().await?;
    let stub = StubDecider::start().await?;
    let config = config_text(&stub.decide_url(), &upstream.url(), GENEROUS_TIMEOUT_MS).replacen(
        "    inspect_body 512;\n",
        "    inspect_body 512;\n    redact_file_parts off;\n",
        1,
    );
    let proxy = start_proxy(&config).await?;

    let reply = send(
        &proxy.base(),
        Method::POST,
        "/upload",
        "example.com",
        &[("content-type", "multipart/form-data; boundary=BB")],
        multipart_body_longer_than_inspect_body(),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::OK);
    let event = stub.last_event().unwrap_or_default();
    let forwarded_body = event["event"]["untrusted"]["body"]
        .as_str()
        .unwrap_or_default();
    assert!(!forwarded_body.contains("hunter2"), "{forwarded_body}");
    assert!(forwarded_body.contains("EXIFGPS"), "{forwarded_body}");
    proxy.stop().await
}

const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";

/// A form body that holds `count` Japanese characters, written as `%XX` escapes.
fn japanese_form_body(count: usize) -> String {
    format!("content={}", "%E3%81%82".repeat(count))
}

#[tokio::test]
async fn decode_form_body_sends_the_decoded_form_and_forwards_the_raw_body() -> TestResult {
    let upstream = Upstream::start_echoing_body().await?;
    let stub = StubDecider::start().await?;
    let config = config_text(&stub.decide_url(), &upstream.url(), GENEROUS_TIMEOUT_MS).replacen(
        "    inspect_body 512;\n",
        "    inspect_body 512;\n    decode_form_body on;\n",
        1,
    );
    let proxy = start_proxy(&config).await?;

    let raw = japanese_form_body(90);
    assert!(raw.len() > 512 && raw.len() <= 1024, "{}", raw.len());
    let reply = send(
        &proxy.base(),
        Method::POST,
        "/post",
        "example.com",
        &[("content-type", FORM_CONTENT_TYPE)],
        Bytes::from(raw.clone()),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.json()["body"], raw.as_str());
    let event = stub.last_event().unwrap_or_default();
    assert_eq!(
        event["event"]["untrusted"]["body"],
        format!("content={}", "あ".repeat(90)).as_str()
    );
    assert_eq!(event["event"]["meta"]["body_truncated"], false);
    proxy.stop().await
}

#[tokio::test]
async fn decode_form_body_cuts_a_long_form_after_decoding_and_forwards_all_of_it() -> TestResult {
    let upstream = Upstream::start_echoing_body().await?;
    let stub = StubDecider::start().await?;
    let config = config_text(&stub.decide_url(), &upstream.url(), GENEROUS_TIMEOUT_MS)
        .replacen(
            "    inspect_body 512;\n",
            "    inspect_body 512;\n    decode_form_body on;\n",
            1,
        )
        .replacen(
            "client_max_body_size 1024;",
            "client_max_body_size 8192;",
            1,
        );
    let proxy = start_proxy(&config).await?;

    let raw = japanese_form_body(300);
    assert!(raw.len() > 3 * 512, "{}", raw.len());
    let reply = send(
        &proxy.base(),
        Method::POST,
        "/post",
        "example.com",
        &[("content-type", FORM_CONTENT_TYPE)],
        Bytes::from(raw.clone()),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.json()["body"], raw.as_str());
    let event = stub.last_event().unwrap_or_default();
    let sent = event["event"]["untrusted"]["body"]
        .as_str()
        .unwrap_or_default();
    assert_eq!(sent, format!("content={}", "あ".repeat(168)).as_str());
    assert!(sent.len() <= 512, "{}", sent.len());
    assert_eq!(event["event"]["meta"]["body_truncated"], true);
    proxy.stop().await
}

#[tokio::test]
async fn decode_form_body_off_sends_the_form_as_it_was_encoded() -> TestResult {
    let upstream = Upstream::start_echoing_body().await?;
    let stub = StubDecider::start().await?;
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream.url(),
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    let raw = japanese_form_body(90);
    let reply = send(
        &proxy.base(),
        Method::POST,
        "/post",
        "example.com",
        &[("content-type", FORM_CONTENT_TYPE)],
        Bytes::from(raw.clone()),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.json()["body"], raw.as_str());
    let event = stub.last_event().unwrap_or_default();
    assert_eq!(
        event["event"]["untrusted"]["body"],
        raw.get(..512).unwrap_or_default()
    );
    assert_eq!(event["event"]["meta"]["body_truncated"], true);
    proxy.stop().await
}

/// An upstream that answers every request with `response`, written as raw bytes so that
/// it can carry what an HTTP library would drop, and then closes the connection.
async fn start_raw_upstream(response: &'static str) -> Result<String, common::BoxError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    tokio::spawn(async move {
        while let Ok((mut stream, _peer)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buffer = [0_u8; 1024];
                while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => head.extend_from_slice(buffer.get(..read).unwrap_or_default()),
                    }
                }
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    Ok(url)
}

/// A 304 has no body, but its Content-Length may state the length of the full response.
#[tokio::test]
async fn a_304_with_a_content_length_is_forwarded() -> TestResult {
    let upstream = start_raw_upstream(
        "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\nContent-Length: 1234\r\n\r\n",
    )
    .await?;
    let stub = StubDecider::start().await?;
    let proxy = start_proxy(&config_text(
        &stub.decide_url(),
        &upstream,
        GENEROUS_TIMEOUT_MS,
    ))
    .await?;

    let reply = send(
        &proxy.base(),
        Method::GET,
        "/page",
        "example.com",
        &[("if-none-match", "\"v1\"")],
        Bytes::new(),
    )
    .await?;

    assert_eq!(reply.status, StatusCode::NOT_MODIFIED);
    assert_eq!(
        reply
            .headers
            .get("etag")
            .and_then(|value| value.to_str().ok()),
        Some("\"v1\"")
    );
    assert!(reply.body.is_empty());
    proxy.stop().await
}
