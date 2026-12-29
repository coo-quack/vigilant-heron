//! Blocklists in-process: which clients an `enforce` and a `shadow` list act on, what the
//! access log says, and that `test-request` reports what the running router does.

mod common;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::{BoxError, StubDecider, TestResult, Upstream, send, start_proxy_config};
use http::Method;
use serde_json::Value;
use vigilant_heron::{Config, Outcome, check_request_with};

const SCORED_LIST: &str = "# a scored list\n192.0.2.0/24\t3\n198.51.100.0/24\t3\n192.0.3.1\t2\n";
const PLAIN_LIST: &str = "; a plain list\n203.0.113.0/24 ; note\n198.51.100.7\n2001:db8::/32\n";

/// One request of a client, and what the router should do with it.
struct Case {
    label: &'static str,
    client: &'static str,
    host: &'static str,
    target: &'static str,
    /// Length of the body, filled with `a`.
    body_len: usize,
    expect: Outcome,
    /// The status, `action`, `reason`, `would_have` and `blocklist` that the log records.
    log: [&'static str; 5],
}

fn case(
    label: &'static str,
    client: &'static str,
    host: &'static str,
    expect: Outcome,
    log: [&'static str; 5],
) -> Case {
    Case {
        label,
        client,
        host,
        target: "/page?q=1",
        body_len: 0,
        expect,
        log,
    }
}

const FORWARDED: [&str; 5] = ["200", "allow", "below_threshold", "", ""];

/// What the lists themselves decide, on a site that inherits the top-level access list.
fn list_cases() -> Vec<Case> {
    vec![
        case(
            "a client on no list",
            "192.0.4.1",
            "enforce.test",
            Outcome::BackendDecides,
            FORWARDED,
        ),
        case(
            "a shadow list only logs its name",
            "192.0.2.1",
            "enforce.test",
            Outcome::BackendDecides,
            ["200", "allow", "below_threshold", "", "watch"],
        ),
        case(
            "a score below min_score is not listed",
            "192.0.3.1",
            "enforce.test",
            Outcome::BackendDecides,
            FORWARDED,
        ),
        Case {
            target: "/items?id=1%20UNION%20SELECT%20password%20FROM%20users",
            ..case(
                "the rules still run for a client on a shadow list",
                "192.0.2.1",
                "enforce.test",
                Outcome::Blocked(403),
                ["403", "block", "rule", "", "watch"],
            )
        },
        case(
            "an enforce list refuses the client",
            "203.0.113.1",
            "enforce.test",
            Outcome::Blocked(403),
            ["403", "block", "blocklist", "", "drop"],
        ),
        case(
            "an IPv6 client",
            "2001:db8::1",
            "enforce.test",
            Outcome::Blocked(403),
            ["403", "block", "blocklist", "", "drop"],
        ),
        case(
            "a client on both lists",
            "198.51.100.7",
            "enforce.test",
            Outcome::Blocked(403),
            ["403", "block", "blocklist", "", "watch,drop"],
        ),
        Case {
            target: "/healthz",
            ..case(
                "a skip rule does not let a listed client through",
                "203.0.113.1",
                "enforce.test",
                Outcome::Blocked(403),
                ["403", "block", "blocklist", "", "drop"],
            )
        },
        Case {
            body_len: 2000,
            ..case(
                "a listed client is refused before the body limit",
                "203.0.113.1",
                "enforce.test",
                Outcome::Blocked(403),
                ["403", "block", "blocklist", "", "drop"],
            )
        },
    ]
}

/// How a site and its access list change what the lists decide.
fn site_cases() -> Vec<Case> {
    vec![
        case(
            "neither block_status nor the site action applies",
            "203.0.113.1",
            "redirect.test",
            Outcome::Blocked(403),
            ["403", "block", "blocklist", "", "drop"],
        ),
        case(
            "a shadow site forwards the client",
            "203.0.113.1",
            "shadow.test",
            Outcome::Forwarded,
            ["200", "allow", "blocklist", "block", "drop"],
        ),
        case(
            "a top-level allow exempts the client",
            "203.0.113.5",
            "enforce.test",
            Outcome::BackendDecides,
            FORWARDED,
        ),
        case(
            "an allow of the site exempts the client",
            "203.0.113.9",
            "own-access.test",
            Outcome::BackendDecides,
            FORWARDED,
        ),
        case(
            "a site with its own access list does not see the top-level allow",
            "203.0.113.5",
            "own-access.test",
            Outcome::Blocked(403),
            ["403", "block", "blocklist", "", "drop"],
        ),
        case(
            "the access list decides first",
            "203.0.113.200",
            "own-access.test",
            Outcome::Blocked(403),
            ["403", "block", "access_denied", "", "drop"],
        ),
        case(
            "a listed client is refused before the unknown host",
            "203.0.113.1",
            "unknown.test",
            Outcome::Blocked(403),
            ["403", "reject", "blocklist", "", "drop"],
        ),
        case(
            "a shadow list does not change the answer to an unknown host",
            "192.0.2.1",
            "unknown.test",
            Outcome::Rejected(421),
            ["421", "reject", "unknown_host", "", "watch"],
        ),
    ]
}

fn config_text(log: &Path, decide_url: &str, upstream_url: &str) -> String {
    let site = |host: &str, lines: &str| {
        format!("site {host} {{\n    upstream \"{upstream_url}\";\n    {lines}\n}}\n")
    };
    format!(
        r#"
listen 127.0.0.1:0;
request_id_header x-request-id;
real_ip_from 127.0.0.1;
access_log "{log}" json;
client_max_body_size 1024;
decision {{
    backend http;
    url "{decide_url}";
    timeout 2000ms;
}}
default_status 421;
allow 203.0.113.5;
blocklist watch scored.txt min_score=3 mode=shadow;
blocklist drop plain.txt;

rule local-health {{
    description "health probe";
    action skip;
    path = /healthz;
}}

{enforce}{shadow}{redirect}{own_access}"#,
        log = log.display(),
        enforce = site("enforce.test", ""),
        shadow = site("shadow.test", "mode shadow;"),
        redirect = site(
            "redirect.test",
            "action redirect https://example.com/blocked;\n    block_status 404;"
        ),
        own_access = site(
            "own-access.test",
            "allow 203.0.113.9;\n    deny 203.0.113.200;\n    allow all;"
        ),
    )
}

/// The log line of `request_id`, once it is written.
async fn wait_for_line(path: &Path, request_id: &str) -> Result<Value, BoxError> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        let line = text
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .find(|line| line["request_id"] == request_id);
        if let Some(line) = line {
            return Ok(line);
        }
        if Instant::now() > deadline {
            return Err(format!("no access log line for {request_id}").into());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A new directory with the two lists.
fn test_dir(name: &str) -> Result<PathBuf, BoxError> {
    let dir = std::env::temp_dir().join(format!("vh-blocklists-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join("scored.txt"), SCORED_LIST)?;
    std::fs::write(dir.join("plain.txt"), PLAIN_LIST)?;
    Ok(dir)
}

#[tokio::test]
async fn each_client_gets_the_decision_of_the_lists_in_the_router_and_in_test_request() -> TestResult
{
    let decider = StubDecider::start().await?;
    let upstream = Upstream::start().await?;
    let dir = test_dir("table")?;
    let log = dir.join("access.log");
    let text = config_text(&log, &decider.decide_url(), &upstream.url());
    let config = Config::parse_str(&text, &dir.join("main.conf").display().to_string())?;
    let proxy = start_proxy_config(config.clone()).await?;

    for (index, case) in list_cases().iter().chain(&site_cases()).enumerate() {
        let label = case.label;
        let body = "a".repeat(case.body_len);
        let raw = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\n\r\n{body}",
            case.target, case.host, case.body_len
        );
        let check = check_request_with(&config, raw.as_bytes(), case.client.parse()?)?;
        assert_eq!(check.outcome, case.expect, "{label}: check\n{check}");

        let calls = decider.calls();
        let request_id = format!("case-{index}");
        send(
            &proxy.base(),
            Method::GET,
            case.target,
            case.host,
            &[
                ("x-request-id", request_id.as_str()),
                ("x-real-ip", case.client),
            ],
            Bytes::from(body),
        )
        .await?;
        let line = wait_for_line(&log, &request_id).await?;
        let logged = ["status", "action", "reason", "would_have", "blocklist"]
            .map(|field| line[field].as_str().unwrap_or("(missing)"));
        assert_eq!(logged, case.log, "{label}: log");
        if let Some(reason) = check.reason {
            assert_eq!(reason, case.log[2], "{label}: reason of the check");
        }
        assert_eq!(
            decider.calls() > calls,
            case.expect == Outcome::BackendDecides,
            "{label}: backend called"
        );
    }

    proxy.stop().await?;
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[tokio::test]
async fn the_log_names_the_lists_of_a_client_that_an_earlier_check_refuses() -> TestResult {
    let decider = StubDecider::start().await?;
    let upstream = Upstream::start().await?;
    let dir = test_dir("earlier")?;
    let log = dir.join("access.log");
    let text = config_text(&log, &decider.decide_url(), &upstream.url()).replace(
        "allow 203.0.113.5;",
        "allow 203.0.113.5;\nlimit_req_zone $client_ip zone=one:1m rate=1r/m;\nlimit_req zone=one;",
    );
    let config = Config::parse_str(&text, &dir.join("main.conf").display().to_string())?;
    let proxy = start_proxy_config(config).await?;

    for (request_id, client, host, reason, blocklist) in [
        ("first", "203.0.113.1", "enforce.test", "blocklist", "drop"),
        (
            "limited",
            "203.0.113.1",
            "enforce.test",
            "limit_req",
            "drop",
        ),
        ("host", "192.0.2.1", "bad host", "invalid_host", "watch"),
    ] {
        send(
            &proxy.base(),
            Method::GET,
            "/page",
            host,
            &[("x-request-id", request_id), ("x-real-ip", client)],
            Bytes::new(),
        )
        .await?;
        let line = wait_for_line(&log, request_id).await?;
        assert_eq!(line["reason"], reason, "{request_id}");
        assert_eq!(line["blocklist"], blocklist, "{request_id}");
    }

    proxy.stop().await?;
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn test_request_names_the_lists_and_the_one_that_refuses() -> TestResult {
    let dir = test_dir("report")?;
    let text = config_text(
        &dir.join("access.log"),
        "http://127.0.0.1:9/decide",
        "http://127.0.0.1:9",
    );
    let config = Config::parse_str(&text, &dir.join("main.conf").display().to_string())?;
    std::fs::remove_dir_all(&dir)?;
    let report = |client: &str, host: &str| -> Result<String, BoxError> {
        let raw = format!("GET /page HTTP/1.1\r\nHost: {host}\r\n\r\n");
        Ok(check_request_with(&config, raw.as_bytes(), client.parse()?)?.to_string())
    };

    let refused = report("198.51.100.7", "enforce.test")?;
    assert!(
        refused.contains("access list: allowed\nblocklists: matched watch,drop\n"),
        "{refused}"
    );
    assert!(
        refused.contains("rules: not checked (blocklist drop denied the client)\n"),
        "{refused}"
    );
    assert!(
        refused.contains("result: blocked with 403 by blocklist drop\n"),
        "{refused}"
    );
    let shadow = report("203.0.113.1", "shadow.test")?;
    assert!(
        shadow.contains("(shadow mode: would have been blocked with 403 by blocklist drop)"),
        "{shadow}"
    );
    let denied = report("203.0.113.200", "own-access.test")?;
    assert!(
        denied.contains("result: blocked with 403 by the access list\n"),
        "{denied}"
    );
    let unlisted = report("192.0.4.1", "enforce.test")?;
    assert!(unlisted.contains("blocklists: no match\n"), "{unlisted}");
    Ok(())
}
