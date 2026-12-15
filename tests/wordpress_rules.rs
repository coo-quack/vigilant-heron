//! The optional `WordPress` rule files: `examples/rules.d/wordpress.conf` (skip rules) and
//! `examples/rules.d/wordpress-block.conf` (block rules).
//!
//! Each sample request is checked through a configuration that includes copies of the
//! files, the way a site does, so the rules are loaded and matched as the router loads
//! and matches them. A few requests also go through the running proxy, to show that a
//! skip never reaches the decision backend.

mod common;

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use common::{BoxError, StubDecider, TestResult, Upstream, send, start_proxy_config};
use http::{Method, StatusCode};
use rstest::rstest;
use vigilant_heron::{Config, Outcome, check_request_with};

/// The client address of the checks: loopback, with no `real_ip` setting.
const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// The binary under test.
const BIN: &str = env!("CARGO_BIN_EXE_vigilant-heron");

/// The shipped file of skip rules, in `examples/rules.d/`.
const SKIP_FILE: &str = "wordpress.conf";

/// The shipped file of block rules, in `examples/rules.d/`.
const BLOCK_FILE: &str = "wordpress-block.conf";

/// What the router must decide for one sample request.
#[derive(Debug, Clone, Copy)]
enum Expected {
    /// Forwarded by the skip rule with this id, without the decision backend.
    Skip(&'static str),
    /// Blocked by the rule with this id.
    Block(&'static str),
    /// No rule decides, so the decision backend is asked.
    Model,
}

/// Counts the directories made by [`fresh_dir`], so parallel tests never share one.
static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

/// A new directory with an empty `rules.d/`, unique to this process and call.
fn fresh_dir() -> Result<PathBuf, BoxError> {
    let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("vh-wp-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("rules.d"))?;
    Ok(dir)
}

/// The text of a file in `examples/rules.d/`.
fn shipped_file(name: &str) -> Result<String, BoxError> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("examples/rules.d/{name}"));
    Ok(std::fs::read_to_string(path)?)
}

/// The text of the shipped skip rule file.
fn shipped_rules() -> Result<String, BoxError> {
    shipped_file(SKIP_FILE)
}

/// The text of the shipped block rule file.
fn shipped_block_rules() -> Result<String, BoxError> {
    shipped_file(BLOCK_FILE)
}

/// Writes each `(name, text)` of `files` to `rules.d/<name>` in `dir`, and a router configuration
/// beside it that includes the files from the top level, in the given order. The configuration
/// has an enforce site and a shadow site, both forwarding to `upstream` and deciding with `decide`.
fn write_router(
    dir: &Path,
    files: &[(&str, &str)],
    upstream: &str,
    decide: &str,
) -> Result<PathBuf, BoxError> {
    for (name, text) in files {
        std::fs::write(dir.join("rules.d").join(name), text)?;
    }
    let mut includes = String::new();
    for (name, _) in files {
        writeln!(includes, "include rules.d/{name};")?;
    }
    let conf = dir.join("router.conf");
    let text = format!(
        r#"listen 127.0.0.1:0;
client_max_body_size 1024;
decision {{
    backend http;
    url "{decide}";
    timeout 2000ms;
    inspect_body 512;
}}
default_status 421;
{includes}
site enforce.test {{
    upstream "{upstream}";
    mode enforce;
    action block;
    block_threshold 0.9;
    instruction_threshold 0.5;
}}

site shadow.test {{
    upstream "{upstream}";
    mode shadow;
    action block;
    block_threshold 0.9;
    instruction_threshold 0.5;
}}
"#
    );
    std::fs::write(&conf, text)?;
    Ok(conf)
}

/// The loaded configuration that includes `files` in the given order. The upstream and the
/// backend are not called by the request check, so their addresses are placeholders.
fn config_with_files(files: &[(&str, &str)]) -> Result<Config, BoxError> {
    let dir = fresh_dir()?;
    let conf = write_router(
        &dir,
        files,
        "http://127.0.0.1:9",
        "http://127.0.0.1:9/decide",
    )?;
    Ok(Config::load(&conf)?)
}

/// The loaded configuration that includes `rules` as the skip file.
fn config_with_rules(rules: &str) -> Result<Config, BoxError> {
    config_with_files(&[(SKIP_FILE, rules)])
}

/// The raw request for one sample: the request line, the Host header, and a zero-length
/// body for a POST.
fn raw_request(method: &str, target: &str, host: &str) -> Vec<u8> {
    let length = if method == "POST" {
        "content-length: 0\r\n"
    } else {
        ""
    };
    format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\n{length}\r\n").into_bytes()
}

/// Checks one sample request against `config` and asserts the decision.
fn assert_decision(
    config: &Config,
    host: &str,
    method: &str,
    target: &str,
    expected: Expected,
) -> TestResult {
    let check = check_request_with(config, &raw_request(method, target, host), CLIENT)?;
    let rule = check.rule_id.as_deref().unwrap_or("");
    let label = format!("{method} {target} on {host}");
    match expected {
        Expected::Skip(id) => {
            assert_eq!(check.outcome, Outcome::Forwarded, "{label}: outcome");
            assert_eq!(check.reason, Some("skip_rule"), "{label}: reason");
            assert_eq!(rule, id, "{label}: rule");
        }
        Expected::Block(id) => {
            assert_eq!(check.outcome, Outcome::Blocked(403), "{label}: outcome");
            assert_eq!(check.reason, Some("rule"), "{label}: reason");
            assert_eq!(rule, id, "{label}: rule");
        }
        Expected::Model => {
            assert_eq!(check.outcome, Outcome::BackendDecides, "{label}: outcome");
            assert_eq!(check.reason, None, "{label}: reason");
            assert_eq!(rule, "", "{label}: rule");
        }
    }
    Ok(())
}

/// The stdout and then the stderr of a command, as one string, for an assertion message.
fn stdout_and_stderr(output: &Output) -> String {
    format!(
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

// ---------------------------------------------------------------------------
// Each rule: its matching requests and its near misses, on the enforce site
// ---------------------------------------------------------------------------

#[rstest]
// wp-public-pages: the front page with numeric parameters, feeds and sitemaps
#[case::front_page("GET", "/", Expected::Skip("wp-public-pages"))]
#[case::post_id("GET", "/?p=123", Expected::Skip("wp-public-pages"))]
#[case::page_id_and_paged("GET", "/?page_id=2&paged=3", Expected::Skip("wp-public-pages"))]
#[case::category_and_post("GET", "/?cat=5&p=7", Expected::Skip("wp-public-pages"))]
#[case::month("GET", "/?m=202610", Expected::Skip("wp-public-pages"))]
#[case::attachment("GET", "/?attachment_id=9", Expected::Skip("wp-public-pages"))]
#[case::feed_rss2("GET", "/?feed=rss2", Expected::Skip("wp-public-pages"))]
#[case::feed_atom_with_post("GET", "/?feed=atom&p=4", Expected::Skip("wp-public-pages"))]
#[case::sitemap_with_page(
    "GET",
    "/?sitemap=wp-sitemap-posts-post-1&paged=2",
    Expected::Skip("wp-public-pages")
)]
#[case::head_request("HEAD", "/?p=1", Expected::Skip("wp-public-pages"))]
#[case::quote_in_value("GET", "/?p=1%27", Expected::Model)]
#[case::markup_in_value("GET", "/?p=%3Cscript%3E", Expected::Block("vh-xss-001"))]
#[case::extra_parameter("GET", "/?p=1&utm_source=mail", Expected::Model)]
#[case::newline_escape("GET", "/?p=1%0a", Expected::Model)]
#[case::post_request("POST", "/?p=1", Expected::Model)]
#[case::other_path("GET", "/page/2?p=1", Expected::Model)]
#[case::index_php_suffix("GET", "/index.php/x", Expected::Model)]
#[case::second_parameter_outside_the_list("GET", "/?p=1&attachment_id=9", Expected::Model)]
#[case::second_parameter_from_analytics("GET", "/?p=1&utm_source=1", Expected::Model)]
#[case::plus_in_value("GET", "/?p=1+", Expected::Model)]
// The NUL byte is removed from the query before matching, so `p=1%00` matches as `p=1`
// and the skip applies.
#[case::nul_in_value_is_removed_before_matching(
    "GET",
    "/?p=1%00",
    Expected::Skip("wp-public-pages")
)]
// `<b>` matches no built-in block rule and not the skip regex, so the model decides.
#[case::markup_no_built_in_rule_blocks("GET", "/?p=%3Cb%3E", Expected::Model)]
#[case::block_rule_wins_over_the_skip(
    "GET",
    "/?p=1%20UNION%20SELECT%20password%20FROM%20users",
    Expected::Block("vh-sqli-001")
)]
// wp-post-preview: the preview link of a draft, by numeric id and the fixed word
#[case::preview_numeric_id_with_fixed_word(
    "GET",
    "/?p=12&preview=true",
    Expected::Skip("wp-post-preview")
)]
#[case::preview_head_request("HEAD", "/?p=12&preview=true", Expected::Skip("wp-post-preview"))]
#[case::preview_id_of_twenty_digits(
    "GET",
    "/?p=12345678901234567890&preview=true",
    Expected::Skip("wp-post-preview")
)]
#[case::preview_id_of_twenty_one_digits(
    "GET",
    "/?p=123456789012345678901&preview=true",
    Expected::Model
)]
#[case::preview_extra_parameter("GET", "/?p=12&preview=true&x=1", Expected::Model)]
#[case::preview_parameters_reversed("GET", "/?preview=true&p=12", Expected::Model)]
#[case::preview_value_other_than_true("GET", "/?p=12&preview=1", Expected::Model)]
#[case::preview_quote_in_id("GET", "/?p=12%27&preview=true", Expected::Model)]
#[case::preview_post_request("POST", "/?p=12&preview=true", Expected::Model)]
#[case::preview_index_php_path("GET", "/index.php?p=12&preview=true", Expected::Model)]
#[case::preview_page_id_instead_of_p("GET", "/?page_id=12&preview=true", Expected::Model)]
#[case::preview_extra_parameter_first("GET", "/?x=1&p=12&preview=true", Expected::Model)]
// The query is decoded before it is matched, so an encoded `&` and `=` separate parameters
// here. PHP splits the query first, and `WordPress` reads the whole value as the number 12.
#[case::preview_encoded_separators_match_as_plain_ones(
    "GET",
    "/?p=12%26preview%3Dtrue",
    Expected::Skip("wp-post-preview")
)]
// wp-login-page: the login form, GET and HEAD with any query
#[case::login_form("GET", "/wp-login.php", Expected::Skip("wp-login-page"))]
#[case::login_redirect_from_wp_admin(
    "HEAD",
    "/wp-login.php?redirect_to=https%3A%2F%2Fexample.com%2Fwp-admin%2Fpost-new.php&reauth=1",
    Expected::Skip("wp-login-page")
)]
#[case::login_post("POST", "/wp-login.php", Expected::Model)]
#[case::login_path_suffix("GET", "/wp-login.php/x", Expected::Model)]
#[case::login_path_case("GET", "/WP-LOGIN.php", Expected::Model)]
#[case::login_query_the_model_never_sees(
    "GET",
    "/wp-login.php?foo=bar",
    Expected::Skip("wp-login-page")
)]
#[case::login_path_with_an_extra_letter("GET", "/wp-login.phpx", Expected::Model)]
// Reading 2 of `/wp-login.php;x` is `/wp-login.php`, cut at the `;`. A rule that accepted any
// reading would skip this request; `wp-login-page` needs every reading to match.
#[case::login_path_with_a_semicolon_suffix("GET", "/wp-login.php;x", Expected::Model)]
#[case::javascript_url_wins_over_the_skip(
    "GET",
    "/wp-login.php?redirect_to=javascript:alert(1)",
    Expected::Block("vh-xss-002")
)]
// wp-admin-assets: the admin script and style loaders, with handle names only
#[case::scripts_loader(
    "GET",
    "/wp-admin/load-scripts.php?c=0&load%5Bchunk_0%5D=jquery-core,jquery-migrate,utils&ver=80582909d2",
    Expected::Skip("wp-admin-assets")
)]
#[case::styles_loader(
    "GET",
    "/wp-admin/load-styles.php?c=0&dir=ltr&load%5Bchunk_0%5D=dashicons,admin-bar,abo&load%5Bchunk_1%5D=,site-icon,wp-commands&ver=80582909d2",
    Expected::Skip("wp-admin-assets")
)]
#[case::rtl_styles_with_flag_one(
    "GET",
    "/wp-admin/load-styles.php?c=1&dir=rtl&load%5Bchunk_0%5D=common&ver=6.8",
    Expected::Skip("wp-admin-assets")
)]
#[case::head_loader(
    "HEAD",
    "/wp-admin/load-scripts.php?c=0&load%5Bchunk_0%5D=utils&ver=6.8.2",
    Expected::Skip("wp-admin-assets")
)]
#[case::quote_in_handle(
    "GET",
    "/wp-admin/load-scripts.php?c=0&load%5Bchunk_0%5D=jquery%27&ver=6.8",
    Expected::Model
)]
#[case::markup_in_handle(
    "GET",
    "/wp-admin/load-scripts.php?c=0&load%5Bchunk_0%5D=%3Cscript%3E&ver=6.8",
    Expected::Block("vh-xss-001")
)]
#[case::extra_parameter(
    "GET",
    "/wp-admin/load-scripts.php?c=0&load%5Bchunk_0%5D=utils&ver=6.8&x=1",
    Expected::Model
)]
#[case::newline_in_handle(
    "GET",
    "/wp-admin/load-scripts.php?c=0&load%5Bchunk_0%5D=utils%0a&ver=6.8",
    Expected::Model
)]
#[case::post_loader(
    "POST",
    "/wp-admin/load-scripts.php?c=0&load%5Bchunk_0%5D=utils&ver=6.8",
    Expected::Model
)]
#[case::other_admin_script(
    "GET",
    "/wp-admin/load-other.php?c=0&load%5Bchunk_0%5D=utils&ver=6.8",
    Expected::Model
)]
#[case::flag_other_than_zero_or_one(
    "GET",
    "/wp-admin/load-scripts.php?c=2&load%5Bchunk_0%5D=utils&ver=6.8",
    Expected::Model
)]
#[case::no_version(
    "GET",
    "/wp-admin/load-scripts.php?c=0&load%5Bchunk_0%5D=utils",
    Expected::Model
)]
#[case::empty_version(
    "GET",
    "/wp-admin/load-scripts.php?c=0&load%5Bchunk_0%5D=utils&ver=",
    Expected::Model
)]
#[case::version_of_forty_characters(
    "GET",
    "/wp-admin/load-scripts.php?c=0&load%5Bchunk_0%5D=utils&ver=0123456789abcdefghijklmnopqrstuvwxyzABCD",
    Expected::Skip("wp-admin-assets")
)]
#[case::version_of_forty_one_characters(
    "GET",
    "/wp-admin/load-scripts.php?c=0&load%5Bchunk_0%5D=utils&ver=0123456789abcdefghijklmnopqrstuvwxyzABCDE",
    Expected::Model
)]
#[case::last_chunk_is_nine(
    "GET",
    "/wp-admin/load-scripts.php?c=0&load%5Bchunk_9%5D=utils&ver=6.8",
    Expected::Skip("wp-admin-assets")
)]
#[case::two_digit_chunk_is_not_allowed(
    "GET",
    "/wp-admin/load-scripts.php?c=0&load%5Bchunk_10%5D=utils&ver=6.8",
    Expected::Model
)]
#[case::path_with_a_suffix(
    "GET",
    "/wp-admin/load-scripts.php/x?c=0&load%5Bchunk_0%5D=utils&ver=6.8",
    Expected::Model
)]
#[case::path_with_an_extra_letter(
    "GET",
    "/wp-admin/load-scripts.phpx?c=0&load%5Bchunk_0%5D=utils&ver=6.8",
    Expected::Model
)]
// wp-admin-screens: the dashboard, post list, new post and media upload screens with no query
#[case::admin_screen_dashboard_with_slash("GET", "/wp-admin/", Expected::Skip("wp-admin-screens"))]
#[case::admin_screen_dashboard_without_slash(
    "GET",
    "/wp-admin",
    Expected::Skip("wp-admin-screens")
)]
#[case::admin_screen_post_list("GET", "/wp-admin/edit.php", Expected::Skip("wp-admin-screens"))]
#[case::admin_screen_new_post("GET", "/wp-admin/post-new.php", Expected::Skip("wp-admin-screens"))]
#[case::admin_screen_media_upload(
    "GET",
    "/wp-admin/media-new.php",
    Expected::Skip("wp-admin-screens")
)]
#[case::admin_screen_head_request("HEAD", "/wp-admin/", Expected::Skip("wp-admin-screens"))]
#[case::admin_screen_with_query("GET", "/wp-admin/?x=1", Expected::Model)]
#[case::admin_screen_post_list_with_query(
    "GET",
    "/wp-admin/edit.php?post_type=page",
    Expected::Model
)]
#[case::admin_screen_other_screen("GET", "/wp-admin/options.php", Expected::Model)]
#[case::admin_screen_index_php("GET", "/wp-admin/index.php", Expected::Model)]
#[case::admin_screen_post_request("POST", "/wp-admin/", Expected::Model)]
#[case::admin_screen_slash_after_php_file("GET", "/wp-admin/edit.php/", Expected::Model)]
#[case::admin_screen_php_file_with_extra_letter("GET", "/wp-admin/edit.phpx", Expected::Model)]
#[case::admin_screen_below_another_folder("GET", "/blog/wp-admin/edit.php", Expected::Model)]
// The reading that keeps `;x/` does not match, and a skip rule needs every reading to match.
#[case::admin_screen_semicolon_after_wp_admin("GET", "/wp-admin;x/", Expected::Model)]
// The reading that keeps `;x` does not match, and a skip rule needs every reading to match.
#[case::admin_screen_semicolon_after_php_file("GET", "/wp-admin/edit.php;x", Expected::Model)]
// wp-admin-post-edit: the post edit screen, by numeric id
#[case::post_edit_by_numeric_id(
    "GET",
    "/wp-admin/post.php?post=12&action=edit",
    Expected::Skip("wp-admin-post-edit")
)]
#[case::post_edit_with_notice_number(
    "GET",
    "/wp-admin/post.php?post=12&action=edit&message=6",
    Expected::Skip("wp-admin-post-edit")
)]
#[case::post_edit_head_request(
    "HEAD",
    "/wp-admin/post.php?post=12&action=edit",
    Expected::Skip("wp-admin-post-edit")
)]
#[case::post_edit_without_query("GET", "/wp-admin/post.php", Expected::Model)]
#[case::post_edit_trash_action("GET", "/wp-admin/post.php?post=12&action=trash", Expected::Model)]
#[case::post_edit_with_nonce(
    "GET",
    "/wp-admin/post.php?post=12&action=edit&_wpnonce=abc",
    Expected::Model
)]
#[case::post_edit_parameters_reversed(
    "GET",
    "/wp-admin/post.php?action=edit&post=12",
    Expected::Model
)]
#[case::post_edit_quote_in_id("GET", "/wp-admin/post.php?post=12%27&action=edit", Expected::Model)]
#[case::post_edit_letters_in_id("GET", "/wp-admin/post.php?post=abc&action=edit", Expected::Model)]
#[case::post_edit_notice_number_too_long(
    "GET",
    "/wp-admin/post.php?post=12&action=edit&message=1234",
    Expected::Model
)]
#[case::post_edit_post_request("POST", "/wp-admin/post.php?post=12&action=edit", Expected::Model)]
#[case::post_edit_extra_parameter_first(
    "GET",
    "/wp-admin/post.php?x=1&post=12&action=edit",
    Expected::Model
)]
#[case::post_edit_id_of_twenty_digits(
    "GET",
    "/wp-admin/post.php?post=12345678901234567890&action=edit",
    Expected::Skip("wp-admin-post-edit")
)]
#[case::post_edit_id_of_twenty_one_digits(
    "GET",
    "/wp-admin/post.php?post=123456789012345678901&action=edit",
    Expected::Model
)]
#[case::post_edit_notice_number_of_three_digits(
    "GET",
    "/wp-admin/post.php?post=12&action=edit&message=123",
    Expected::Skip("wp-admin-post-edit")
)]
// wp-admin-oembed-cache: the admin-ajax oembed refresh of a post, by numeric id
#[case::oembed_cache_by_numeric_id(
    "GET",
    "/wp-admin/admin-ajax.php?action=oembed-cache&post=12",
    Expected::Skip("wp-admin-oembed-cache")
)]
#[case::oembed_cache_head_request(
    "HEAD",
    "/wp-admin/admin-ajax.php?action=oembed-cache&post=12",
    Expected::Skip("wp-admin-oembed-cache")
)]
#[case::oembed_cache_other_action(
    "GET",
    "/wp-admin/admin-ajax.php?action=heartbeat",
    Expected::Model
)]
#[case::oembed_cache_other_action_with_a_post_id(
    "GET",
    "/wp-admin/admin-ajax.php?action=heartbeat&post=12",
    Expected::Model
)]
#[case::oembed_cache_without_post_id(
    "GET",
    "/wp-admin/admin-ajax.php?action=oembed-cache",
    Expected::Model
)]
#[case::oembed_cache_extra_parameter(
    "GET",
    "/wp-admin/admin-ajax.php?action=oembed-cache&post=12&x=1",
    Expected::Model
)]
#[case::oembed_cache_parameters_reversed(
    "GET",
    "/wp-admin/admin-ajax.php?post=12&action=oembed-cache",
    Expected::Model
)]
#[case::oembed_cache_quote_in_id(
    "GET",
    "/wp-admin/admin-ajax.php?action=oembed-cache&post=12%27",
    Expected::Model
)]
#[case::oembed_cache_post_request(
    "POST",
    "/wp-admin/admin-ajax.php?action=oembed-cache&post=12",
    Expected::Model
)]
#[case::oembed_cache_extra_parameter_first(
    "GET",
    "/wp-admin/admin-ajax.php?x=1&action=oembed-cache&post=12",
    Expected::Model
)]
#[case::oembed_cache_id_of_twenty_digits(
    "GET",
    "/wp-admin/admin-ajax.php?action=oembed-cache&post=12345678901234567890",
    Expected::Skip("wp-admin-oembed-cache")
)]
#[case::oembed_cache_id_of_twenty_one_digits(
    "GET",
    "/wp-admin/admin-ajax.php?action=oembed-cache&post=123456789012345678901",
    Expected::Model
)]
// wp-robots: robots.txt with no query
#[case::robots("GET", "/robots.txt", Expected::Skip("wp-robots"))]
#[case::robots_head("HEAD", "/robots.txt", Expected::Skip("wp-robots"))]
#[case::robots_with_query("GET", "/robots.txt?x=1", Expected::Model)]
#[case::robots_post("POST", "/robots.txt", Expected::Model)]
#[case::robots_trailing_slash("GET", "/robots.txt/", Expected::Model)]
// Reading 2 of `/robots.txt%3Bx` is `/robots.txt`, cut at the `;`. A rule that accepted any
// reading would skip this request; `wp-robots` needs every reading to match.
#[case::robots_with_an_encoded_semicolon("GET", "/robots.txt%3Bx", Expected::Model)]
fn each_rule_skips_its_requests_and_only_those(
    #[case] method: &str,
    #[case] target: &str,
    #[case] expected: Expected,
) -> TestResult {
    let config = config_with_rules(&shipped_rules()?)?;
    assert_decision(&config, "enforce.test", method, target, expected)
}

// ---------------------------------------------------------------------------
// Each block rule: its matching requests and its near misses, on the enforce site
// ---------------------------------------------------------------------------

#[rstest]
// wp-file-probes: WordPress's internal PHP files and folder indexes, and their near misses
#[case::file_probe_settings_php("GET", "/wp-settings.php", Expected::Block("wp-file-probes"))]
#[case::file_probe_load_php("GET", "/wp-load.php", Expected::Block("wp-file-probes"))]
#[case::file_probe_blog_header_php("GET", "/wp-blog-header.php", Expected::Block("wp-file-probes"))]
#[case::file_probe_content_folder("GET", "/wp-content/", Expected::Block("wp-file-probes"))]
#[case::file_probe_content_index_php(
    "GET",
    "/wp-content/index.php",
    Expected::Block("wp-file-probes")
)]
#[case::file_probe_plugins_folder("GET", "/wp-content/plugins/", Expected::Block("wp-file-probes"))]
#[case::file_probe_plugins_index_php(
    "GET",
    "/wp-content/plugins/index.php",
    Expected::Block("wp-file-probes")
)]
#[case::file_probe_themes_folder("GET", "/wp-content/themes/", Expected::Block("wp-file-probes"))]
#[case::file_probe_themes_index_php(
    "GET",
    "/wp-content/themes/index.php",
    Expected::Block("wp-file-probes")
)]
#[case::file_probe_includes_blocks_folder(
    "GET",
    "/wp-includes/blocks/",
    Expected::Block("wp-file-probes")
)]
#[case::file_probe_version_php(
    "GET",
    "/wp-includes/version.php",
    Expected::Block("wp-file-probes")
)]
// ms-files.php is the documented trade: an old multisite upload served through it is blocked.
#[case::file_probe_ms_files_php(
    "GET",
    "/wp-includes/ms-files.php",
    Expected::Block("wp-file-probes")
)]
#[case::file_probe_post_method("POST", "/wp-load.php", Expected::Block("wp-file-probes"))]
#[case::file_probe_with_query("GET", "/wp-settings.php?x=1", Expected::Block("wp-file-probes"))]
// Reading 2 of `/wp-settings.php;x` is `/wp-settings.php`, cut at the `;`.
#[case::file_probe_with_semicolon("GET", "/wp-settings.php;x", Expected::Block("wp-file-probes"))]
// `%2F` is read as a slash, so the path is the plugins folder index.
#[case::file_probe_encoded_slash(
    "GET",
    "/wp-content%2Fplugins%2F",
    Expected::Block("wp-file-probes")
)]
// A reading of the path drops the trailing slash, so the file is matched.
#[case::file_probe_trailing_slash("GET", "/wp-settings.php/", Expected::Block("wp-file-probes"))]
// `/x/../wp-load.php` is read as `/wp-load.php` before it is matched.
#[case::file_probe_dot_segment("GET", "/x/../wp-load.php", Expected::Block("wp-file-probes"))]
// The path still reads with one leading slash, so the file is matched.
#[case::file_probe_doubled_leading_slash(
    "GET",
    "//wp-settings.php",
    Expected::Block("wp-file-probes")
)]
#[case::file_probe_login_page_is_left_out("GET", "/wp-login.php", Expected::Model)]
#[case::file_probe_mail_php_is_left_out("GET", "/wp-mail.php", Expected::Model)]
#[case::file_probe_activate_php_is_left_out("GET", "/wp-activate.php", Expected::Model)]
#[case::file_probe_signup_php_is_left_out("GET", "/wp-signup.php", Expected::Model)]
#[case::file_probe_cron_php_is_not_listed("GET", "/wp-cron.php", Expected::Model)]
#[case::file_probe_xmlrpc_is_not_listed("GET", "/xmlrpc.php", Expected::Model)]
#[case::file_probe_content_folder_without_slash("GET", "/wp-content", Expected::Model)]
#[case::file_probe_uploads_folder("GET", "/wp-content/uploads/", Expected::Model)]
#[case::file_probe_plugin_folder("GET", "/wp-content/plugins/akismet/", Expected::Model)]
#[case::file_probe_plugin_file("GET", "/wp-content/plugins/akismet/akismet.php", Expected::Model)]
#[case::file_probe_theme_file("GET", "/wp-content/themes/example/functions.php", Expected::Model)]
#[case::file_probe_includes_folder("GET", "/wp-includes/", Expected::Model)]
#[case::file_probe_php_in_a_nested_folder(
    "GET",
    "/wp-includes/js/tinymce/wp-tinymce.php",
    Expected::Model
)]
#[case::file_probe_blocks_subfolder("GET", "/wp-includes/blocks/paragraph/", Expected::Model)]
#[case::file_probe_includes_php_with_extra_letter(
    "GET",
    "/wp-includes/version.phpx",
    Expected::Model
)]
#[case::file_probe_uppercase_path("GET", "/WP-SETTINGS.PHP", Expected::Model)]
#[case::file_probe_in_a_subfolder("GET", "/blog/wp-settings.php", Expected::Model)]
#[case::file_probe_settings_with_extra_letter("GET", "/wp-settings.phpx", Expected::Model)]
// wp-nonnumeric-id: WordPress's numeric query parameters with a non-numeric value, and their near misses
#[case::id_quote_in_value("GET", "/?p=1%27", Expected::Block("wp-nonnumeric-id"))]
#[case::id_closing_paren_after_number("GET", "/?p=123)", Expected::Block("wp-nonnumeric-id"))]
#[case::id_hyphen_after_number("GET", "/?page_id=2-1", Expected::Block("wp-nonnumeric-id"))]
#[case::id_space_after_number("GET", "/?paged=2%20", Expected::Block("wp-nonnumeric-id"))]
#[case::id_letters_for_attachment(
    "GET",
    "/?attachment_id=abc",
    Expected::Block("wp-nonnumeric-id")
)]
#[case::id_month_with_hyphen("GET", "/?m=2026-10", Expected::Block("wp-nonnumeric-id"))]
#[case::id_letter_in_monthnum("GET", "/?year=2026&monthnum=x", Expected::Block("wp-nonnumeric-id"))]
#[case::id_letter_in_year("GET", "/?year=20x6", Expected::Block("wp-nonnumeric-id"))]
#[case::id_comma_in_day("GET", "/?day=1,2", Expected::Block("wp-nonnumeric-id"))]
#[case::id_week_with_letter("GET", "/?w=5a", Expected::Block("wp-nonnumeric-id"))]
#[case::id_index_php_path("GET", "/index.php?p=1%27", Expected::Block("wp-nonnumeric-id"))]
#[case::id_post_method("POST", "/?p=1%27", Expected::Block("wp-nonnumeric-id"))]
#[case::id_head_request("HEAD", "/?p=x", Expected::Block("wp-nonnumeric-id"))]
#[case::id_after_another_parameter("GET", "/?foo=bar&p=1%27", Expected::Block("wp-nonnumeric-id"))]
// `%2527` is decoded twice, first to `%27` and then to a quote.
#[case::id_percent_encoded_twice("GET", "/?p=1%2527", Expected::Block("wp-nonnumeric-id"))]
// `+` is read as a space, so the value ends in a non-digit.
#[case::id_plus_in_value("GET", "/?p=1+", Expected::Block("wp-nonnumeric-id"))]
// The documented trade: a site that uses one of the names for its own values is blocked.
#[case::id_word_as_value("GET", "/?p=about", Expected::Block("wp-nonnumeric-id"))]
#[case::id_plain_number_is_left_alone("GET", "/?p=123", Expected::Model)]
#[case::id_empty_value_is_left_alone("GET", "/?p=", Expected::Model)]
#[case::id_two_numbers_are_left_alone("GET", "/?p=1&paged=2", Expected::Model)]
// cat and author accept lists and negative numbers, so the rule leaves them out.
#[case::id_cat_list_is_left_alone("GET", "/?cat=1,2", Expected::Model)]
#[case::id_negative_author_is_left_alone("GET", "/?author=-3", Expected::Model)]
#[case::id_search_parameter_is_not_listed("GET", "/?s=hello", Expected::Model)]
#[case::id_pp_is_not_p("GET", "/?pp=x", Expected::Model)]
#[case::id_top_is_not_p("GET", "/?top=x", Expected::Model)]
// Only the exact spelling of a name is matched. PHP also reads these two as `p` and `page_id`.
#[case::id_space_before_the_name("GET", "/?%20p=1%27", Expected::Model)]
#[case::id_dot_in_the_name("GET", "/?page.id=2%27", Expected::Model)]
// The query is decoded before it is matched, so an encoded `&` ends the value at the number.
#[case::id_encoded_separator_after_number("GET", "/?p=1%26x", Expected::Model)]
#[case::id_other_path_is_left_alone("GET", "/page/2?p=x", Expected::Model)]
#[case::id_admin_path_is_left_alone("GET", "/wp-admin/edit.php?paged=x", Expected::Model)]
#[case::id_put_method_is_left_alone("PUT", "/?p=x", Expected::Model)]
fn each_block_rule_blocks_its_requests_and_only_those(
    #[case] method: &str,
    #[case] target: &str,
    #[case] expected: Expected,
) -> TestResult {
    let config = config_with_files(&[(BLOCK_FILE, &shipped_block_rules()?)])?;
    assert_decision(&config, "enforce.test", method, target, expected)
}

// ---------------------------------------------------------------------------
// Both files together: the skip file first, then the block file
// ---------------------------------------------------------------------------

#[rstest]
#[case::front_page_is_skipped("GET", "/", Expected::Skip("wp-public-pages"))]
#[case::numeric_id_is_skipped("GET", "/?p=7", Expected::Skip("wp-public-pages"))]
#[case::quote_in_id_is_blocked("GET", "/?p=7%27", Expected::Block("wp-nonnumeric-id"))]
#[case::quote_in_id_of_preview_is_blocked(
    "GET",
    "/?p=12%27&preview=true",
    Expected::Block("wp-nonnumeric-id")
)]
#[case::preview_is_skipped("GET", "/?p=12&preview=true", Expected::Skip("wp-post-preview"))]
#[case::admin_screen_is_skipped("GET", "/wp-admin/", Expected::Skip("wp-admin-screens"))]
#[case::file_probe_is_blocked("GET", "/wp-settings.php", Expected::Block("wp-file-probes"))]
#[case::login_page_is_skipped("GET", "/wp-login.php", Expected::Skip("wp-login-page"))]
// cat accepts a list, so the block file leaves it to the model.
#[case::cat_list_is_left_to_the_model("GET", "/?cat=1,2", Expected::Model)]
fn the_two_files_decide_together(
    #[case] method: &str,
    #[case] target: &str,
    #[case] expected: Expected,
) -> TestResult {
    let config = config_with_files(&[
        (SKIP_FILE, &shipped_rules()?),
        (BLOCK_FILE, &shipped_block_rules()?),
    ])?;
    assert_decision(&config, "enforce.test", method, target, expected)
}

// ---------------------------------------------------------------------------
// Where the rules apply
// ---------------------------------------------------------------------------

#[test]
fn the_rules_apply_to_every_site_that_includes_the_file() -> TestResult {
    let config = config_with_rules(&shipped_rules()?)?;
    assert_decision(
        &config,
        "shadow.test",
        "GET",
        "/robots.txt",
        Expected::Skip("wp-robots"),
    )?;
    assert_decision(
        &config,
        "shadow.test",
        "GET",
        "/wp-login.php",
        Expected::Skip("wp-login-page"),
    )
}

/// The shipped rules with `from` replaced by `to`. `from` must occur in the file.
fn shipped_with_edit(from: &str, to: &str) -> Result<String, BoxError> {
    let shipped = shipped_rules()?;
    assert!(
        shipped.contains(from),
        "the shipped file no longer contains {from:?}"
    );
    Ok(shipped.replacen(from, to, 1))
}

/// A configuration whose `wp-robots` rule has a `site enforce.test;` line.
fn robots_limited_to_the_enforce_site() -> Result<Config, BoxError> {
    config_with_rules(&shipped_with_edit(
        "rule wp-robots {\n",
        "rule wp-robots {\n    site enforce.test;\n",
    )?)
}

#[test]
fn a_site_line_makes_its_rule_apply_to_the_named_site() -> TestResult {
    let config = robots_limited_to_the_enforce_site()?;
    assert_decision(
        &config,
        "enforce.test",
        "GET",
        "/robots.txt",
        Expected::Skip("wp-robots"),
    )
}

#[test]
fn a_site_line_keeps_its_rule_from_applying_to_another_site() -> TestResult {
    let config = robots_limited_to_the_enforce_site()?;
    assert_decision(
        &config,
        "shadow.test",
        "GET",
        "/robots.txt",
        Expected::Model,
    )
}

#[test]
fn a_site_line_leaves_the_other_rules_on_every_site() -> TestResult {
    let config = robots_limited_to_the_enforce_site()?;
    assert_decision(
        &config,
        "shadow.test",
        "GET",
        "/wp-login.php",
        Expected::Skip("wp-login-page"),
    )
}

#[test]
fn a_query_line_narrows_the_login_skip_to_the_queries_it_names() -> TestResult {
    // The login rule with a query condition: only a query that matches `^$` is still skipped.
    let config = config_with_rules(&shipped_with_edit(
        "    path = /wp-login.php;\n",
        "    path = /wp-login.php;\n    query ~ \"^$\";\n",
    )?)?;
    assert_decision(
        &config,
        "enforce.test",
        "GET",
        "/wp-login.php",
        Expected::Skip("wp-login-page"),
    )?;
    assert_decision(
        &config,
        "enforce.test",
        "GET",
        "/wp-login.php?foo=bar",
        Expected::Model,
    )
}

#[test]
fn a_skip_rule_does_not_look_at_the_headers_or_the_body() -> TestResult {
    let config = config_with_rules(&shipped_rules()?)?;
    let raw = b"GET /robots.txt HTTP/1.1\r\nHost: enforce.test\r\nCookie: session=abc\r\nX-Note: anything\r\nContent-Length: 4\r\n\r\nx=1y";
    let check = check_request_with(&config, raw, CLIENT)?;
    assert_eq!(check.outcome, Outcome::Forwarded);
    assert_eq!(check.reason, Some("skip_rule"));
    assert_eq!(check.rule_id.as_deref(), Some("wp-robots"));
    Ok(())
}

#[test]
fn a_built_in_block_rule_still_reads_the_headers_of_a_skipped_request() -> TestResult {
    let config = config_with_rules(&shipped_rules()?)?;
    let raw = b"GET /robots.txt HTTP/1.1\r\nHost: enforce.test\r\nUser-Agent: sqlmap/1.8\r\n\r\n";
    let check = check_request_with(&config, raw, CLIENT)?;
    assert_eq!(check.outcome, Outcome::Blocked(403));
    assert_eq!(check.reason, Some("rule"));
    assert_eq!(check.rule_id.as_deref(), Some("vh-scanner-001"));
    Ok(())
}

#[test]
fn a_block_rule_of_the_site_wins_over_a_wordpress_skip_whatever_its_position() -> TestResult {
    // The site's own block rule comes after the skip rule in the file.
    let rules = format!(
        "{}\nrule local-login-block {{\n    description \"login page closed to this site\";\n    action block;\n    path = /wp-login.php;\n}}\n",
        shipped_rules()?
    );
    let config = config_with_rules(&rules)?;
    assert_decision(
        &config,
        "enforce.test",
        "GET",
        "/wp-login.php",
        Expected::Block("local-login-block"),
    )
}

/// The ids of the rules in a rule file, in the order the file defines them.
fn rule_ids(text: &str) -> Vec<&str> {
    text.lines()
        .filter_map(|line| line.strip_prefix("rule ")?.strip_suffix(" {"))
        .collect()
}

#[test]
fn the_skip_file_defines_its_rules_in_order() -> TestResult {
    let shipped = shipped_rules()?;
    assert_eq!(
        rule_ids(&shipped),
        [
            "wp-public-pages",
            "wp-post-preview",
            "wp-login-page",
            "wp-admin-assets",
            "wp-admin-screens",
            "wp-admin-post-edit",
            "wp-admin-oembed-cache",
            "wp-robots"
        ]
    );
    Ok(())
}

#[test]
fn the_block_file_defines_its_rules_in_order() -> TestResult {
    let shipped = shipped_block_rules()?;
    assert_eq!(rule_ids(&shipped), ["wp-file-probes", "wp-nonnumeric-id"]);
    Ok(())
}

#[rstest]
#[case::skip_file(SKIP_FILE, "skip")]
#[case::block_file(BLOCK_FILE, "block")]
fn every_rule_of_a_file_has_the_action_of_the_file(
    #[case] name: &str,
    #[case] action: &str,
) -> TestResult {
    let text = shipped_file(name)?;
    let action_line = format!("    action {action};");
    let own = text.lines().filter(|line| *line == action_line).count();
    assert_eq!(
        own,
        rule_ids(&text).len(),
        "{name}: the number of lines with `{action_line}` differs from the number of rules"
    );
    let other: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("    action ") && *line != action_line)
        .collect();
    assert!(
        other.is_empty(),
        "{name}: lines name another action than {action:?}: {other:?}"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// The running proxy
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_skipped_request_is_forwarded_without_a_decision_backend_call() -> TestResult {
    let stub = StubDecider::start().await?;
    let upstream = Upstream::start().await?;
    let dir = fresh_dir()?;
    let conf = write_router(
        &dir,
        &[(SKIP_FILE, &shipped_rules()?)],
        &upstream.url(),
        &stub.decide_url(),
    )?;
    let proxy = start_proxy_config(Config::load(&conf)?).await?;

    let before = stub.calls();
    let reply = send(
        &proxy.base(),
        Method::GET,
        "/robots.txt",
        "enforce.test",
        &[],
        Bytes::new(),
    )
    .await?;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    assert_eq!(stub.calls(), before, "the skip rule called the backend");

    // A request that no rule matches is still decided by the backend.
    let _ = send(
        &proxy.base(),
        Method::GET,
        "/?p=1&utm_source=mail",
        "enforce.test",
        &[],
        Bytes::new(),
    )
    .await?;
    assert_eq!(
        stub.calls(),
        before + 1,
        "the unmatched request skipped the backend"
    );

    proxy.stop().await?;
    Ok(())
}

#[tokio::test]
async fn a_skipped_request_with_a_cookie_and_a_body_does_not_call_the_backend() -> TestResult {
    let stub = StubDecider::start().await?;
    let upstream = Upstream::start().await?;
    let dir = fresh_dir()?;
    let conf = write_router(
        &dir,
        &[(SKIP_FILE, &shipped_rules()?)],
        &upstream.url(),
        &stub.decide_url(),
    )?;
    let proxy = start_proxy_config(Config::load(&conf)?).await?;

    let before = stub.calls();
    let reply = send(
        &proxy.base(),
        Method::GET,
        "/robots.txt",
        "enforce.test",
        &[("cookie", "session=abc")],
        Bytes::from_static(b"x=1y"),
    )
    .await?;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    assert_eq!(
        stub.calls(),
        before,
        "the skipped request reached the backend"
    );

    proxy.stop().await?;
    Ok(())
}

#[tokio::test]
async fn a_block_rule_refuses_a_request_that_a_skip_rule_also_matches_without_calling_the_backend()
-> TestResult {
    let stub = StubDecider::start().await?;
    let upstream = Upstream::start().await?;
    let dir = fresh_dir()?;
    let conf = write_router(
        &dir,
        &[(SKIP_FILE, &shipped_rules()?)],
        &upstream.url(),
        &stub.decide_url(),
    )?;
    let proxy = start_proxy_config(Config::load(&conf)?).await?;

    let before = stub.calls();
    let reply = send(
        &proxy.base(),
        Method::GET,
        "/wp-login.php?redirect_to=javascript:alert(1)",
        "enforce.test",
        &[],
        Bytes::new(),
    )
    .await?;
    assert_eq!(reply.status, StatusCode::FORBIDDEN, "{}", reply.text());
    assert_eq!(
        stub.calls(),
        before,
        "the block rule let the request reach the backend"
    );

    proxy.stop().await?;
    Ok(())
}

#[tokio::test]
async fn a_request_the_block_file_matches_is_refused_without_a_decision_backend_call() -> TestResult
{
    let stub = StubDecider::start().await?;
    let upstream = Upstream::start().await?;
    let dir = fresh_dir()?;
    let conf = write_router(
        &dir,
        &[
            (SKIP_FILE, &shipped_rules()?),
            (BLOCK_FILE, &shipped_block_rules()?),
        ],
        &upstream.url(),
        &stub.decide_url(),
    )?;
    let proxy = start_proxy_config(Config::load(&conf)?).await?;

    let before = stub.calls();
    let reply = send(
        &proxy.base(),
        Method::GET,
        "/wp-settings.php",
        "enforce.test",
        &[],
        Bytes::new(),
    )
    .await?;
    assert_eq!(reply.status, StatusCode::FORBIDDEN, "{}", reply.text());
    assert_eq!(
        stub.calls(),
        before,
        "the block rule let the request reach the backend"
    );

    proxy.stop().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// The files in an example configuration, through the command line
// ---------------------------------------------------------------------------

#[rstest]
#[case::the_skip_file(
    &[SKIP_FILE],
    "include rules.d/wordpress.conf;",
    &["rule wp-robots {"]
)]
#[case::both_files(
    &[SKIP_FILE, BLOCK_FILE],
    "include rules.d/*.conf;",
    &["rule wp-robots {", "rule wp-file-probes {"]
)]
fn the_example_configuration_with_the_wordpress_files_passes_the_test(
    #[case] files: &[&str],
    #[case] include: &str,
    #[case] shown: &[&str],
) -> TestResult {
    let dir = fresh_dir()?;
    for name in files {
        std::fs::write(dir.join("rules.d").join(name), shipped_file(name)?)?;
    }
    let example = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/vigilant-heron.conf"),
    )?;
    let included = example.replacen("# include rules.d/*.conf;", include, 1);
    assert_ne!(
        included, example,
        "the example configuration has no commented include line to uncomment"
    );
    let conf = dir.join("vigilant-heron.conf");
    std::fs::write(&conf, included)?;

    let run = |args: &[&str]| -> std::io::Result<Output> {
        Command::new(BIN)
            .args(args)
            .arg(&conf)
            .env("TYPESAFE_API_KEY", "test-token")
            .env_remove("VIGILANT_HERON_CONFIG")
            .output()
    };

    let test = run(&["-t", "-c"])?;
    assert_eq!(test.status.code(), Some(0), "{}", stdout_and_stderr(&test));

    let dump = run(&["-T", "-c"])?;
    assert_eq!(dump.status.code(), Some(0), "{}", stdout_and_stderr(&dump));
    let printed = String::from_utf8_lossy(&dump.stdout);
    for rule in shown {
        assert!(
            printed.contains(rule),
            "the dump does not show the included WordPress rules, {rule:?} is missing: {}",
            stdout_and_stderr(&dump)
        );
    }
    Ok(())
}
