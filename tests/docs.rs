//! Keeps the documentation under `docs/` in step with the parser and the built-in rules.
//!
//! The directive names come from the parser's own lists, so a directive that the
//! parser accepts but the reference does not describe fails this test.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::net::Ipv4Addr;
use std::path::PathBuf;

use vigilant_heron::Config;
use vigilant_heron::directives::{
    DECISION_DIRECTIVES, SITE_DIRECTIVES, STARTUP_ONLY_DIRECTIVES, TOP_LEVEL_DIRECTIVES,
};

type TestResult = Result<(), Box<dyn Error>>;

fn read(relative: &str) -> Result<String, Box<dyn Error>> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(relative);
    Ok(std::fs::read_to_string(path)?)
}

/// Returns the text of the section titled `title` at heading `level` (`2` for `##`), up to the
/// next heading of the same or a higher level. Lines inside fenced code blocks are not headings,
/// so a `# comment` in a configuration example does not end the section.
fn section<'a>(doc: &'a str, level: usize, title: &str) -> Option<&'a str> {
    let heading = format!("\n{} {title}\n", "#".repeat(level));
    let start = doc.find(&heading)? + heading.len();
    let body = doc.get(start..)?;
    let mut in_fence = false;
    let mut offset: usize = 0;
    for line in body.split_inclusive('\n') {
        if line.starts_with("```") {
            in_fence = !in_fence;
        } else if !in_fence {
            let hashes = line.bytes().take_while(|&b| b == b'#').count();
            if (1..=level).contains(&hashes) && line.as_bytes().get(hashes) == Some(&b' ') {
                return body.get(..offset.saturating_sub(1));
            }
        }
        offset += line.len();
    }
    Some(body)
}

#[test]
fn a_section_ends_at_a_heading_of_the_same_or_a_higher_level() {
    let doc = "\n### Wanted\nbody\n#### Deeper\nkept\n## Next\nafter\n";
    assert_eq!(section(doc, 3, "Wanted"), Some("body\n#### Deeper\nkept"));
}

#[test]
fn a_hash_line_inside_a_code_block_does_not_end_a_section() {
    let doc = "\n## Unit\n```ini\n# a comment\n[Unit]\n```\nafter\n## Next\nx\n";
    assert_eq!(
        section(doc, 2, "Unit"),
        Some("```ini\n# a comment\n[Unit]\n```\nafter")
    );
}

/// Returns the first `nginx` code block in the `###` section titled `title` whose text starts
/// with `starts_with`.
fn nginx_block_in_section<'a>(doc: &'a str, title: &str, starts_with: &str) -> Option<&'a str> {
    let body = section(doc, 3, title)?;
    let block_start = body.find(&format!("```nginx\n{starts_with}"))? + "```nginx\n".len();
    let block = body.get(block_start..)?;
    block.get(..block.find("\n```")?)
}

/// Returns the first word after `marker` in `text`, without the `;` that ends a directive.
fn word_after<'a>(text: &'a str, marker: &str) -> Option<&'a str> {
    let rest = text.split_once(marker)?.1;
    rest.split(|c: char| c.is_whitespace() || c == ';').next()
}

#[test]
fn the_wordpress_router_example_loads_with_the_values_it_documents() -> TestResult {
    const TITLE: &str = "WordPress behind nginx";
    const MISSING: &str =
        "docs/install.md has no matching example in the \"WordPress behind nginx\" section";
    let doc = read("docs/install.md")?;
    let router = nginx_block_in_section(&doc, TITLE, "listen 127.0.0.1:8090;").ok_or(MISSING)?;
    let outer_upstream =
        nginx_block_in_section(&doc, TITLE, "upstream php_router {").ok_or(MISSING)?;
    let inner_server =
        nginx_block_in_section(&doc, TITLE, "server {\n    listen 127.0.0.1:").ok_or(MISSING)?;

    // The token comes from the environment at run time; the test supplies a fixed value.
    let config = Config::parse_str_with_lookup(router, "docs/install.md", |_| {
        Some("docs-test-token".to_owned())
    })?;

    // The router listens where the outer upstream sends, and forwards to the inner server.
    let first_upstream_server = word_after(outer_upstream, "server ").ok_or(MISSING)?;
    let inner_listen = word_after(inner_server, "listen ").ok_or(MISSING)?;
    assert_eq!(config.listen, first_upstream_server);
    let site = config.sites.first().ok_or("the example has no site")?;
    assert_eq!(
        site.upstream
            .authority()
            .map(ToString::to_string)
            .as_deref(),
        Some(inner_listen)
    );

    // X-Real-IP is believed from 127.0.0.1 alone, not from the whole 127/8 network.
    assert_eq!(config.realip.header.as_str(), "x-real-ip");
    assert!(!config.realip.recursive, "real_ip_recursive is off");
    assert_eq!(config.realip.trusted.len(), 1);
    let trusted = config.realip.trusted.first().ok_or("no trusted network")?;
    assert!(trusted.contains(Ipv4Addr::LOCALHOST.into()));
    assert!(!trusted.contains(Ipv4Addr::new(127, 0, 0, 2).into()));

    assert_eq!(site.timeouts.max_body_bytes, Some(64 * 1024 * 1024));
    // Every request that reaches the router runs PHP, so the static skip is off.
    assert_eq!(site.static_extensions, Vec::<String>::new());
    Ok(())
}

fn missing_directives<'a>(section_text: &str, names: &[&'a str]) -> Vec<&'a str> {
    names
        .iter()
        .copied()
        .filter(|name| !section_text.contains(&format!("`{name}`")))
        .collect()
}

#[test]
fn every_directive_the_parser_accepts_is_documented() -> TestResult {
    let doc = read("docs/configuration.md")?;
    let cases = [
        ("Top level", TOP_LEVEL_DIRECTIVES),
        ("Decision block", DECISION_DIRECTIVES),
        ("Site block", SITE_DIRECTIVES),
    ];
    for (title, names) in cases {
        let text = section(&doc, 2, title)
            .ok_or_else(|| format!("docs/configuration.md has no \"## {title}\" section"))?;
        let missing = missing_directives(text, names);
        assert!(
            missing.is_empty(),
            "directives accepted by the parser but not documented under \"{title}\" in docs/configuration.md: {missing:?}"
        );
    }
    Ok(())
}

#[test]
fn the_wordpress_section_names_every_rule_and_the_include_line_of_each_file() -> TestResult {
    let doc = read("docs/rules.md")?;
    let text = section(&doc, 2, "WordPress rules")
        .ok_or("docs/rules.md has no \"## WordPress rules\" section")?;
    for file in ["wordpress.conf", "wordpress-block.conf"] {
        let shipped = read(&format!("examples/rules.d/{file}"))?;
        let ids: Vec<&str> = shipped
            .lines()
            .filter_map(|line| line.strip_prefix("rule ")?.strip_suffix(" {"))
            .collect();
        assert!(!ids.is_empty(), "no rules found in examples/rules.d/{file}");
        let missing: Vec<&&str> = ids
            .iter()
            .filter(|id| !text.contains(&format!("`{id}`")))
            .collect();
        assert!(
            missing.is_empty(),
            "rules in examples/rules.d/{file} missing from the WordPress section: {missing:?}"
        );
        assert!(
            text.contains(&format!("include rules.d/{file};")),
            "the WordPress section does not show the include line of examples/rules.d/{file}"
        );
    }
    Ok(())
}

#[test]
fn builtin_rule_table_lists_exactly_the_built_in_rules() -> TestResult {
    let conf_ids: BTreeSet<String> = read("src/rules/builtin.conf")?
        .lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("rule ")?;
            Some(rest.split_whitespace().next()?.to_owned())
        })
        .collect();
    assert!(
        !conf_ids.is_empty(),
        "no rules found in src/rules/builtin.conf"
    );

    let doc_rows: Vec<String> = read("docs/builtin-rules.md")?
        .lines()
        .filter_map(|line| {
            let cell = line.strip_prefix("| `")?;
            let id = cell.split('`').next()?;
            id.starts_with("vh-").then(|| id.to_owned())
        })
        .collect();
    let doc_ids: BTreeSet<String> = doc_rows.iter().cloned().collect();
    assert_eq!(
        doc_rows.len(),
        doc_ids.len(),
        "docs/builtin-rules.md lists a rule id more than once"
    );

    let missing: Vec<&String> = conf_ids.difference(&doc_ids).collect();
    let unknown: Vec<&String> = doc_ids.difference(&conf_ids).collect();
    assert!(
        missing.is_empty(),
        "built-in rules missing from docs/builtin-rules.md: {missing:?}"
    );
    assert!(
        unknown.is_empty(),
        "docs/builtin-rules.md lists ids that src/rules/builtin.conf does not define: {unknown:?}"
    );
    Ok(())
}

/// The backticked names in a paragraph of `docs/cli.md` that starts at `start` and ends
/// before `end`.
fn names_between(doc: &str, start: &str, end: &str) -> Result<BTreeSet<String>, Box<dyn Error>> {
    let from = doc
        .find(start)
        .ok_or_else(|| format!("docs/cli.md has no paragraph starting with {start:?}"))?;
    let rest = doc.get(from..).ok_or("bad offset")?;
    let to = rest
        .find(end)
        .ok_or_else(|| format!("docs/cli.md has no paragraph ending with {end:?}"))?;
    let paragraph = rest.get(..to).ok_or("bad offset")?;
    Ok(paragraph
        .split('`')
        .skip(1)
        .step_by(2)
        .filter(|name| !name.contains(' ') && !name.contains('/'))
        .map(str::to_owned)
        .collect())
}

#[test]
fn the_startup_only_list_in_the_command_line_docs_matches_the_code() -> TestResult {
    let doc = read("docs/cli.md")?;
    let documented = names_between(&doc, "Those are", "A reload that changes one of them")?;
    let code: BTreeSet<String> = STARTUP_ONLY_DIRECTIVES
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    assert_eq!(
        documented, code,
        "docs/cli.md and STARTUP_ONLY_DIRECTIVES differ"
    );
    Ok(())
}

#[test]
fn builtin_rule_default_column_matches_the_default_off_directives() -> TestResult {
    // The ids whose rule block in builtin.conf says `default off;`.
    let mut off_in_conf = BTreeSet::new();
    let mut current: Option<String> = None;
    for line in read("src/rules/builtin.conf")?.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("rule ") {
            current = rest.split_whitespace().next().map(str::to_owned);
        } else if trimmed == "default off;"
            && let Some(id) = &current
        {
            off_in_conf.insert(id.clone());
        }
    }
    assert!(
        !off_in_conf.is_empty(),
        "no rule in builtin.conf is off by default"
    );

    // The Default column is the third cell; ids and categories contain no `|`.
    let mut table: BTreeMap<String, String> = BTreeMap::new();
    for line in read("docs/builtin-rules.md")?.lines() {
        let mut cells = line.split('|');
        let (Some(_), Some(id_cell), Some(_category), Some(default_cell)) =
            (cells.next(), cells.next(), cells.next(), cells.next())
        else {
            continue;
        };
        let Some(id) = id_cell
            .trim()
            .strip_prefix('`')
            .and_then(|rest| rest.strip_suffix('`'))
        else {
            continue;
        };
        if id.starts_with("vh-") {
            table.insert(id.to_owned(), default_cell.trim().to_owned());
        }
    }

    for (id, default) in &table {
        let expected = if off_in_conf.contains(id) {
            "off"
        } else {
            "on"
        };
        assert_eq!(
            default, expected,
            "docs/builtin-rules.md gives {id} the default \"{default}\", builtin.conf says \"{expected}\""
        );
    }
    let missing: Vec<&String> = off_in_conf
        .iter()
        .filter(|id| !table.contains_key(*id))
        .collect();
    assert!(missing.is_empty(), "no Default cell for {missing:?}");
    Ok(())
}

#[test]
fn the_systemd_unit_in_the_install_guide_is_the_packaged_file() -> TestResult {
    let doc = read("docs/install.md")?;
    let body = section(&doc, 2, "Run as a service with systemd")
        .ok_or("docs/install.md has no \"## Run as a service with systemd\" section")?;
    let block = body
        .split("```ini\n")
        .nth(1)
        .and_then(|rest| rest.split("```").next())
        .ok_or("docs/install.md has no ini block in the systemd section")?;
    assert_eq!(
        block,
        read("packaging/systemd/vigilant-heron.service")?,
        "the unit in docs/install.md differs from packaging/systemd/vigilant-heron.service"
    );
    Ok(())
}

#[test]
fn the_block_query_example_in_the_logging_docs_loads() -> TestResult {
    let doc = read("docs/logging.md")?;
    let format = doc
        .lines()
        .find(|line| line.starts_with("log_format blocked "))
        .ok_or("docs/logging.md has no log_format blocked example")?;
    let text = format!(
        "listen 127.0.0.1:0;\n{format}\naccess_log stdout blocked;\n\
         decision {{ backend http; url \"http://127.0.0.1:9/decide\"; }}\n\
         site example.com {{ upstream \"http://127.0.0.1:9\"; }}\n"
    );
    vigilant_heron::Config::parse_str(&text, "docs/logging.md")?;
    Ok(())
}

/// The rollout skill's folder and its file, relative to the repository root.
const ROLLOUT_SKILL_DIR: &str = "skills/vigilant-heron-rollout";
const ROLLOUT_SKILL: &str = "skills/vigilant-heron-rollout/SKILL.md";

/// The GitHub anchor of a heading: lowercase, punctuation dropped, each space a hyphen.
fn github_slug(heading: &str) -> String {
    let mut slug = String::new();
    for c in heading.chars() {
        if c == ' ' {
            slug.push('-');
        } else if c.is_alphanumeric() || c == '-' || c == '_' {
            slug.extend(c.to_lowercase());
        }
    }
    slug
}

/// The text of every heading in `doc` outside fenced code blocks, without its `#` marks.
fn heading_texts(doc: &str) -> Vec<&str> {
    let mut in_fence = false;
    let mut headings = Vec::new();
    for line in doc.lines() {
        if line.starts_with("```") {
            in_fence = !in_fence;
        } else if !in_fence {
            let hashes = line.bytes().take_while(|&b| b == b'#').count();
            if (1..=6).contains(&hashes) && line.as_bytes().get(hashes) == Some(&b' ') {
                headings.push(line.get(hashes + 1..).unwrap_or("").trim());
            }
        }
    }
    headings
}

/// The targets of the Markdown links in `doc` that are not web or mail addresses.
fn relative_link_targets(doc: &str) -> Vec<&str> {
    doc.split("](")
        .skip(1)
        .filter_map(|rest| rest.split(')').next())
        .filter(|target| !target.starts_with("http") && !target.starts_with("mailto:"))
        .collect()
}

/// The repository path of a link target in the rollout skill. A target without a path, which
/// is only an anchor, names the skill itself.
fn skill_link_path(target: &str) -> String {
    let path = target.split('#').next().unwrap_or("");
    if path.is_empty() {
        ROLLOUT_SKILL.to_owned()
    } else {
        format!("{ROLLOUT_SKILL_DIR}/{path}")
    }
}

/// The command-line flags named in `text`: words that start with `-` or `--`, then a letter.
/// A bare `-` (standard input) is not a flag, and `=` ends a flag's name.
fn flags_in(text: &str) -> BTreeSet<String> {
    text.split(|c: char| c.is_whitespace() || "|`'\"()[]<>,;:.".contains(c))
        .filter_map(|word| {
            let word = word.split('=').next()?;
            let name = word.strip_prefix("--").or_else(|| word.strip_prefix('-'))?;
            let starts_with_letter = name.chars().next()?.is_ascii_alphabetic();
            let well_formed = name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
            (starts_with_letter && well_formed).then(|| word.to_owned())
        })
        .collect()
}

/// Splits the rollout skill into the lines of its front matter and the rest of the file.
fn split_front_matter(skill: &str) -> Result<(&str, &str), Box<dyn Error>> {
    let rest = skill
        .strip_prefix("---\n")
        .ok_or("the rollout skill does not start with a front matter block")?;
    let (front, body) = rest
        .split_once("\n---\n")
        .ok_or("the rollout skill's front matter has no closing ---")?;
    Ok((front, body))
}

#[test]
fn the_rollout_skill_front_matter_names_the_skill() -> TestResult {
    let skill = read(ROLLOUT_SKILL)?;
    let (front, _) = split_front_matter(&skill)?;
    assert!(
        front
            .lines()
            .any(|line| line == "name: vigilant-heron-rollout"),
        "the front matter does not name the skill vigilant-heron-rollout"
    );
    assert!(
        front.lines().any(|line| line.starts_with("description:")),
        "the front matter has no description"
    );
    Ok(())
}

#[test]
fn the_rollout_skill_body_stays_within_the_word_budget() -> TestResult {
    let skill = read(ROLLOUT_SKILL)?;
    let (_, body) = split_front_matter(&skill)?;
    let words = body.split_whitespace().count();
    assert!(
        words <= 1500,
        "the rollout skill body has {words} words, over the 1,500 budget"
    );
    Ok(())
}

#[test]
fn every_relative_link_in_the_rollout_skill_points_at_an_existing_file() -> TestResult {
    let skill = read(ROLLOUT_SKILL)?;
    let targets = relative_link_targets(&skill);
    assert!(
        !targets.is_empty(),
        "the rollout skill has no relative links"
    );
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let missing: Vec<&str> = targets
        .iter()
        .copied()
        .filter(|target| !root.join(skill_link_path(target)).exists())
        .collect();
    assert!(
        missing.is_empty(),
        "relative links in the rollout skill that point at no file: {missing:?}"
    );
    Ok(())
}

#[test]
fn every_anchor_in_the_rollout_skill_names_a_heading_of_its_target() -> TestResult {
    let skill = read(ROLLOUT_SKILL)?;
    let mut checked = 0;
    let mut unknown = Vec::new();
    for target in relative_link_targets(&skill) {
        let Some((_, anchor)) = target.split_once('#') else {
            continue;
        };
        let doc = read(&skill_link_path(target))?;
        checked += 1;
        let slugs: BTreeSet<String> = heading_texts(&doc).into_iter().map(github_slug).collect();
        if !slugs.contains(anchor) {
            unknown.push(target.to_owned());
        }
    }
    assert!(checked > 0, "the rollout skill has no anchored links");
    assert!(
        unknown.is_empty(),
        "anchors in the rollout skill that name no heading of their file: {unknown:?}"
    );
    Ok(())
}

#[test]
fn every_flag_in_the_rollout_skill_is_in_the_command_line_docs() -> TestResult {
    let skill = read(ROLLOUT_SKILL)?;
    let cli = read("docs/cli.md")?;
    let documented = flags_in(&cli);
    let missing: Vec<String> = flags_in(&skill).difference(&documented).cloned().collect();
    assert!(
        missing.is_empty(),
        "flags named in the rollout skill but not in docs/cli.md: {missing:?}"
    );
    Ok(())
}

#[test]
fn suggest_skip_rules_in_the_rollout_skill_takes_no_config_flag() -> TestResult {
    let skill = read(ROLLOUT_SKILL)?;
    // The code spans are the text between backticks. Prose such as "takes no `-c`" is not a command.
    let commands: Vec<&str> = skill
        .split('`')
        .skip(1)
        .step_by(2)
        .filter(|span| span.contains("suggest-skip-rules"))
        .collect();
    assert!(
        !commands.is_empty(),
        "the rollout skill never names suggest-skip-rules in a code span"
    );
    for command in commands {
        let flags = flags_in(command);
        assert!(
            !flags.contains("-c") && !flags.contains("--config"),
            "the rollout skill passes a config flag to suggest-skip-rules: {command}"
        );
    }
    Ok(())
}

#[test]
fn the_command_line_docs_say_suggest_skip_rules_takes_no_config_flag() -> TestResult {
    let cli = read("docs/cli.md")?;
    let text = section(&cli, 2, "Learn skip rules from the access log")
        .ok_or("docs/cli.md has no \"## Learn skip rules from the access log\" section")?;
    // The sentence is wrapped across two lines in the source, so the whitespace is normalized.
    let sentence = text.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        sentence.contains("so `-c` cannot be given"),
        "docs/cli.md no longer says that suggest-skip-rules takes no -c"
    );
    Ok(())
}

#[test]
fn every_command_word_of_the_quick_reference_appears_in_the_docs_for_it() -> TestResult {
    let skill = read(ROLLOUT_SKILL)?;
    let quick_reference = section(&skill, 2, "Command quick reference")
        .ok_or("the rollout skill has no \"## Command quick reference\" section")?;
    let cli = read("docs/cli.md")?;
    let install = read("docs/install.md")?;
    let mut checked = 0;
    let mut missing = Vec::new();
    for span in quick_reference.split('`').skip(1).step_by(2) {
        let words: Vec<&str> = span.split_whitespace().collect();
        let doc = match words.as_slice() {
            ["vigilant-heron", ..] => &cli,
            ["sudo", "systemctl", ..] => &install,
            _ => continue,
        };
        checked += 1;
        let tokens: BTreeSet<&str> = doc
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
            .collect();
        for word in words.iter().skip(1) {
            for name in word.split('|') {
                let is_command_word = name.chars().next().is_some_and(|c| c.is_ascii_lowercase())
                    && name.chars().all(|c| c.is_ascii_lowercase() || c == '-');
                if is_command_word && !tokens.contains(name) {
                    missing.push(name.to_owned());
                }
            }
        }
    }
    assert!(
        checked > 0,
        "the quick reference has no vigilant-heron or systemctl command"
    );
    assert!(
        missing.is_empty(),
        "command words of the quick reference that the docs for them do not name: {missing:?}"
    );
    Ok(())
}

#[test]
fn github_slug_drops_punctuation_and_joins_words_with_hyphens() {
    assert_eq!(github_slug("1. Before you start"), "1-before-you-start");
    assert_eq!(github_slug("Reload or restart?"), "reload-or-restart");
    assert_eq!(
        github_slug("Run in the background: start, stop, restart"),
        "run-in-the-background-start-stop-restart"
    );
}

#[test]
fn heading_texts_ignores_a_hash_line_inside_a_code_block() {
    let doc = "# Title\n```sh\n# not a heading\n```\n## Real\n";
    assert_eq!(heading_texts(doc), vec!["Title", "Real"]);
}

#[test]
fn relative_link_targets_skips_web_and_mail_links() {
    let doc = "[a](docs/a.md#x) [b](https://example.com/) [c](http://example.com/) \
               [d](mailto:someone@example.com) [e](#top)";
    assert_eq!(relative_link_targets(doc), vec!["docs/a.md#x", "#top"]);
}

#[test]
fn flags_are_found_in_prose_and_code_but_not_in_stdin_or_numbers() {
    let found =
        flags_in("run `vigilant-heron -c x test-request --url 'u' -` or -1, --client=1.2.3.4");
    assert_eq!(
        found.into_iter().collect::<Vec<_>>(),
        vec!["--client", "--url", "-c"]
    );
}
