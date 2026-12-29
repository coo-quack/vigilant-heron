//! Blocklists: files of client addresses and networks to refuse, often published by another party.
//!
//! A `blocklist` directive names a list, its file and what a match does. An `enforce` list
//! refuses the client with 403 before the body is read, and a `shadow` list only puts its name
//! in the access log. The router never downloads a list. The file is read when the
//! configuration loads, so a reload picks up a new file, and a file that is not usable fails
//! the load, which leaves the previous configuration in place.

use std::fs::File;
use std::io::Read as _;
use std::net::IpAddr;

use crate::access::{self, AccessEntry};
use crate::conf::{Directive, MAX_NAME_BYTES, invalid, is_name, path_beside};
use crate::config::Mode;
use crate::error::ConfigError;
use crate::realip::{IpNet, normalize};

/// Largest blocklist file, in bytes.
const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// One `blocklist` directive with the networks its file held when the configuration loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Blocklist {
    /// The name the log shows.
    pub(crate) name: String,
    /// `Enforce` refuses a listed client. `Shadow` only logs the name of the list.
    pub(crate) mode: Mode,
    pub(crate) networks: NetworkSet,
}

/// A set of networks, kept as inclusive address ranges in ascending order that neither overlap
/// nor adjoin, so that a lookup is one binary search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NetworkSet(Vec<(IpAddr, IpAddr)>);

impl NetworkSet {
    fn new(networks: &[IpNet]) -> Self {
        let mut ranges: Vec<(IpAddr, IpAddr)> = networks.iter().map(IpNet::range).collect();
        ranges.sort_unstable();
        ranges.dedup_by(|next, kept| {
            let joins = next.0 <= kept.1 || follows(kept.1, next.0);
            if joins {
                kept.1 = kept.1.max(next.1);
            }
            joins
        });
        Self(ranges)
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let ip = normalize(ip);
        let after = self.0.partition_point(|(first, _)| *first <= ip);
        after
            .checked_sub(1)
            .and_then(|index| self.0.get(index))
            .is_some_and(|(_, last)| ip <= *last)
    }

    pub(crate) fn range_count(&self) -> usize {
        self.0.len()
    }
}

/// Returns true when `next` is the address right after `last`.
fn follows(last: IpAddr, next: IpAddr) -> bool {
    match (last, next) {
        (IpAddr::V4(last), IpAddr::V4(next)) => u32::from(last).checked_add(1) == Some(next.into()),
        (IpAddr::V6(last), IpAddr::V6(next)) => {
            u128::from(last).checked_add(1) == Some(next.into())
        }
        (IpAddr::V4(_), IpAddr::V6(_)) | (IpAddr::V6(_), IpAddr::V4(_)) => false,
    }
}

/// Returns true for a range that holds every IPv4 or every IPv6 address.
fn covers_every_address((first, last): (IpAddr, IpAddr)) -> bool {
    match (first, last) {
        (IpAddr::V4(first), IpAddr::V4(last)) => {
            u32::from(first) == u32::MIN && u32::from(last) == u32::MAX
        }
        (IpAddr::V6(first), IpAddr::V6(last)) => {
            u128::from(first) == u128::MIN && u128::from(last) == u128::MAX
        }
        (IpAddr::V4(_), IpAddr::V6(_)) | (IpAddr::V6(_), IpAddr::V4(_)) => false,
    }
}

/// The lists that hold `ip`, in file order. A client that `entries`, the access list in
/// effect, allows by address or network is on no list.
pub(crate) fn matching<'a>(
    lists: &'a [Blocklist],
    entries: &[AccessEntry],
    ip: IpAddr,
) -> Vec<&'a Blocklist> {
    if lists.is_empty() || access::exempts(entries, ip) {
        return Vec::new();
    }
    lists
        .iter()
        .filter(|list| list.networks.contains(ip))
        .collect()
}

/// The first of the matched lists that refuses the client.
pub(crate) fn enforced<'a>(matched: &[&'a Blocklist]) -> Option<&'a Blocklist> {
    matched
        .iter()
        .find(|list| list.mode == Mode::Enforce)
        .copied()
}

/// The names of the matched lists for the log, separated by commas.
pub(crate) fn names(matched: &[&Blocklist]) -> String {
    let names: Vec<&str> = matched.iter().map(|list| list.name.as_str()).collect();
    names.join(",")
}

/// Parses `blocklist <name> <file> [min_score=<n>] [mode=enforce|shadow]` and reads the file.
///
/// # Errors
///
/// Returns [`ConfigError::Invalid`] naming the directive's file and line for a bad name or
/// parameter, and for a file that cannot be read, is too large, has a line that is not a
/// network, covers every IPv4 or every IPv6 address, or leaves no network to block.
pub(crate) fn parse_blocklist(directive: &Directive) -> Result<Blocklist, ConfigError> {
    let [name, file, options @ ..] = directive.args.as_slice() else {
        return Err(invalid(
            directive,
            "\"blocklist\" needs a name and a file before its parameters",
        ));
    };
    if !is_name(name) {
        return Err(invalid(
            directive,
            format!(
                "blocklist name \"{name}\" must be 1 to {MAX_NAME_BYTES} letters, digits, \"-\", \"_\" or \".\""
            ),
        ));
    }
    let mut min_score = None;
    let mut mode = None;
    for option in options {
        let repeated = if let Some(text) = option.strip_prefix("min_score=") {
            min_score
                .replace(parse_min_score(directive, text)?)
                .is_some()
        } else if let Some(text) = option.strip_prefix("mode=") {
            mode.replace(parse_mode(directive, text)?).is_some()
        } else {
            return Err(invalid(
                directive,
                format!("\"blocklist\" has an unknown parameter: {option}"),
            ));
        };
        if repeated {
            return Err(invalid(
                directive,
                format!("\"blocklist\" repeats a parameter: {option}"),
            ));
        }
    }
    let path = path_beside(directive, file);
    let networks = read_file(&path)
        .and_then(|text| parse_networks(&text, min_score))
        .and_then(|networks| {
            let set = NetworkSet::new(&networks);
            if set.0.iter().any(|range| covers_every_address(*range)) {
                return Err("the networks together cover every address".to_owned());
            }
            Ok(set)
        })
        .map_err(|problem| {
            invalid(
                directive,
                format!("blocklist \"{name}\": {}: {problem}", path.display()),
            )
        })?;
    Ok(Blocklist {
        name: name.clone(),
        mode: mode.unwrap_or(Mode::Enforce),
        networks,
    })
}

fn parse_min_score(directive: &Directive, text: &str) -> Result<u32, ConfigError> {
    text.parse::<u32>()
        .ok()
        .filter(|score| *score > 0)
        .ok_or_else(|| {
            invalid(
                directive,
                format!("\"min_score\" must be a whole number of at least 1, got {text}"),
            )
        })
}

fn parse_mode(directive: &Directive, text: &str) -> Result<Mode, ConfigError> {
    match text {
        "enforce" => Ok(Mode::Enforce),
        "shadow" => Ok(Mode::Shadow),
        _ => Err(invalid(
            directive,
            format!("\"mode\" of a blocklist must be enforce or shadow, got {text}"),
        )),
    }
}

/// The text of a list file, or why it cannot be used.
fn read_file(path: &std::path::Path) -> Result<String, String> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|error| format!("cannot read the file: {error}"))?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err("the file is larger than 16 MiB".to_owned());
    }
    String::from_utf8(bytes).map_err(|_| "the file is not text".to_owned())
}

/// Reads one address or network per line, with an optional score after it. `#` and `;` start a
/// comment. With `min_score`, every line needs a score and a lower one is left out.
///
/// The error says which line is at fault but not what it holds, because the file comes from
/// another party.
fn parse_networks(text: &str, min_score: Option<u32>) -> Result<Vec<IpNet>, String> {
    let mut networks = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let content = line.split(['#', ';']).next().unwrap_or_default();
        let mut fields = content.split_whitespace();
        let Some(address) = fields.next() else {
            continue;
        };
        let number = index + 1;
        let malformed =
            || format!("line {number} is not an address or a network with an optional score");
        let network = IpNet::parse(address).ok_or_else(malformed)?;
        if covers_every_address(network.range()) {
            return Err(format!("line {number} covers every address"));
        }
        let score = fields
            .next()
            .map(|field| field.parse::<u32>().map_err(|_| malformed()))
            .transpose()?;
        if fields.next().is_some() {
            return Err(malformed());
        }
        let listed = match (min_score, score) {
            (None, _) => true,
            (Some(least), Some(score)) => score >= least,
            (Some(_), None) => {
                return Err(format!(
                    "line {number} has no score, which \"min_score\" needs"
                ));
            }
        };
        if listed {
            networks.push(network);
        }
    }
    if networks.is_empty() {
        return Err("no address is left to block".to_owned());
    }
    Ok(networks)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use proptest::prelude::*;
    use rstest::rstest;

    use super::*;
    use crate::config::Config;

    fn ip(text: &str) -> Result<IpAddr, std::net::AddrParseError> {
        text.parse()
    }

    fn set(networks: &[&str]) -> NetworkSet {
        let networks: Vec<IpNet> = networks
            .iter()
            .filter_map(|text| IpNet::parse(text))
            .collect();
        NetworkSet::new(&networks)
    }

    fn list(name: &str, mode: Mode, networks: &[&str]) -> Blocklist {
        Blocklist {
            name: name.to_owned(),
            mode,
            networks: set(networks),
        }
    }

    fn entry(allow: bool, net: Option<&str>) -> AccessEntry {
        AccessEntry {
            allow,
            net: net.and_then(IpNet::parse),
        }
    }

    /// Writes a list and a configuration beside it in a directory of its own, and loads the
    /// configuration with `parameters` after the file name.
    fn load(test: &str, contents: &[u8], parameters: &str) -> Result<Config, String> {
        let dir = std::env::temp_dir().join(format!("vh-blocklist-{}-{test}", std::process::id()));
        std::fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
        std::fs::write(dir.join("list.txt"), contents).map_err(|error| error.to_string())?;
        let result = parse_beside(&dir, &format!("blocklist sample list.txt {parameters};"));
        let _ = std::fs::remove_dir_all(&dir);
        result
    }

    fn parse_beside(dir: &std::path::Path, directives: &str) -> Result<Config, String> {
        let text = format!(
            "listen 127.0.0.1:0;\n{directives}\ndecision {{\n    backend http;\n    url http://127.0.0.1:9/decide;\n}}\nsite example.com {{\n    upstream http://127.0.0.1:9;\n}}\n"
        );
        let main: PathBuf = dir.join("main.conf");
        Config::parse_str(&text, &main.display().to_string()).map_err(|error| error.to_string())
    }

    #[rstest]
    #[case::address(&["192.0.2.7"], "192.0.2.7", true)]
    #[case::before_an_address(&["192.0.2.7"], "192.0.2.6", false)]
    #[case::after_an_address(&["192.0.2.7"], "192.0.2.8", false)]
    #[case::first_of_a_network(&["198.51.100.0/24"], "198.51.100.0", true)]
    #[case::last_of_a_network(&["198.51.100.0/24"], "198.51.100.255", true)]
    #[case::after_a_network(&["198.51.100.0/24"], "198.51.101.0", false)]
    #[case::host_bits_are_ignored(&["198.51.100.9/24"], "198.51.100.1", true)]
    #[case::a_network_that_holds_a_later_entry(&["10.0.0.0/8", "10.1.0.0/16"], "10.200.0.1", true)]
    #[case::between_two_entries(&["192.0.2.1", "192.0.2.9"], "192.0.2.5", false)]
    #[case::entries_out_of_order(&["203.0.113.4", "192.0.2.1"], "192.0.2.1", true)]
    #[case::every_ipv4_address(&["0.0.0.0/0"], "255.255.255.255", true)]
    #[case::ipv4_network_and_ipv6_client(&["0.0.0.0/0"], "2001:db8::1", false)]
    #[case::ipv6_network(&["2001:db8::/32"], "2001:db8:ffff::1", true)]
    #[case::after_an_ipv6_network(&["2001:db8::/32"], "2001:db9::", false)]
    #[case::ipv6_network_and_ipv4_client(&["::/0"], "192.0.2.1", false)]
    #[case::ipv6_network_that_ends_in_the_mapped_addresses(&["::/80"], "::1", true)]
    #[case::mapped_client(&["192.0.2.0/24"], "::ffff:192.0.2.5", true)]
    #[case::mapped_entry(&["::ffff:192.0.2.0/120"], "192.0.2.5", true)]
    #[case::empty_set(&[], "192.0.2.1", false)]
    fn a_set_holds_the_addresses_of_its_networks(
        #[case] networks: &[&str],
        #[case] client: &str,
        #[case] expected: bool,
    ) -> Result<(), std::net::AddrParseError> {
        assert_eq!(set(networks).contains(ip(client)?), expected);
        Ok(())
    }

    #[test]
    fn overlapping_networks_become_one_range() {
        assert_eq!(
            set(&["10.1.0.0/16", "10.0.0.0/8", "10.2.3.4"]).range_count(),
            1
        );
        assert_eq!(set(&["192.0.2.0/31", "192.0.2.1"]).range_count(), 1);
        assert_eq!(set(&["10.0.0.0/8", "192.0.2.1"]).range_count(), 2);
    }

    #[test]
    fn adjoining_networks_become_one_range() {
        assert_eq!(set(&["192.0.2.1", "192.0.2.0"]).range_count(), 1);
        assert_eq!(set(&["2001:db8::", "2001:db8::1"]).range_count(), 1);
        assert_eq!(set(&["192.0.2.0", "192.0.2.2"]).range_count(), 2);
        assert_eq!(set(&["255.255.255.255", "::"]).range_count(), 2);
    }

    #[rstest]
    #[case::ipv4_halves("0.0.0.0/1\n128.0.0.0/1\n", true)]
    #[case::ipv4_halves_in_both_forms("::ffff:0.0.0.0/97\n128.0.0.0/1\n", true)]
    #[case::ipv6_halves("8000::/1\n::/1\n192.0.2.1\n", true)]
    #[case::ipv4_without_the_last_quarter("0.0.0.0/1\n128.0.0.0/2\n", false)]
    #[case::ipv6_without_the_first_half("8000::/1\n", false)]
    fn a_list_that_adds_up_to_every_address_is_refused(
        #[case] contents: &str,
        #[case] refused: bool,
    ) {
        let test: String = contents
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let result = load(&test, contents.as_bytes(), "").map(|_| ());
        if refused {
            let error = result.err().unwrap_or_default();
            assert!(
                error.contains("the networks together cover every address"),
                "{error}"
            );
        } else {
            assert_eq!(result, Ok(()));
        }
    }

    proptest! {
        /// The small address space makes networks overlap often.
        #[test]
        fn a_lookup_agrees_with_checking_each_network(
            networks in proptest::collection::vec((0u32..1024, 20u8..=32), 0..12),
            client in 0u32..1100,
        ) {
            let networks: Vec<IpNet> = networks
                .into_iter()
                .filter_map(|(address, prefix)| {
                    IpNet::parse(&format!("{}/{prefix}", std::net::Ipv4Addr::from(address)))
                })
                .collect();
            let client = IpAddr::V4(client.into());
            let expected = networks.iter().any(|network| network.contains(client));
            prop_assert_eq!(NetworkSet::new(&networks).contains(client), expected);
        }

        #[test]
        fn an_ipv6_lookup_agrees_with_checking_each_network(
            networks in proptest::collection::vec((0u128..1024, 116u8..=128), 0..12),
            client in 0u128..1100,
        ) {
            const BASE: u128 = 0x2001_0db8 << 96;
            let networks: Vec<IpNet> = networks
                .into_iter()
                .filter_map(|(address, prefix)| {
                    let address = std::net::Ipv6Addr::from(BASE + address);
                    IpNet::parse(&format!("{address}/{prefix}"))
                })
                .collect();
            let client = IpAddr::V6((BASE + client).into());
            let expected = networks.iter().any(|network| network.contains(client));
            prop_assert_eq!(NetworkSet::new(&networks).contains(client), expected);
        }
    }

    #[rstest]
    #[case::no_access_list(vec![], "first,second")]
    #[case::allow_of_the_address(vec![entry(true, Some("192.0.2.1"))], "")]
    #[case::allow_of_the_network(vec![entry(true, Some("192.0.2.0/24")), entry(false, None)], "")]
    #[case::allow_of_another_address(vec![entry(true, Some("192.0.2.2"))], "first,second")]
    #[case::allow_all_exempts_nobody(vec![entry(true, None)], "first,second")]
    #[case::allow_all_before_the_address(
        vec![entry(true, None), entry(true, Some("192.0.2.1"))],
        "first,second"
    )]
    fn an_allow_that_names_the_client_exempts_it(
        #[case] entries: Vec<AccessEntry>,
        #[case] expected: &str,
    ) -> Result<(), std::net::AddrParseError> {
        let lists = [
            list("first", Mode::Shadow, &["192.0.2.1"]),
            list("other", Mode::Enforce, &["203.0.113.1"]),
            list("second", Mode::Enforce, &["192.0.2.0/24"]),
        ];
        let matched = matching(&lists, &entries, ip("192.0.2.1")?);
        assert_eq!(names(&matched), expected);
        Ok(())
    }

    #[test]
    fn only_an_enforce_list_refuses_the_client() {
        let shadow = list("watch", Mode::Shadow, &["192.0.2.1"]);
        let enforce = list("block", Mode::Enforce, &["192.0.2.1"]);
        assert_eq!(enforced(&[&shadow]), None);
        assert_eq!(enforced(&[&shadow, &enforce]), Some(&enforce));
    }

    #[rstest]
    #[case::scores_ignored_without_min_score(None, 3)]
    #[case::at_the_score(Some(3), 2)]
    #[case::above_every_lower_score(Some(4), 1)]
    fn min_score_keeps_the_lines_at_or_above_it(
        #[case] min_score: Option<u32>,
        #[case] expected: usize,
    ) {
        let text = "# comment\n\n192.0.2.1\t9\n192.0.2.2 3\r\n192.0.2.3\t2\n";
        assert_eq!(
            parse_networks(text, min_score).map(|networks| networks.len()),
            Ok(expected)
        );
    }

    #[test]
    fn comments_start_with_a_hash_or_a_semicolon() {
        let text = "; header\n198.51.100.0/24 ; note\n2001:db8::/32 # note\n";
        assert_eq!(
            parse_networks(text, None).map(|networks| networks.len()),
            Ok(2)
        );
    }

    #[rstest]
    #[case::html("<html>\n", None, "line 1 is not")]
    #[case::second_line("192.0.2.1\n192.0.2.300\n", None, "line 2 is not")]
    #[case::prefix_too_long("192.0.2.0/33\n", None, "line 1 is not")]
    #[case::score_that_is_no_number("192.0.2.1 high\n", None, "line 1 is not")]
    #[case::third_field("192.0.2.1 3 4\n", None, "line 1 is not")]
    #[case::every_ipv4_address("192.0.2.1\n0.0.0.0/0\n", None, "line 2 covers every address")]
    #[case::every_ipv6_address("::/0 1\n", Some(3), "line 1 covers every address")]
    #[case::every_mapped_address("::ffff:0:0/96\n", None, "line 1 covers every address")]
    #[case::missing_score("192.0.2.1 3\n192.0.2.2\n", Some(1), "line 2 has no score")]
    #[case::empty("", None, "no address is left")]
    #[case::only_comments("# nothing\n", None, "no address is left")]
    #[case::every_score_too_low("192.0.2.1 1\n", Some(3), "no address is left")]
    fn a_list_that_is_not_usable_is_refused(
        #[case] text: &str,
        #[case] min_score: Option<u32>,
        #[case] expected: &str,
    ) {
        let problem = parse_networks(text, min_score).err().unwrap_or_default();
        assert!(problem.contains(expected), "{problem:?}");
    }

    #[test]
    fn the_directive_reads_the_file_beside_the_configuration() -> Result<(), String> {
        for (test, parameters) in [("defaults", ""), ("enforce", "mode=enforce")] {
            let config = load(test, b"192.0.2.1\n", parameters)?;
            assert_eq!(
                config.blocklists,
                [list("sample", Mode::Enforce, &["192.0.2.1"])]
            );
        }
        let config = load(
            "options",
            b"192.0.2.1 5\n192.0.2.2 1\n",
            "mode=shadow min_score=5",
        )?;
        assert_eq!(
            config.blocklists,
            [list("sample", Mode::Shadow, &["192.0.2.1"])]
        );
        Ok(())
    }

    #[rstest]
    #[case::unknown_parameter("limit=3", "unknown parameter: limit=3")]
    #[case::repeated_mode("mode=shadow mode=shadow", "repeats a parameter: mode=shadow")]
    #[case::repeated_score("min_score=1 min_score=2", "repeats a parameter: min_score=2")]
    #[case::bad_mode("mode=off", "must be enforce or shadow, got off")]
    #[case::zero_score("min_score=0", "at least 1, got 0")]
    #[case::score_text("min_score=x", "at least 1, got x")]
    fn a_bad_parameter_is_refused(#[case] parameters: &str, #[case] expected: &str) {
        let test = expected.replace(|c: char| !c.is_ascii_alphanumeric(), "-");
        let error = load(&test, b"192.0.2.1 5\n", parameters)
            .err()
            .unwrap_or_default();
        assert!(error.contains("main.conf:2: "), "{error}");
        assert!(error.contains(expected), "{error}");
    }

    #[rstest]
    #[case::no_file("blocklist sample;", "needs a name and a file")]
    #[case::bad_name("blocklist a,b list.txt;", "blocklist name \"a,b\" must be")]
    #[case::missing_file("blocklist sample no-such-list.txt;", "cannot read the file")]
    fn a_bad_directive_is_refused(#[case] directive: &str, #[case] expected: &str) {
        let error = parse_beside(&std::env::temp_dir(), directive)
            .err()
            .unwrap_or_default();
        assert!(error.contains(expected), "{error}");
    }

    #[test]
    fn a_name_is_used_once() {
        let error = load(
            "twice",
            b"192.0.2.1\n",
            ";\nblocklist sample list.txt mode=shadow",
        )
        .err()
        .unwrap_or_default();
        assert!(
            error.contains("main.conf:3: blocklist \"sample\" is defined twice"),
            "{error}"
        );
    }

    #[test]
    fn a_file_that_is_not_text_is_refused() {
        let error = load("binary", b"\x1f\x8b\xff\n", "")
            .err()
            .unwrap_or_default();
        assert!(error.contains("the file is not text"), "{error}");
    }

    #[test]
    fn the_file_may_hold_16_mib() -> Result<(), String> {
        let mut contents = b"192.0.2.1\n#".to_vec();
        contents.resize(16 * 1024 * 1024, b'x');
        load("largest", &contents, "")?;
        contents.push(b'x');
        let error = load("too-large", &contents, "").err().unwrap_or_default();
        assert!(error.contains("larger than 16 MiB"), "{error}");
        Ok(())
    }
}
