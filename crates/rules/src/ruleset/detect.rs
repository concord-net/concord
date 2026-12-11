//! What a rule provider leaves out of its declaration, read from the content.

use std::borrow::Cow;

use concord_common::cidr::IpCidrSet;

use super::{
    Behavior, Body, Format, ParsedRuleSet, RuleSet, RuleSetError, convert, lines,
};
use crate::domain_set::DomainSetBuilder;
use crate::mrs;
use crate::program::CompileEnv;

/// The format of the content, with the entries when telling it took reading them all.
fn read_format(bytes: &[u8]) -> Result<(Format, Option<Vec<String>>), RuleSetError> {
    if mrs::is_zstd(bytes) {
        return Ok((Format::Mrs, None));
    }
    let Some(first) = first_line(bytes) else {
        return Ok((Format::Text, None));
    };
    // An error page must not replace a working set.
    if first.starts_with('<') {
        return Err(RuleSetError::InvalidFormat);
    }
    let maps = first.starts_with('{')
        || first.contains(": ")
        || (first.ends_with(':') && !first.contains("::"));
    if !maps {
        return Ok((Format::Text, None));
    }
    if lines::has_head(bytes) {
        return Ok((Format::Yaml, None));
    }
    // A flow sequence such as `payload: [a, b]` has no head line to read item by item.
    match convert::rule_set_entries(bytes) {
        (Format::Yaml, entries) => Ok((Format::Yaml, Some(entries))),
        _ => Err(RuleSetError::NoPayload),
    }
}

fn first_line(bytes: &[u8]) -> Option<Cow<'_, str>> {
    bytes
        .split(|b| *b == b'\n')
        .map(|line| {
            let line = line.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(line);
            line.trim_ascii()
        })
        .find(|line| {
            !(line.is_empty()
                || line.starts_with(b"#")
                || line.starts_with(b"//")
                || line.starts_with(b"---"))
        })
        .map(String::from_utf8_lossy)
}

fn entries_of(format: Format, bytes: &[u8]) -> Result<Vec<String>, RuleSetError> {
    Ok(match format {
        Format::Yaml => lines::yaml_items(bytes)?.map(Cow::into_owned).collect(),
        Format::DomainSet => lines::domain_set_items(&String::from_utf8_lossy(bytes))
            .map(Cow::into_owned)
            .collect(),
        Format::Text | Format::Mrs => lines::text_items(&String::from_utf8_lossy(bytes))
            .map(str::to_string)
            .collect(),
    })
}

/// Builds whichever sets the bare lines call for as it reads them; `None` at a rule line.
fn of_bare(entries: impl Iterator<Item = impl AsRef<str>>) -> Option<ParsedRuleSet> {
    let mut domains = DomainSetBuilder::new();
    let mut ips = IpCidrSet::new();
    let (mut has_domains, mut has_ips) = (false, false);
    let mut warnings = Vec::new();
    let mut count = 0usize;
    for entry in entries {
        let entry = entry.as_ref();
        if entry.contains(',') {
            return None;
        }
        if ips.add_str(entry)
            || (convert::is_cidr(entry) && ips.add_str(&convert::as_prefix(entry)))
        {
            has_ips = true;
            count += 1;
            continue;
        }
        has_domains = true;
        if entry.contains('/') {
            warnings.push(format!(
                "skip invalid domain from rule provider: invalid domain {entry:?}: slash is not allowed"
            ));
        } else if let Err(err) = domains.insert(entry) {
            warnings.push(format!("skip invalid domain from rule provider: {err}"));
        } else {
            count += 1;
        }
    }
    ips.merge();
    let body = match (has_domains, has_ips) {
        (true, false) => Body::Domain(domains.build()),
        (false, true) => Body::Ip(ips),
        (true, true) => Body::Mixed {
            domains: domains.build(),
            ips,
        },
        (false, false) => RuleSet::empty(Behavior::Classical).body,
    };
    Some(ParsedRuleSet {
        set: RuleSet {
            body,
            count,
            format: None,
        },
        warnings,
        geo_faults: Vec::new(),
    })
}

/// Reads `entries` again rather than holding them: a list can be hundreds of thousands of
/// lines.
fn of_entries<I>(entries: impl Fn() -> I, env: &CompileEnv) -> ParsedRuleSet
where
    I: Iterator,
    I::Item: AsRef<str>,
{
    of_bare(entries()).unwrap_or_else(|| match convert::classify_classical(&entries) {
        (Behavior::Classical, _) => RuleSet::from_entries(Behavior::Classical, entries(), env),
        (behavior, keys) => RuleSet::from_entries(behavior, keys, env),
    })
}

impl RuleSet {
    /// As `from_entries`; without a behavior the entries decide it.
    pub fn from_provider_entries(
        behavior: Option<Behavior>,
        entries: &[String],
        env: &CompileEnv,
    ) -> ParsedRuleSet {
        let mut parsed = match behavior {
            Some(behavior) => Self::from_entries(behavior, entries, env),
            None => of_entries(|| entries.iter(), env),
        };
        parsed.set.format = Some(Format::Yaml);
        parsed
    }

    /// As `parse_bounded`; whatever the provider did not declare is read from the content.
    pub fn parse_provider(
        behavior: Option<Behavior>,
        format: Option<Format>,
        bytes: &[u8],
        env: &CompileEnv,
        mrs_inflate_limit: u64,
    ) -> Result<ParsedRuleSet, RuleSetError> {
        let (format, entries) = match format {
            Some(format) => (format, None),
            None => read_format(bytes)?,
        };
        let behavior = behavior.or((format == Format::DomainSet).then_some(Behavior::Domain));
        let mut parsed = match (behavior, entries) {
            (Some(behavior), Some(entries)) => Self::from_entries(behavior, &entries, env),
            (Some(behavior), None) => {
                Self::parse_bounded(behavior, format, bytes, env, mrs_inflate_limit)?
            }
            (None, Some(entries)) => of_entries(|| entries.iter(), env),
            (None, None) if format == Format::Mrs => {
                let file = mrs::decode_any_bounded(bytes, mrs_inflate_limit)?;
                Self::from_mrs(file)
            }
            (None, None) if format == Format::Yaml => {
                // Finds the head once, so a missing one is reported here.
                lines::yaml_items(bytes).map(drop)?;
                of_entries(|| lines::yaml_items(bytes).into_iter().flatten(), env)
            }
            (None, None) => {
                let text = String::from_utf8_lossy(bytes);
                of_entries(|| lines::text_items(&text), env)
            }
        };
        parsed.set.format = Some(format);
        Ok(parsed)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use concord_common::budget::DEFAULT_MRS_INFLATE_LIMIT as LIMIT;

    use super::super::RuleSetStore;
    use super::*;
    use crate::geo::GeoStore;

    fn env() -> CompileEnv {
        CompileEnv::new(
            Arc::new(GeoStore::new(
                std::env::temp_dir().join("concord-rules-no-geo"),
            )),
            Arc::new(RuleSetStore::new()),
        )
    }

    fn read(
        behavior: Option<Behavior>,
        format: Option<Format>,
        bytes: &[u8],
    ) -> Result<ParsedRuleSet, RuleSetError> {
        RuleSet::parse_provider(behavior, format, bytes, &env(), LIMIT)
    }

    fn matches(set: &RuleSet, query: &str) -> bool {
        let geo = GeoStore::new(".");
        match query.parse() {
            Ok(ip) => set.match_ip(ip, &geo),
            Err(_) => set.match_domain(query, &geo),
        }
    }

    fn mrs_of(source: &[u8]) -> Vec<u8> {
        convert::compile_rule_set(source, false)
            .unwrap()
            .mrs
            .unwrap()
    }

    #[test]
    fn content_decides_what_a_provider_leaves_out() {
        use Behavior::{Classical, Domain, IpCidr};
        use Format::{Mrs, Text, Yaml};
        let domain_mrs = mrs_of(b"a.test\n+.b.test\n");
        let ip_mrs = mrs_of(b"10.0.0.0/8\n");
        type Case<'a> = (&'a [u8], Behavior, Format, &'a [&'a str], &'a [&'a str]);
        let cases: [Case<'_>; 13] = [
            (
                b"a.test\n+.b.test\n",
                Domain,
                Text,
                &["a.test", "x.b.test"],
                &["x.a.test"],
            ),
            (
                b"# note\n10.0.0.0/8\n1.1.1.1\n",
                IpCidr,
                Text,
                &["10.1.2.3", "1.1.1.1"],
                &["8.8.8.8"],
            ),
            (b"fe80::\n", IpCidr, Text, &["fe80::"], &["fe80::1"]),
            (b"payload:\n  - a.test\n", Domain, Yaml, &["a.test"], &[]),
            (
                b"# note\n\npayload: [a.test, b.test]\n",
                Domain,
                Yaml,
                &["a.test", "b.test"],
                &[],
            ),
            (
                br#"{"payload": ["10.0.0.0/8"]}"#,
                IpCidr,
                Yaml,
                &["10.1.1.1"],
                &[],
            ),
            (
                b"rules:\n  - DOMAIN,a.test\n  - DOMAIN-SUFFIX,b.test\n",
                Domain,
                Yaml,
                &["a.test", "x.b.test"],
                &["x.a.test"],
            ),
            (
                b"IP-CIDR,10.0.0.0/8\n",
                IpCidr,
                Text,
                &["10.1.1.1"],
                &["11.1.1.1"],
            ),
            (
                b"DOMAIN-KEYWORD,ads\nIP-CIDR,10.0.0.0/8\n",
                Classical,
                Text,
                &["my-ads.test", "10.1.1.1"],
                &["a.test", "11.1.1.1"],
            ),
            (
                b"a.test\n10.0.0.0/8\n::1\n",
                Classical,
                Text,
                &["a.test", "10.2.2.2", "::1"],
                &["b.test", "8.8.8.8"],
            ),
            (&domain_mrs, Domain, Mrs, &["x.b.test"], &["c.test"]),
            (&ip_mrs, IpCidr, Mrs, &["10.1.1.1"], &["11.1.1.1"]),
            (b"", Classical, Text, &[], &["a.test"]),
        ];
        for (source, behavior, format, hits, misses) in cases {
            let shown = String::from_utf8_lossy(source);
            let set = read(None, None, source).unwrap().set;
            assert_eq!(
                (set.behavior(), set.format()),
                (behavior, Some(format)),
                "{shown}"
            );
            for query in hits {
                assert!(matches(&set, query), "{shown}: {query}");
            }
            for query in misses {
                assert!(!matches(&set, query), "{shown}: {query}");
            }
        }
    }

    #[test]
    fn what_is_no_rule_set_is_refused() {
        for (source, error) in [
            (
                &b"<!DOCTYPE html>\n<html></html>\n"[..],
                RuleSetError::InvalidFormat,
            ),
            (br#"{"error": "not found"}"#, RuleSetError::NoPayload),
            (b"message: rate limited\n", RuleSetError::NoPayload),
        ] {
            assert_eq!(read(None, None, source).err(), Some(error));
        }
    }

    #[test]
    fn a_declared_value_is_kept_and_the_other_is_read() {
        let yaml = read(Some(Behavior::Domain), None, b"payload:\n  - a.test\n").unwrap();
        assert_eq!(yaml.set.format(), Some(Format::Yaml));
        assert!(matches(&yaml.set, "a.test"));
        let text = read(Some(Behavior::Classical), None, b"DOMAIN,a.test\n").unwrap();
        assert_eq!(
            (text.set.behavior(), text.set.format()),
            (Behavior::Classical, Some(Format::Text))
        );
        let surge = read(None, Some(Format::DomainSet), b".a.test\n").unwrap();
        assert_eq!(surge.set.behavior(), Behavior::Domain);
        assert!(matches(&surge.set, "a.test"));
        let domains = mrs_of(b"a.test\n");
        assert_eq!(
            read(Some(Behavior::Classical), None, &domains).err(),
            Some(RuleSetError::InvalidFormat)
        );
        assert!(read(Some(Behavior::IpCidr), None, &domains).is_err());
    }

    #[test]
    fn an_undeclared_handle_follows_its_content() {
        let store = RuleSetStore::new();
        let handle = store.declare("any", None);
        assert!(handle.store(read(None, None, b"a.test\n").unwrap().set));
        assert!(handle.store(read(None, None, b"10.0.0.0/8\n").unwrap().set));
        assert_eq!(handle.load().behavior(), Behavior::IpCidr);
        let next = RuleSetStore::new();
        assert!(next.declare("any", None).take_from(&handle));
        assert!(!next.declare("ips", Behavior::IpCidr).take_from(&handle));
    }

    #[test]
    fn a_classical_set_cannot_name_a_set_of_undeclared_behavior() {
        let env = env();
        env.rule_sets.declare("any", None);
        env.rule_sets.declare("names", Behavior::Domain);
        let parsed = RuleSet::from_entries(
            Behavior::Classical,
            [
                "AND,((RULE-SET,any),(DOMAIN,a.test))",
                "AND,((RULE-SET,names),(DOMAIN,a.test))",
            ],
            &env,
        );
        assert_eq!(parsed.set.count(), 1);
        assert!(
            parsed.warnings[0].contains("declares behavior domain or ipcidr"),
            "{:?}",
            parsed.warnings
        );
    }
}
