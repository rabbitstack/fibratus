// Copyright 2026 by Nedim Sabic Sabic
// https://www.fibratus.io
// All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//  http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Turns the results of the engine into responses that stay within the limits.
//! The scanned content decides how much there is to report.

use prost::Message;
use yara_x::{MetaValue, Rule};

use crate::messages::{
    LoadRulesResponse, Meta, RuleError, RuleMatch, ScanResponse, StringMatch, meta,
};

/// Strings that are reported per rule.
const MAX_STRINGS: usize = 32;

/// Matches that are reported per string, so one string can't displace the others.
const MAX_MATCHES: usize = 8;

/// Bytes that are reported per match.
const MAX_MATCH_SIZE: usize = 256;

/// Room for the fields of the response that aren't matches or errors, and for
/// the envelope.
const RESERVED: usize = 1 << 10;

/// Bytes that a message takes in a repeated field.
fn field_len(message: &impl Message) -> usize {
    let len = message.encoded_len();
    1 + prost::length_delimiter_len(len) + len
}

/// Adds the matching rules. If one doesn't fit, its strings are left out first,
/// and then its metadata. The name matters more than either of them.
pub fn add_matches<'a, 'r: 'a>(
    response: &mut ScanResponse,
    rules: impl Iterator<Item = Rule<'a, 'r>>,
    max_size: usize,
) {
    let mut left = max_size.saturating_sub(RESERVED);
    for rule in rules {
        let (mut m, cut) = rule_match(&rule);
        response.truncated |= cut;
        if field_len(&m) > left {
            response.truncated = true;
            m.strings.clear();
        }
        if field_len(&m) > left {
            m.metas.clear();
            m.tags.clear();
        }
        let len = field_len(&m);
        if len > left {
            break;
        }
        left -= len;
        response.matches.push(m);
    }
}

/// Adds the errors that fit into the response.
pub fn add_errors(response: &mut LoadRulesResponse, errors: Vec<RuleError>, max_size: usize) {
    let mut left = max_size.saturating_sub(RESERVED);
    for error in errors {
        let len = field_len(&error);
        if len > left {
            response.truncated = true;
            break;
        }
        left -= len;
        response.errors.push(error);
    }
}

/// Returns the match, and whether strings were left out or cut.
fn rule_match(rule: &Rule<'_, '_>) -> (RuleMatch, bool) {
    let mut m = RuleMatch {
        rule: rule.identifier().to_owned(),
        namespace: rule.namespace().to_owned(),
        tags: rule.tags().map(|t| t.identifier().to_owned()).collect(),
        metas: rule
            .metadata()
            .map(|(identifier, value)| Meta {
                identifier: identifier.to_owned(),
                value: Some(meta_value(value)),
            })
            .collect(),
        strings: Vec::new(),
    };
    let mut cut = false;
    for pattern in rule.patterns() {
        for (i, found) in pattern.matches().enumerate() {
            if i == MAX_MATCHES || m.strings.len() == MAX_STRINGS {
                cut = true;
                break;
            }
            let data = found.data();
            cut |= data.len() > MAX_MATCH_SIZE;
            m.strings.push(StringMatch {
                identifier: pattern.identifier().to_owned(),
                offset: found.range().start as u64,
                data: data[..data.len().min(MAX_MATCH_SIZE)].to_vec(),
            });
        }
    }
    (m, cut)
}

fn meta_value(value: MetaValue<'_>) -> meta::Value {
    match value {
        MetaValue::Integer(v) => meta::Value::Integer(v),
        MetaValue::Float(v) => meta::Value::Float(v),
        MetaValue::Bool(v) => meta::Value::Boolean(v),
        MetaValue::String(v) => meta::Value::Text(v.to_owned()),
        MetaValue::Bytes(v) => meta::Value::Data(v.to_vec()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::ScanStatus;

    fn scan(rules: &str, data: &[u8], max_size: usize) -> ScanResponse {
        let rules = yara_x::compile(rules).unwrap();
        let mut scanner = yara_x::Scanner::new(&rules);
        let results = scanner.scan(data).unwrap();
        let mut response = ScanResponse {
            status: ScanStatus::Completed.into(),
            scanned_bytes: u64::MAX,
            duration_ms: u32::MAX,
            ..Default::default()
        };
        add_matches(&mut response, results.matching_rules(), max_size);
        assert!(response.encoded_len() < max_size);
        response
    }

    #[test]
    fn reports_the_details_of_a_rule() {
        let response = scan(
            r#"rule a : tag1 tag2 {
                 meta: text = "x" number = -3 flag = true real = 1.5 raw = "\xff"
                 strings: $a = "evil" $b = { 01 02 }
                 condition: any of them
               }"#,
            b"..evil..\x01\x02",
            1 << 20,
        );
        assert!(!response.truncated);
        let m = &response.matches[0];
        assert_eq!((m.rule.as_str(), m.namespace.as_str()), ("a", "default"));
        assert_eq!(m.tags, ["tag1", "tag2"]);
        let metas: Vec<_> = m
            .metas
            .iter()
            .map(|m| (m.identifier.as_str(), m.value.clone().unwrap()))
            .collect();
        assert_eq!(
            metas,
            [
                ("text", meta::Value::Text("x".into())),
                ("number", meta::Value::Integer(-3)),
                ("flag", meta::Value::Boolean(true)),
                ("real", meta::Value::Float(1.5)),
                ("raw", meta::Value::Data(vec![0xff])),
            ]
        );
        let strings: Vec<_> = m
            .strings
            .iter()
            .map(|s| (s.identifier.as_str(), s.offset, s.data.as_slice()))
            .collect();
        assert_eq!(strings, [("$a", 2, &b"evil"[..]), ("$b", 8, &[1, 2][..])]);
    }

    #[test]
    fn limits_strings() {
        let rule = r#"rule a {
            strings: $a = "a" $long = /x{1000}/ $b = "b"
            condition: #a > 100 and $long and $b
        }"#;
        let data = [vec![b'a'; 1000], vec![b'x'; 1000], vec![b'b']].concat();
        let response = scan(rule, &data, 1 << 20);
        assert!(response.truncated);
        let count = |id: &str| {
            let strings = &response.matches[0].strings;
            strings.iter().filter(|s| s.identifier == id).count()
        };
        assert_eq!((count("$a"), count("$b")), (MAX_MATCHES, 1));
        let long = response.matches[0]
            .strings
            .iter()
            .find(|s| s.identifier == "$long");
        assert_eq!(long.unwrap().data.len(), MAX_MATCH_SIZE);
    }

    #[test]
    fn names_the_rules_even_if_the_rest_doesnt_fit() {
        let rule = |i| {
            format!(
                r#"rule r{i} {{ meta: m = "{}" strings: $a = /a{{200}}/ condition: $a }}"#,
                "m".repeat(400)
            )
        };
        let rules: String = (0..10).map(rule).collect();
        let response = scan(&rules, &[b'a'; 200], RESERVED + 2500);
        assert!(response.truncated);
        assert_eq!(response.matches.len(), 10);
        assert_eq!(response.matches[0].strings.len(), 1);
        assert!(response.matches[9].strings.is_empty());
        assert!(response.matches[9].metas.is_empty());
        assert_eq!(response.matches[9].rule, "r9");
    }

    #[test]
    fn limits_errors() {
        let error = RuleError {
            source_id: "a.yar".into(),
            line: 1,
            message: "x".repeat(100),
        };
        let mut response = LoadRulesResponse::default();
        add_errors(&mut response, vec![error; 1000], 4 << 10);
        assert!(response.truncated);
        assert!(!response.errors.is_empty());
        assert!(response.encoded_len() <= 4 << 10);
    }
}
