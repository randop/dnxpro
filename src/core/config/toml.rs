//! Minimal bounded TOML-subset parser (plan section 4: TOML, parsed once at
//! startup/reload; hand-rolled per the 50-lines-over-a-dependency rule).
//!
//! Accepted grammar per line (comments with `#` outside strings):
//!
//! ```text
//! [section]
//! key = "string"
//! key = 42
//! key = true
//! key = ["a", "b"]
//! ```
//!
//! Malformed lines are errors with the line number; nothing unbounded is
//! accepted: strings cap at 4 KiB, arrays at 128 elements.

/// Configuration failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// Syntax error at a line.
    Syntax {
        /// 1-based line number.
        line: usize,
        /// Problem description.
        what: String,
    },
    /// Semantic validation failure.
    Invalid(String),
}

impl core::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ConfigError::Syntax { line, what } => write!(f, "line {line}: {what}"),
            ConfigError::Invalid(why) => write!(f, "invalid config: {why}"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// A raw parsed value from the TOML subset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// Quoted string.
    Str(String),
    /// Integer.
    Int(i64),
    /// Boolean.
    Bool(bool),
    /// Array of strings.
    StrList(Vec<String>),
}

use std::collections::BTreeMap;

/// A parsed section table (ordered by key for determinism).
pub type Table = BTreeMap<String, Value>;

/// One parsed row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Row {
    /// `[section]` header.
    Section(String),
    /// `key = value` line.
    KeyValue(String, Value),
}

/// Parses text into rows.
///
/// # Errors
/// Returns a config syntax error for the first malformed line.
pub fn parse(text: &str) -> Result<Vec<Row>, ConfigError> {
    let mut rows = Vec::new();
    let mut tables = std::collections::BTreeSet::new();
    let mut keys = std::collections::BTreeSet::new();
    for (index, raw_line) in text.lines().enumerate() {
        let line_no = index + 1;
        let line = strip_comment(raw_line).trim().to_owned();
        if line.is_empty() {
            continue;
        }
        if let Some(section) = line.strip_prefix('[') {
            let name = section
                .strip_suffix(']')
                .ok_or_else(|| ConfigError::Syntax {
                    line: line_no,
                    what: "unterminated section header".into(),
                })?;
            let name = name.trim().to_owned();
            if name.is_empty() {
                return Err(ConfigError::Syntax {
                    line: line_no,
                    what: "empty section name".into(),
                });
            }
            if !tables.insert(name.clone()) {
                return Err(ConfigError::Syntax {
                    line: line_no,
                    what: format!("duplicate section {name}"),
                });
            }
            keys.clear();
            rows.push(Row::Section(name));
            continue;
        }
        let (key, rest) = line.split_once('=').ok_or_else(|| ConfigError::Syntax {
            line: line_no,
            what: "expected key = value".into(),
        })?;
        let key = key.trim().to_owned();
        if key.is_empty() {
            return Err(ConfigError::Syntax {
                line: line_no,
                what: "empty key".into(),
            });
        }
        if !keys.insert(key.clone()) {
            return Err(ConfigError::Syntax {
                line: line_no,
                what: format!("duplicate key {key}"),
            });
        }
        let value = parse_value(rest.trim(), line_no)?;
        rows.push(Row::KeyValue(key, value));
    }
    Ok(rows)
}

/// Converts parsed rows into section tables (a bare `key = value` before
/// any section lands in the `default` section).
#[must_use]
pub fn into_sections(rows: &[Row]) -> Vec<(String, Table)> {
    let mut sections: Vec<(String, Table)> = Vec::new();
    let mut current = String::from("default");
    for row in rows {
        match row {
            Row::Section(name) => {
                current = name.clone();
                sections.push((name.clone(), Table::new()));
            }
            Row::KeyValue(key, value) => match sections.last_mut() {
                Some((head, table)) if *head == current => {
                    table.insert(key.clone(), value.clone());
                }
                _ => {
                    let mut table = Table::new();
                    table.insert(key.clone(), value.clone());
                    sections.push((current.clone(), table));
                }
            },
        }
    }
    sections
}

fn strip_comment(line: &str) -> &str {
    let mut in_string = false;
    for (index, ch) in line.char_indices() {
        match ch {
            '"' => in_string = !in_string,
            '#' if !in_string => return &line[..index],
            _ => {}
        }
    }
    line
}

fn parse_value(text: &str, line_no: usize) -> Result<Value, ConfigError> {
    if let Some(stripped) = text.strip_prefix('"') {
        let end = stripped.find('"').ok_or_else(|| ConfigError::Syntax {
            line: line_no,
            what: "unterminated string".into(),
        })?;
        if !stripped
            .get(end.saturating_add(1)..)
            .is_some_and(str::is_empty)
        {
            return Err(ConfigError::Syntax {
                line: line_no,
                what: "trailing string data".into(),
            });
        }
        let inner = &stripped[..end];
        if inner.len() > 4096 {
            return Err(ConfigError::Syntax {
                line: line_no,
                what: "string over the 4 KiB cap".into(),
            });
        }
        return Ok(Value::Str(inner.to_owned()));
    }
    if let Some(rest) = text.strip_prefix('[') {
        let end = rest.strip_suffix(']').ok_or_else(|| ConfigError::Syntax {
            line: line_no,
            what: "unterminated array".into(),
        })?;
        let mut out = Vec::new();
        let mut rest = end.trim();
        let bad = || ConfigError::Syntax {
            line: line_no,
            what: "expected comma-separated quoted strings within limits".into(),
        };
        while !rest.is_empty() {
            let (item, tail) = rest
                .strip_prefix('"')
                .and_then(|v| v.split_once('"'))
                .ok_or_else(bad)?;
            if item.len() > 4096 || out.len() >= 128 {
                return Err(bad());
            }
            out.push(item.to_owned());
            rest = tail.trim_start();
            if rest.is_empty() {
                break;
            }
            rest = rest.strip_prefix(',').ok_or_else(bad)?.trim_start();
        }
        return Ok(Value::StrList(out));
    }
    if text == "true" {
        return Ok(Value::Bool(true));
    }
    if text == "false" {
        return Ok(Value::Bool(false));
    }
    if let Ok(int) = text.parse::<i64>() {
        return Ok(Value::Int(int));
    }
    Err(ConfigError::Syntax {
        line: line_no,
        what: format!("cannot parse value {text:?}"),
    })
}

/// Trait alias for the section lookup the config model uses.
pub trait Sections {
    /// Look up a section table.
    fn get(&self, name: &str) -> Option<&Table>;
}

impl Sections for [(String, Table)] {
    fn get(&self, name: &str) -> Option<&Table> {
        self.iter()
            .find(|(section, _)| section == name)
            .map(|(_, table)| table)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sections_strings_arrays_ints_bools() {
        let text = r#"
# comment
[server]
listeners = ["a", "b"] # trailing comment
max_inflight = 32
domain_needed = true

[upstream]
servers = ["10.0.0.1"]
"#;
        let rows = parse(text).expect("parses");
        let sections = into_sections(&rows);
        let server = sections
            .iter()
            .find(|(name, _)| name == "server")
            .map(|(_, table)| table)
            .expect("server section");
        assert!(matches!(
            server.get("listeners"),
            Some(Value::StrList(list)) if list.len() == 2
        ));
        assert!(matches!(server.get("max_inflight"), Some(Value::Int(32))));
        assert!(matches!(
            server.get("domain_needed"),
            Some(Value::Bool(true))
        ));
    }

    #[test]
    fn malformed_lines_report_line_numbers() {
        let text = "[server]\nlisteners = \"oops\n";
        let err = parse(text).expect_err("unterminated string must fail");
        match err {
            ConfigError::Syntax { line, .. } => assert_eq!(line, 2, "error line number"),
            other => panic!("expected syntax error, got {other:?}"),
        }
    }
}
