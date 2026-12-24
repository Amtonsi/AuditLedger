use std::collections::BTreeMap;

use fancy_regex::Regex;
use serde_json::Value;

use super::{
    DEF, IND_DEF, IND_FACTS, SC, WIN_DEF, WIN_FACTS, XmlNode, collected_record, push_fact_item,
    record_binding, safe_textfile_path,
};

const PROFILE_OBJECT: &str = "oval:ru.altx-soft.win:obj:51173";
const FILE_OBJECT: &str = "oval:ru.altx-soft.win:obj:53364";
const TEXT_OBJECT: &str = "oval:ru.altx-soft.win:obj:53365";
const FILE_VARIABLE: &str = "oval:ru.altx-soft.win:var:4734";
const TEXT_VARIABLE: &str = "oval:ru.altx-soft.win:var:4735";
const FILE_SUFFIX: &str = r"\AppData\Roaming\Composer\vendor\composer\installed.json";
const PATTERN: &str = r#""name": ".+?",[\r\s]+?"version".+?[\r\s]+?"version_normalized": "(.*?)""#;
const MAX_SCOPED_FILES: usize = 32;
const MAX_PACKAGES: usize = 1024;
const MAX_ROWS: usize = 128;
const MAX_JSON_DEPTH: usize = 64;
const MAX_LINES: usize = 8192;
const MAX_CONTENT_BYTES: usize = 4 * 1024 * 1024;

fn object<'a>(definitions: &'a XmlNode, identifier: &str) -> Option<&'a XmlNode> {
    definitions
        .child(DEF, "objects")?
        .children
        .iter()
        .find(|object| object.attribute("id") == identifier)
}

fn variable<'a>(definitions: &'a XmlNode, identifier: &str) -> Option<&'a XmlNode> {
    definitions
        .child(DEF, "variables")?
        .children
        .iter()
        .find(|variable| variable.attribute("id") == identifier)
}

fn leaf(
    node: Option<&XmlNode>,
    namespace: &str,
    name: &str,
    text: &str,
    attributes: &[(&str, &str)],
) -> bool {
    node.is_some_and(|node| {
        node.is(namespace, name)
            && node.text == text
            && node.children.is_empty()
            && node.attributes.len() == attributes.len()
            && attributes
                .iter()
                .all(|(key, value)| node.attribute(key) == *value)
    })
}

fn component(node: Option<&XmlNode>, object_ref: &str, item_field: &str) -> bool {
    node.is_some_and(|node| {
        node.is(DEF, "object_component")
            && node.children.is_empty()
            && node.attributes.len() == 2
            && node.attribute("object_ref") == object_ref
            && node.attribute("item_field") == item_field
    })
}

fn valid_shape(definitions: &XmlNode) -> bool {
    let Some(profile) = object(definitions, PROFILE_OBJECT) else {
        return false;
    };
    let Some(file) = object(definitions, FILE_OBJECT) else {
        return false;
    };
    let Some(text) = object(definitions, TEXT_OBJECT) else {
        return false;
    };
    let Some(file_variable) = variable(definitions, FILE_VARIABLE) else {
        return false;
    };
    let Some(text_variable) = variable(definitions, TEXT_VARIABLE) else {
        return false;
    };
    let file_concat = file_variable.children.first();
    profile.is(WIN_DEF, "registry_object")
        && profile.attribute("version") == "1"
        && profile.children.len() == 4
        && leaf(
            profile.children.first(),
            WIN_DEF,
            "behaviors",
            "",
            &[("recurse_direction", "down"), ("max_depth", "1")],
        )
        && leaf(
            profile.children.get(1),
            WIN_DEF,
            "hive",
            "HKEY_LOCAL_MACHINE",
            &[],
        )
        && leaf(
            profile.children.get(2),
            WIN_DEF,
            "key",
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList",
            &[],
        )
        && leaf(
            profile.children.get(3),
            WIN_DEF,
            "name",
            "ProfileImagePath",
            &[],
        )
        && file.is(WIN_DEF, "file_object")
        && file.attribute("version") == "1"
        && file.children.len() == 1
        && leaf(
            file.children.first(),
            WIN_DEF,
            "filepath",
            "",
            &[("var_ref", FILE_VARIABLE), ("var_check", "at least one")],
        )
        && text.is(IND_DEF, "textfilecontent54_object")
        && text.attribute("version") == "1"
        && text.children.len() == 3
        && leaf(
            text.children.first(),
            IND_DEF,
            "filepath",
            "",
            &[("var_ref", TEXT_VARIABLE), ("var_check", "at least one")],
        )
        && leaf(
            text.children.get(1),
            IND_DEF,
            "pattern",
            PATTERN,
            &[("operation", "pattern match")],
        )
        && leaf(
            text.children.get(2),
            IND_DEF,
            "instance",
            "1",
            &[("datatype", "int"), ("operation", "greater than or equal")],
        )
        && file_variable.is(DEF, "local_variable")
        && file_variable.attribute("version") == "1"
        && file_variable.attribute("datatype") == "string"
        && file_variable.children.len() == 1
        && file_concat.is_some_and(|concat| {
            concat.is(DEF, "concat")
                && concat.attributes.is_empty()
                && concat.children.len() == 2
                && component(concat.children.first(), PROFILE_OBJECT, "value")
                && leaf(
                    concat.children.get(1),
                    DEF,
                    "literal_component",
                    FILE_SUFFIX,
                    &[],
                )
        })
        && text_variable.is(DEF, "local_variable")
        && text_variable.attribute("version") == "1"
        && text_variable.attribute("datatype") == "string"
        && text_variable.children.len() == 1
        && component(text_variable.children.first(), FILE_OBJECT, "filepath")
}

#[derive(Clone)]
struct ScopedEvidence {
    path: String,
    observation: Value,
    conflict: bool,
}

fn scoped_evidence(report: &Value) -> Option<Vec<ScopedEvidence>> {
    let rows = report["textfilecontent54"].as_object()?;
    let mut scoped = BTreeMap::<String, ScopedEvidence>::new();
    for (path, observation) in rows {
        if path.len() <= FILE_SUFFIX.len()
            || !path[path.len() - FILE_SUFFIX.len()..].eq_ignore_ascii_case(FILE_SUFFIX)
            || !safe_textfile_path(path)
        {
            continue;
        }
        let entry = scoped
            .entry(path.to_lowercase())
            .or_insert_with(|| ScopedEvidence {
                path: path.clone(),
                observation: observation.clone(),
                conflict: false,
            });
        if entry.observation != *observation {
            entry.conflict = true;
        }
    }
    Some(scoped.into_values().collect())
}

struct PackageScanner<'a> {
    input: &'a str,
    position: usize,
}

impl<'a> PackageScanner<'a> {
    fn new(input: &'a str) -> Self {
        Self { input, position: 0 }
    }

    fn remaining(&self) -> &'a str {
        &self.input[self.position..]
    }

    fn byte(&self) -> Option<u8> {
        self.remaining().as_bytes().first().copied()
    }

    fn whitespace(&mut self) {
        while matches!(self.byte(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.position += 1;
        }
    }

    fn consume(&mut self, expected: u8) -> bool {
        self.whitespace();
        if self.byte() == Some(expected) {
            self.position += 1;
            true
        } else {
            false
        }
    }

    fn string(&mut self) -> bool {
        self.whitespace();
        if self.byte() != Some(b'"') {
            return false;
        }
        self.position += 1;
        while let Some(byte) = self.byte() {
            match byte {
                b'"' => {
                    self.position += 1;
                    return true;
                }
                b'\\' => {
                    self.position += 1;
                    let Some(escape) = self.byte() else {
                        return false;
                    };
                    self.position += 1;
                    if escape == b'u' {
                        for _ in 0..4 {
                            let Some(hex) = self.byte() else {
                                return false;
                            };
                            if !hex.is_ascii_hexdigit() {
                                return false;
                            }
                            self.position += 1;
                        }
                    } else if !matches!(
                        escape,
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't'
                    ) {
                        return false;
                    }
                }
                0x00..=0x1f => return false,
                _ => self.position += 1,
            }
        }
        false
    }

    fn number(&mut self) -> bool {
        self.whitespace();
        let start = self.position;
        if self.byte() == Some(b'-') {
            self.position += 1;
        }
        match self.byte() {
            Some(b'0') => {
                self.position += 1;
                if self.byte().is_some_and(|byte| byte.is_ascii_digit()) {
                    return false;
                }
            }
            Some(b'1'..=b'9') => {
                self.position += 1;
                while self.byte().is_some_and(|byte| byte.is_ascii_digit()) {
                    self.position += 1;
                }
            }
            _ => {
                self.position = start;
                return false;
            }
        }
        if self.byte() == Some(b'.') {
            self.position += 1;
            let digits = self.position;
            while self.byte().is_some_and(|byte| byte.is_ascii_digit()) {
                self.position += 1;
            }
            if self.position == digits {
                self.position = start;
                return false;
            }
        }
        if matches!(self.byte(), Some(b'e' | b'E')) {
            self.position += 1;
            if matches!(self.byte(), Some(b'+' | b'-')) {
                self.position += 1;
            }
            let digits = self.position;
            while self.byte().is_some_and(|byte| byte.is_ascii_digit()) {
                self.position += 1;
            }
            if self.position == digits {
                self.position = start;
                return false;
            }
        }
        true
    }

    fn value(&mut self, depth: usize) -> bool {
        if depth > MAX_JSON_DEPTH {
            return false;
        }
        self.whitespace();
        match self.byte() {
            Some(b'"') => self.string(),
            Some(b'{') => {
                self.position += 1;
                self.whitespace();
                if self.byte() == Some(b'}') {
                    self.position += 1;
                    return true;
                }
                loop {
                    if !self.string() || !self.consume(b':') || !self.value(depth + 1) {
                        return false;
                    }
                    self.whitespace();
                    match self.byte() {
                        Some(b',') => self.position += 1,
                        Some(b'}') => {
                            self.position += 1;
                            return true;
                        }
                        _ => return false,
                    }
                }
            }
            Some(b'[') => {
                self.position += 1;
                self.whitespace();
                if self.byte() == Some(b']') {
                    self.position += 1;
                    return true;
                }
                loop {
                    if !self.value(depth + 1) {
                        return false;
                    }
                    self.whitespace();
                    match self.byte() {
                        Some(b',') => self.position += 1,
                        Some(b']') => {
                            self.position += 1;
                            return true;
                        }
                        _ => return false,
                    }
                }
            }
            Some(b't') if self.remaining().starts_with("true") => {
                self.position += 4;
                true
            }
            Some(b'f') if self.remaining().starts_with("false") => {
                self.position += 5;
                true
            }
            Some(b'n') if self.remaining().starts_with("null") => {
                self.position += 4;
                true
            }
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => false,
        }
    }

    fn package_array(&mut self) -> Option<Vec<&'a str>> {
        if !self.consume(b'[') {
            return None;
        }
        let mut records = Vec::new();
        self.whitespace();
        if self.byte() == Some(b']') {
            self.position += 1;
            return Some(records);
        }
        loop {
            self.whitespace();
            let start = self.position;
            if self.byte() != Some(b'{') || !self.value(0) {
                return None;
            }
            if records.len() >= MAX_PACKAGES {
                return None;
            }
            records.push(&self.input[start..self.position]);
            self.whitespace();
            match self.byte() {
                Some(b',') => self.position += 1,
                Some(b']') => {
                    self.position += 1;
                    return Some(records);
                }
                _ => return None,
            }
        }
    }

    fn packages(&mut self) -> Option<Vec<&'a str>> {
        self.whitespace();
        let records = match self.byte() {
            Some(b'[') => self.package_array()?,
            Some(b'{') => {
                self.position += 1;
                let mut records = None;
                self.whitespace();
                if self.byte() == Some(b'}') {
                    self.position += 1;
                } else {
                    loop {
                        self.whitespace();
                        let key_start = self.position;
                        if !self.string() {
                            return None;
                        }
                        let key = &self.input[key_start..self.position];
                        if !self.consume(b':') {
                            return None;
                        }
                        if key == r#""packages""# {
                            if records.is_some() {
                                return None;
                            }
                            records = Some(self.package_array()?);
                        } else if !self.value(0) {
                            return None;
                        }
                        self.whitespace();
                        match self.byte() {
                            Some(b',') => self.position += 1,
                            Some(b'}') => {
                                self.position += 1;
                                break;
                            }
                            _ => return None,
                        }
                    }
                }
                records.unwrap_or_default()
            }
            _ => return None,
        };
        self.whitespace();
        (self.position == self.input.len()).then_some(records)
    }
}

fn content(evidence: &Value) -> Option<String> {
    let lines = evidence["lines"].as_array()?;
    if lines.len() > MAX_LINES {
        return None;
    }
    let mut content = String::new();
    for (index, line) in lines.iter().enumerate() {
        if index > 0 {
            content.push('\n');
        }
        content.push_str(line.as_str()?);
        if content.len() > MAX_CONTENT_BYTES {
            return None;
        }
    }
    Some(content)
}

fn unavailable(observation: &Value) -> bool {
    observation["status"].as_str() != Some("complete")
        && observation["status"].as_str() != Some("absent")
}

pub(super) fn merge(facts: &mut XmlNode, definitions: &XmlNode, report: &Value, native_view: &str) {
    if !valid_shape(definitions) {
        return;
    }
    let Some(paths) = scoped_evidence(report) else {
        return;
    };
    if paths.is_empty() {
        return;
    }
    let file = object(definitions, FILE_OBJECT).expect("validated Composer file object");
    let text = object(definitions, TEXT_OBJECT).expect("validated Composer text object");
    let mut file_incomplete = paths.len() > MAX_SCOPED_FILES
        || paths
            .iter()
            .any(|entry| entry.conflict || unavailable(&entry.observation));
    if paths.iter().any(|entry| {
        entry.observation["status"].as_str() == Some("complete")
            && content(&entry.observation).is_none()
    }) {
        file_incomplete = true;
    }
    let existing = paths
        .iter()
        .filter(|entry| entry.observation["status"].as_str() == Some("complete"))
        .collect::<Vec<_>>();
    let mut file_record = collected_record(
        file,
        if file_incomplete {
            "incomplete"
        } else if existing.is_empty() {
            "does not exist"
        } else {
            "complete"
        },
    );
    if !file_incomplete {
        for entry in &existing {
            let directory = entry
                .path
                .rsplit_once('\\')
                .map(|(parent, _)| parent)
                .unwrap_or("");
            push_fact_item(
                facts,
                &mut file_record,
                WIN_FACTS,
                "file_item",
                vec![
                    ("filepath".into(), entry.path.clone()),
                    ("path".into(), directory.to_owned()),
                    ("filename".into(), "installed.json".into()),
                    ("windows_view".into(), native_view.into()),
                ],
            );
        }
    }
    for entry in &paths {
        record_binding(&mut file_record, FILE_VARIABLE, &entry.path);
    }
    facts
        .child_mut(SC, "collected_objects")
        .expect("created collected objects")
        .children
        .push(file_record);

    let expression = match Regex::new(PATTERN) {
        Ok(expression) => expression,
        Err(_) => return,
    };
    let mut rows = Vec::new();
    let mut text_incomplete = file_incomplete;
    if !text_incomplete {
        for entry in &existing {
            let Some(content) = content(&entry.observation) else {
                text_incomplete = true;
                break;
            };
            let Some(records) = PackageScanner::new(&content).packages() else {
                text_incomplete = true;
                break;
            };
            for record in records {
                let captures = match expression.captures(record) {
                    Ok(Some(captures)) => captures,
                    Ok(None) => continue,
                    Err(_) => {
                        text_incomplete = true;
                        break;
                    }
                };
                let (Some(matched), Some(version)) = (captures.get(0), captures.get(1)) else {
                    text_incomplete = true;
                    break;
                };
                if rows.len() >= MAX_ROWS {
                    text_incomplete = true;
                    break;
                }
                let directory = entry
                    .path
                    .rsplit_once('\\')
                    .map(|(parent, _)| parent)
                    .unwrap_or("");
                rows.push((
                    entry.path.clone(),
                    directory.to_owned(),
                    matched.as_str().to_owned(),
                    version.as_str().to_owned(),
                ));
            }
            if text_incomplete {
                break;
            }
        }
    }
    let mut text_record = collected_record(
        text,
        if text_incomplete {
            "incomplete"
        } else if rows.is_empty() {
            "does not exist"
        } else {
            "complete"
        },
    );
    for entry in &paths {
        record_binding(&mut text_record, TEXT_VARIABLE, &entry.path);
    }
    if !text_incomplete {
        for (index, (path, directory, matched, version)) in rows.into_iter().enumerate() {
            push_fact_item(
                facts,
                &mut text_record,
                IND_FACTS,
                "textfilecontent_item",
                vec![
                    ("filepath".into(), path),
                    ("path".into(), directory),
                    ("filename".into(), "installed.json".into()),
                    ("pattern".into(), PATTERN.into()),
                    ("instance".into(), (index + 1).to_string()),
                    ("text".into(), matched),
                    ("subexpression".into(), version),
                ],
            );
        }
    }
    facts
        .child_mut(SC, "collected_objects")
        .expect("created collected objects")
        .children
        .push(text_record);
}
