use std::collections::{BTreeMap, BTreeSet};

use fancy_regex::Regex;
use serde_json::{Value, json};

use super::{
    DEF, SC, WIN_DEF, WIN_FACTS, XmlNode, collected_record, oval_version, printable,
    push_fact_item, record_binding,
};

const DISPLAY_OBJECT: &str = "oval:ru.altx-soft.win:obj:48631";
const FILTERED_OBJECT: &str = "oval:ru.altx-soft.win:obj:47104";
const VERSION_OBJECT: &str = "oval:ru.altx-soft.win:obj:47105";
const NAME_STATE: &str = "oval:ru.altx-soft.win:ste:19534";
const KEY_VARIABLE: &str = "oval:ru.altx-soft.win:var:2898";
const UNINSTALL_PATTERN: &str = r"^Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\.*$";
const NAME_PATTERN: &str = r"^Microsoft Edge( Beta| Dev)?$";
const LOGICAL_UNINSTALL: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\";
const WOW_UNINSTALL: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\";
const DIRECT_UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\";

fn object<'a>(definitions: &'a XmlNode, identifier: &str) -> Option<&'a XmlNode> {
    definitions
        .child(DEF, "objects")?
        .children
        .iter()
        .find(|object| object.attribute("id") == identifier)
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

fn behavior(object: &XmlNode, index: usize) -> bool {
    leaf(
        object.children.get(index),
        WIN_DEF,
        "behaviors",
        "",
        &[("windows_view", "32_bit")],
    )
}

fn valid_shape(definitions: &XmlNode) -> bool {
    let Some(display) = object(definitions, DISPLAY_OBJECT) else {
        return false;
    };
    let Some(filtered) = object(definitions, FILTERED_OBJECT) else {
        return false;
    };
    let Some(version) = object(definitions, VERSION_OBJECT) else {
        return false;
    };
    let Some(set) = filtered.children.first() else {
        return false;
    };
    let name_state = definitions
        .child(DEF, "states")
        .into_iter()
        .flat_map(|states| &states.children)
        .find(|state| state.attribute("id") == NAME_STATE);
    let key_variable = definitions
        .child(DEF, "variables")
        .into_iter()
        .flat_map(|variables| &variables.children)
        .find(|variable| variable.attribute("id") == KEY_VARIABLE);
    display.is(WIN_DEF, "registry_object")
        && display.attribute("version") == "5"
        && display.children.len() == 4
        && behavior(display, 0)
        && leaf(
            display.children.get(1),
            WIN_DEF,
            "hive",
            "HKEY_LOCAL_MACHINE",
            &[],
        )
        && leaf(
            display.children.get(2),
            WIN_DEF,
            "key",
            UNINSTALL_PATTERN,
            &[("operation", "pattern match")],
        )
        && leaf(display.children.get(3), WIN_DEF, "name", "DisplayName", &[])
        && filtered.is(WIN_DEF, "registry_object")
        && filtered.attribute("version") == "2"
        && filtered.children.len() == 1
        && set.is(DEF, "set")
        && set.attributes.is_empty()
        && set.children.len() == 2
        && leaf(
            set.children.first(),
            DEF,
            "object_reference",
            DISPLAY_OBJECT,
            &[],
        )
        && leaf(
            set.children.get(1),
            DEF,
            "filter",
            NAME_STATE,
            &[("action", "include")],
        )
        && version.is(WIN_DEF, "registry_object")
        && version.attribute("version") == "1"
        && version.children.len() == 4
        && behavior(version, 0)
        && leaf(
            version.children.get(1),
            WIN_DEF,
            "hive",
            "HKEY_LOCAL_MACHINE",
            &[],
        )
        && leaf(
            version.children.get(2),
            WIN_DEF,
            "key",
            "",
            &[("var_ref", KEY_VARIABLE), ("var_check", "at least one")],
        )
        && leaf(
            version.children.get(3),
            WIN_DEF,
            "name",
            "DisplayVersion",
            &[],
        )
        && name_state.is_some_and(|state| {
            state.is(WIN_DEF, "registry_state")
                && state.children.len() == 1
                && leaf(
                    state.children.first(),
                    WIN_DEF,
                    "value",
                    NAME_PATTERN,
                    &[("operation", "pattern match")],
                )
        })
        && key_variable.is_some_and(|variable| {
            variable.is(DEF, "local_variable")
                && variable.attribute("datatype") == "string"
                && variable.children.len() == 1
                && leaf(
                    variable.children.first(),
                    DEF,
                    "object_component",
                    "",
                    &[("item_field", "key"), ("object_ref", FILTERED_OBJECT)],
                )
        })
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Install {
    key: String,
    name: String,
    version: Option<String>,
    view: String,
}

fn strip_ignore_ascii_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    value
        .get(..prefix.len())
        .filter(|start| start.eq_ignore_ascii_case(prefix))
        .map(|_| &value[prefix.len()..])
}

fn logical_uninstall_key(reference: &str, native_view: &str) -> Option<(String, String)> {
    let key = strip_ignore_ascii_case(reference, "HKEY_LOCAL_MACHINE\\")
        .or_else(|| strip_ignore_ascii_case(reference, "HKLM\\"))
        .unwrap_or(reference);
    let (suffix, view) = if let Some(suffix) = strip_ignore_ascii_case(key, WOW_UNINSTALL) {
        if native_view == "32_bit" {
            return None;
        }
        (suffix, "32_bit")
    } else {
        (strip_ignore_ascii_case(key, DIRECT_UNINSTALL)?, native_view)
    };
    if suffix.is_empty()
        || suffix.len() > 240
        || suffix.contains(['\\', '/', '\0'])
        || matches!(suffix, "." | "..")
        || suffix.chars().any(char::is_control)
    {
        return None;
    }
    Some((format!("{LOGICAL_UNINSTALL}{suffix}"), view.into()))
}

fn installs(report: &Value, native_view: &str) -> Vec<Install> {
    let mut unique = BTreeSet::new();
    for row in report["software"].as_array().into_iter().flatten() {
        if row["kind"].as_str() != Some("application") {
            continue;
        }
        let Some(name) = row["name"].as_str().filter(|name| printable(name)) else {
            continue;
        };
        let version = row["version"]
            .as_str()
            .filter(|version| oval_version(version))
            .map(str::to_owned);
        for evidence in row["evidence"].as_array().into_iter().flatten() {
            if evidence["source"].as_str() != Some("registry") {
                continue;
            }
            let Some(reference) = evidence["reference"].as_str() else {
                continue;
            };
            let Some((key, view)) = logical_uninstall_key(reference, native_view) else {
                continue;
            };
            unique.insert(Install {
                key,
                name: name.to_owned(),
                version: version.clone(),
                view,
            });
        }
    }
    unique.into_iter().collect()
}

fn push_display_rows(facts: &mut XmlNode, object: &XmlNode, rows: &[Install], flag: &str) {
    let mut record = collected_record(object, flag);
    if flag == "complete" {
        for install in rows {
            push_fact_item(
                facts,
                &mut record,
                WIN_FACTS,
                "registry_item",
                vec![
                    ("hive".into(), "HKEY_LOCAL_MACHINE".into()),
                    ("key".into(), install.key.clone()),
                    ("name".into(), "DisplayName".into()),
                    ("type".into(), "reg_sz".into()),
                    ("value".into(), install.name.clone()),
                    ("windows_view".into(), install.view.clone()),
                ],
            );
        }
    }
    facts
        .child_mut(SC, "collected_objects")
        .expect("created collected objects")
        .children
        .push(record);
}

fn versions_are_unambiguous(rows: &[Install]) -> bool {
    let mut versions = BTreeMap::<String, BTreeSet<String>>::new();
    for install in rows {
        let Some(version) = &install.version else {
            return false;
        };
        versions
            .entry(install.key.to_lowercase())
            .or_default()
            .insert(version.clone());
    }
    versions.values().all(|versions| versions.len() == 1)
}

pub(super) fn merge(
    facts: &mut XmlNode,
    definitions: &XmlNode,
    report: &Value,
    native_view: &str,
    observations: &mut BTreeMap<String, (Value, Value)>,
) {
    if !valid_shape(definitions) {
        return;
    }
    let complete = report
        .pointer("/software_coverage/registry/status")
        .and_then(Value::as_str)
        == Some("complete");
    if !complete {
        for identifier in [DISPLAY_OBJECT, FILTERED_OBJECT, VERSION_OBJECT] {
            push_display_rows(
                facts,
                object(definitions, identifier).unwrap(),
                &[],
                "incomplete",
            );
        }
        return;
    }

    let rows = installs(report, native_view)
        .into_iter()
        .filter(|install| install.view == "32_bit")
        .collect::<Vec<_>>();
    let name_pattern = Regex::new(NAME_PATTERN).expect("pinned Edge name pattern");
    let filtered = rows
        .iter()
        .filter(|install| name_pattern.is_match(&install.name).unwrap_or(false))
        .cloned()
        .collect::<Vec<_>>();
    let collected_display = facts
        .child(SC, "collected_objects")
        .into_iter()
        .flat_map(|objects| objects.children(SC, "object"))
        .any(|record| record.attribute("id") == DISPLAY_OBJECT);
    if !collected_display {
        push_display_rows(
            facts,
            object(definitions, DISPLAY_OBJECT).unwrap(),
            &rows,
            if rows.is_empty() {
                "does not exist"
            } else {
                "complete"
            },
        );
    }
    push_display_rows(
        facts,
        object(definitions, FILTERED_OBJECT).unwrap(),
        &filtered,
        if filtered.is_empty() {
            "does not exist"
        } else {
            "complete"
        },
    );
    if filtered.is_empty() {
        push_display_rows(
            facts,
            object(definitions, VERSION_OBJECT).unwrap(),
            &[],
            "does not exist",
        );
        observations.insert(
            FILTERED_OBJECT.into(),
            (
                json!({"kind":"registry_set"}),
                json!({"status":"does not exist", "keys":[]}),
            ),
        );
        return;
    }
    observations.insert(
        FILTERED_OBJECT.into(),
        (
            json!({"kind":"registry_set"}),
            json!({
                "status":"complete",
                "keys":filtered.iter().map(|install| install.key.clone()).collect::<Vec<_>>(),
            }),
        ),
    );

    let unambiguous = versions_are_unambiguous(&filtered);
    let mut record = collected_record(
        object(definitions, VERSION_OBJECT).unwrap(),
        if unambiguous {
            "complete"
        } else {
            "incomplete"
        },
    );
    if unambiguous {
        let mut unique = BTreeMap::<String, &Install>::new();
        for install in &filtered {
            unique.entry(install.key.to_lowercase()).or_insert(install);
        }
        for install in unique.into_values() {
            record_binding(&mut record, KEY_VARIABLE, &install.key);
            push_fact_item(
                facts,
                &mut record,
                WIN_FACTS,
                "registry_item",
                vec![
                    ("hive".into(), "HKEY_LOCAL_MACHINE".into()),
                    ("key".into(), install.key.clone()),
                    ("name".into(), "DisplayVersion".into()),
                    ("type".into(), "reg_sz".into()),
                    (
                        "value".into(),
                        install.version.clone().expect("checked DisplayVersion"),
                    ),
                    ("windows_view".into(), install.view.clone()),
                ],
            );
        }
    }
    facts
        .child_mut(SC, "collected_objects")
        .expect("created collected objects")
        .children
        .push(record);
}
