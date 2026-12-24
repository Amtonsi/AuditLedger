use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use super::{
    DEF, IND_DEF, SC, WIN_DEF, WIN_FACTS, XmlNode, collected_record, push_fact_item,
    record_binding, safe_textfile_path, snapshot_variable_values,
};

const DISPLAY_OBJECT: &str = "oval:ru.altx-soft.win:obj:48631";
const FILTERED_OBJECT: &str = "oval:ru.altx-soft.win:obj:45656";
const LOCATION_OBJECT: &str = "oval:ru.altx-soft.win:obj:45658";
const VERSION_OBJECT: &str = "oval:ru.altx-soft.win:obj:45657";
const BUILD_OBJECT: &str = "oval:ru.altx-soft.win:obj:45659";
const VARIABLE_OBJECT: &str = "oval:ru.altx-soft.win:obj:45660";
const NAME_STATE: &str = "oval:ru.altx-soft.win:ste:14985";
const BOUNDARY_STATES: [(&str, &str); 4] = [
    ("oval:ru.altx-soft.win:ste:41619", "6.1.6114"),
    ("oval:ru.altx-soft.win:ste:53217", "6.4.6401"),
    ("oval:ru.altx-soft.win:ste:51186", "6.4.6402"),
    ("oval:ru.altx-soft.win:ste:63082", "6.5.6511"),
];
const PATH_VARIABLE: &str = "oval:ru.altx-soft.win:var:2350";
const KEY_VARIABLE: &str = "oval:ru.altx-soft.win:var:2351";
const VERSION_VARIABLE: &str = "oval:ru.altx-soft.win:var:2352";
const VERSION_PATTERN: &str = r"^[\w\W]*?product.version=(.*?)\n[\w\W]*$";
const BUILD_PATTERN: &str = r"^[\w\W]*?product.build_number=(.*?)\n[\w\W]*$";
const UNINSTALL_PATTERN: &str = r"^Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\.*$";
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

fn variable<'a>(definitions: &'a XmlNode, identifier: &str) -> Option<&'a XmlNode> {
    definitions
        .child(DEF, "variables")?
        .children
        .iter()
        .find(|variable| variable.attribute("id") == identifier)
}

fn state<'a>(definitions: &'a XmlNode, identifier: &str) -> Option<&'a XmlNode> {
    definitions
        .child(DEF, "states")?
        .children
        .iter()
        .find(|state| state.attribute("id") == identifier)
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

fn valid_display_object(object: &XmlNode) -> bool {
    object.is(WIN_DEF, "registry_object")
        && object.attribute("version") == "5"
        && object.children.len() == 4
        && behavior(object, 0)
        && leaf(
            object.children.get(1),
            WIN_DEF,
            "hive",
            "HKEY_LOCAL_MACHINE",
            &[],
        )
        && leaf(
            object.children.get(2),
            WIN_DEF,
            "key",
            UNINSTALL_PATTERN,
            &[("operation", "pattern match")],
        )
        && leaf(object.children.get(3), WIN_DEF, "name", "DisplayName", &[])
}

fn valid_filtered_object(object: &XmlNode) -> bool {
    let Some(set) = object.children.first() else {
        return false;
    };
    object.is(WIN_DEF, "registry_object")
        && object.attribute("version") == "2"
        && object.children.len() == 1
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
}

fn valid_location_object(object: &XmlNode) -> bool {
    object.is(WIN_DEF, "registry_object")
        && object.attribute("version") == "1"
        && object.children.len() == 4
        && behavior(object, 0)
        && leaf(
            object.children.get(1),
            WIN_DEF,
            "hive",
            "HKEY_LOCAL_MACHINE",
            &[],
        )
        && leaf(
            object.children.get(2),
            WIN_DEF,
            "key",
            "",
            &[("var_ref", KEY_VARIABLE), ("var_check", "at least one")],
        )
        && leaf(
            object.children.get(3),
            WIN_DEF,
            "name",
            "InstallLocation",
            &[],
        )
}

fn valid_text_object(object: &XmlNode, build: bool) -> bool {
    let (version, identifier, pattern) = if build {
        ("2", BUILD_OBJECT, BUILD_PATTERN)
    } else {
        ("1", VERSION_OBJECT, VERSION_PATTERN)
    };
    object.is(IND_DEF, "textfilecontent54_object")
        && object.attribute("id") == identifier
        && object.attribute("version") == version
        && object.children.len() == 4
        && leaf(
            object.children.first(),
            IND_DEF,
            "path",
            "",
            &[("var_ref", PATH_VARIABLE), ("var_check", "at least one")],
        )
        && leaf(
            object.children.get(1),
            IND_DEF,
            "filename",
            "product.conf",
            &[],
        )
        && leaf(
            object.children.get(2),
            IND_DEF,
            "pattern",
            pattern,
            &[("operation", "pattern match")],
        )
        && leaf(
            object.children.get(3),
            IND_DEF,
            "instance",
            "1",
            &[("datatype", "int")],
        )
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

fn valid_variables(definitions: &XmlNode) -> bool {
    let Some(path) = variable(definitions, PATH_VARIABLE) else {
        return false;
    };
    let Some(key) = variable(definitions, KEY_VARIABLE) else {
        return false;
    };
    let Some(version) = variable(definitions, VERSION_VARIABLE) else {
        return false;
    };
    let path_concat = path.children.first();
    let version_concat = version.children.first();
    path.attribute("datatype") == "string"
        && path.children.len() == 1
        && path_concat.is_some_and(|concat| {
            concat.is(DEF, "concat")
                && concat.attributes.is_empty()
                && concat.children.len() == 2
                && component(concat.children.first(), LOCATION_OBJECT, "value")
                && leaf(
                    concat.children.get(1),
                    DEF,
                    "literal_component",
                    r"\conf",
                    &[],
                )
        })
        && key.attribute("datatype") == "string"
        && key.children.len() == 1
        && component(key.children.first(), FILTERED_OBJECT, "key")
        && version.attribute("datatype") == "string"
        && version.children.len() == 1
        && version_concat.is_some_and(|concat| {
            concat.is(DEF, "concat")
                && concat.attributes.is_empty()
                && concat.children.len() == 3
                && component(concat.children.first(), VERSION_OBJECT, "subexpression")
                && leaf(concat.children.get(1), DEF, "literal_component", ".", &[])
                && component(concat.children.get(2), BUILD_OBJECT, "subexpression")
        })
}

fn valid_boundary_states(definitions: &XmlNode) -> bool {
    BOUNDARY_STATES.iter().all(|(identifier, boundary)| {
        state(definitions, identifier).is_some_and(|state| {
            state.is(IND_DEF, "variable_state")
                && state.attribute("version") == "1"
                && state.children.len() == 1
                && leaf(
                    state.children.first(),
                    IND_DEF,
                    "value",
                    boundary,
                    &[
                        ("datatype", "version"),
                        ("entity_check", "at least one"),
                        ("operation", "less than"),
                    ],
                )
        })
    })
}

fn valid_shape(definitions: &XmlNode) -> bool {
    let Some(display) = object(definitions, DISPLAY_OBJECT) else {
        return false;
    };
    let Some(filtered) = object(definitions, FILTERED_OBJECT) else {
        return false;
    };
    let Some(location) = object(definitions, LOCATION_OBJECT) else {
        return false;
    };
    let Some(version) = object(definitions, VERSION_OBJECT) else {
        return false;
    };
    let Some(build) = object(definitions, BUILD_OBJECT) else {
        return false;
    };
    let Some(variable_object) = object(definitions, VARIABLE_OBJECT) else {
        return false;
    };
    let Some(name_state) = state(definitions, NAME_STATE) else {
        return false;
    };
    valid_display_object(display)
        && valid_filtered_object(filtered)
        && valid_location_object(location)
        && valid_text_object(version, false)
        && valid_text_object(build, true)
        && variable_object.is(IND_DEF, "variable_object")
        && variable_object.attribute("version") == "1"
        && variable_object.children.len() == 1
        && leaf(
            variable_object.children.first(),
            IND_DEF,
            "var_ref",
            VERSION_VARIABLE,
            &[],
        )
        && name_state.is(WIN_DEF, "registry_state")
        && name_state.attribute("version") == "1"
        && name_state.children.len() == 1
        && leaf(
            name_state.children.first(),
            WIN_DEF,
            "value",
            "ADSelfService Plus",
            &[],
        )
        && valid_boundary_states(definitions)
        && valid_variables(definitions)
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Install {
    key: String,
    name: String,
    location: Option<String>,
}

fn strip_ignore_ascii_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    value
        .get(..prefix.len())
        .filter(|start| start.eq_ignore_ascii_case(prefix))
        .map(|_| &value[prefix.len()..])
}

fn logical_uninstall_key(reference: &str, native_view: &str) -> Option<String> {
    let key = strip_ignore_ascii_case(reference, "HKEY_LOCAL_MACHINE\\")
        .or_else(|| strip_ignore_ascii_case(reference, "HKLM\\"))
        .unwrap_or(reference);
    let suffix = if let Some(suffix) = strip_ignore_ascii_case(key, WOW_UNINSTALL) {
        suffix
    } else if native_view == "32_bit" {
        strip_ignore_ascii_case(key, DIRECT_UNINSTALL)?
    } else {
        return None;
    };
    if suffix.is_empty()
        || suffix.len() > 240
        || suffix.contains(['\\', '/', '\0'])
        || matches!(suffix, "." | "..")
        || suffix.chars().any(char::is_control)
    {
        return None;
    }
    Some(format!("{LOGICAL_UNINSTALL}{suffix}"))
}

fn installs(report: &Value, native_view: &str) -> Vec<Install> {
    let mut unique = BTreeSet::new();
    for row in report["software"].as_array().into_iter().flatten() {
        let Some(name) = row["name"].as_str().filter(|name| !name.is_empty()) else {
            continue;
        };
        for evidence in row["evidence"].as_array().into_iter().flatten() {
            if evidence["source"].as_str() != Some("registry") {
                continue;
            }
            let Some(reference) = evidence["reference"].as_str() else {
                continue;
            };
            let Some(key) = logical_uninstall_key(reference, native_view) else {
                continue;
            };
            let location = evidence["install_location"]
                .as_str()
                .filter(|path| safe_textfile_path(path))
                .map(str::to_owned);
            unique.insert(Install {
                key,
                name: name.to_owned(),
                location,
            });
        }
    }
    unique.into_iter().collect()
}

fn push_registry_rows(facts: &mut XmlNode, object: &XmlNode, rows: &[Install]) {
    let mut record = collected_record(
        object,
        if rows.is_empty() {
            "does not exist"
        } else {
            "complete"
        },
    );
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
                ("windows_view".into(), "32_bit".into()),
            ],
        );
    }
    facts
        .child_mut(SC, "collected_objects")
        .expect("created collected objects")
        .children
        .push(record);
}

pub(super) fn merge(
    facts: &mut XmlNode,
    definitions: &XmlNode,
    report: &Value,
    native_view: &str,
    observations: &mut BTreeMap<String, (Value, Value)>,
) {
    if !valid_shape(definitions)
        || report
            .pointer("/software_coverage/registry/status")
            .and_then(Value::as_str)
            != Some("complete")
        || !report
            .pointer("/software_coverage/registry/capabilities")
            .and_then(Value::as_array)
            .is_some_and(|capabilities| {
                capabilities
                    .iter()
                    .any(|capability| capability.as_str() == Some("install_location"))
            })
    {
        return;
    }
    let rows = installs(report, native_view);
    let filtered = rows
        .iter()
        .filter(|install| install.name == "ADSelfService Plus")
        .cloned()
        .collect::<Vec<_>>();
    let display_collected = facts.child(SC, "collected_objects").is_some_and(|objects| {
        objects
            .children(SC, "object")
            .any(|record| record.attribute("id") == DISPLAY_OBJECT)
    });
    if !display_collected {
        push_registry_rows(facts, object(definitions, DISPLAY_OBJECT).unwrap(), &rows);
    }
    push_registry_rows(
        facts,
        object(definitions, FILTERED_OBJECT).unwrap(),
        &filtered,
    );
    if filtered.is_empty() {
        let record = collected_record(
            object(definitions, LOCATION_OBJECT).unwrap(),
            "does not exist",
        );
        facts
            .child_mut(SC, "collected_objects")
            .expect("created collected objects")
            .children
            .push(record);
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
    if filtered.iter().any(|install| install.location.is_none()) {
        return;
    }
    let mut record = collected_record(object(definitions, LOCATION_OBJECT).unwrap(), "complete");
    for install in &filtered {
        record_binding(&mut record, KEY_VARIABLE, &install.key);
        push_fact_item(
            facts,
            &mut record,
            WIN_FACTS,
            "registry_item",
            vec![
                ("hive".into(), "HKEY_LOCAL_MACHINE".into()),
                ("key".into(), install.key.clone()),
                ("name".into(), "InstallLocation".into()),
                ("type".into(), "reg_sz".into()),
                (
                    "value".into(),
                    install.location.clone().expect("checked install location"),
                ),
                ("windows_view".into(), "32_bit".into()),
            ],
        );
    }
    facts
        .child_mut(SC, "collected_objects")
        .expect("created collected objects")
        .children
        .push(record);
    observations.insert(
        LOCATION_OBJECT.into(),
        (
            json!({"kind":"registry_set"}),
            json!({
                "status":"complete",
                "values":filtered.iter().map(|install| install.location.clone().unwrap()).collect::<Vec<_>>(),
            }),
        ),
    );
}

pub(super) fn textfilecontent_request(
    object: &XmlNode,
    definitions: &XmlNode,
    observations: &BTreeMap<String, (Value, Value)>,
) -> Option<(Vec<String>, String, Vec<String>, String)> {
    let build = match object.attribute("id") {
        VERSION_OBJECT => false,
        BUILD_OBJECT => true,
        _ => return None,
    };
    if !valid_text_object(object, build) {
        return None;
    }
    let roots = snapshot_variable_values(
        definitions,
        PATH_VARIABLE,
        observations,
        &BTreeMap::new(),
        &mut Vec::new(),
        &mut 256,
    )?;
    if roots.is_empty() || roots.iter().any(|root| !safe_textfile_path(root)) {
        return None;
    }
    let paths = roots
        .iter()
        .map(|root| format!("{}\\product.conf", root.trim_end_matches('\\')))
        .collect();
    Some((
        paths,
        PATH_VARIABLE.into(),
        roots,
        if build {
            BUILD_PATTERN
        } else {
            VERSION_PATTERN
        }
        .into(),
    ))
}
