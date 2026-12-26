use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::{auth::AuthError, oval};

use super::{
    DEF, IND_DEF, IND_FACTS, SC, WIN_DEF, WIN_FACTS, XmlNode, collected_record, oval_version,
    printable, push_fact_item, record_binding, safe_textfile_path, xml_node,
};

const REGISTRY_OBJECT: &str = "oval:ru.altx-soft.win:obj:50215";
const XML_OBJECT: &str = "oval:ru.altx-soft.win:obj:50216";
const PATH_VARIABLE: &str = "oval:ru.altx-soft.win:var:3791";
const REGISTRY_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Oracle WebLogic";
const ICON_SUFFIX: &str = "uninstall.ico";
const XML_FILENAME: &str = "wls_uninstall.xml";
const XPATH: &str = "uninstall-definition/@version";
const CAPTURE: &str = r"(.+)uninstall\.ico";
const MAX_CONTENT_BYTES: usize = 4 * 1024 * 1024;
const MAX_LINES: usize = 8192;

pub(super) const REGISTRY_REFERENCE: &str =
    r"C:\AuditLedger\OVAL\obj-50215.registry";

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

fn component(node: Option<&XmlNode>) -> bool {
    node.is_some_and(|node| {
        node.is(DEF, "object_component")
            && node.children.is_empty()
            && node.attributes.len() == 2
            && node.attribute("object_ref") == REGISTRY_OBJECT
            && node.attribute("item_field") == "value"
    })
}

fn valid_shape(definitions: &XmlNode) -> bool {
    let Some(registry) = object(definitions, REGISTRY_OBJECT) else {
        return false;
    };
    let Some(xml) = object(definitions, XML_OBJECT) else {
        return false;
    };
    let Some(variable) = variable(definitions, PATH_VARIABLE) else {
        return false;
    };
    let concat = variable.children.first();
    registry.is(WIN_DEF, "registry_object")
        && registry.attribute("version") == "1"
        && registry.children.len() == 3
        && leaf(
            registry.children.first(),
            WIN_DEF,
            "hive",
            "HKEY_LOCAL_MACHINE",
            &[],
        )
        && leaf(registry.children.get(1), WIN_DEF, "key", REGISTRY_KEY, &[])
        && leaf(registry.children.get(2), WIN_DEF, "name", "DisplayIcon", &[])
        && xml.is(IND_DEF, "xmlfilecontent_object")
        && xml.attribute("version") == "1"
        && xml.children.len() == 2
        && leaf(
            xml.children.first(),
            IND_DEF,
            "filepath",
            "",
            &[("var_ref", PATH_VARIABLE), ("var_check", "all")],
        )
        && leaf(xml.children.get(1), IND_DEF, "xpath", XPATH, &[])
        && variable.is(DEF, "local_variable")
        && variable.attribute("version") == "1"
        && variable.attribute("datatype") == "string"
        && variable.children.len() == 1
        && concat.is_some_and(|concat| {
            concat.is(DEF, "concat")
                && concat.attributes.is_empty()
                && concat.children.len() == 2
                && concat.children.first().is_some_and(|capture| {
                    capture.is(DEF, "regex_capture")
                        && capture.attributes.len() == 1
                        && capture.attribute("pattern") == CAPTURE
                        && capture.children.len() == 1
                        && component(capture.children.first())
                })
                && leaf(
                    concat.children.get(1),
                    DEF,
                    "literal_component",
                    XML_FILENAME,
                    &[],
                )
        })
}

fn xml_path(display_icon: &str) -> Option<String> {
    if !safe_textfile_path(display_icon) {
        return None;
    }
    let prefix = display_icon.strip_suffix(ICON_SUFFIX)?;
    if prefix.is_empty() {
        return None;
    }
    let path = format!("{prefix}{XML_FILENAME}");
    safe_textfile_path(&path).then_some(path)
}

#[derive(Clone)]
struct ScopedRow {
    observation: Value,
    conflict: bool,
}

fn scoped_row<'a>(
    rows: &'a serde_json::Map<String, Value>,
    reference: &str,
) -> Option<ScopedRow> {
    let mut selected: Option<ScopedRow> = None;
    for (path, observation) in rows {
        if !path.eq_ignore_ascii_case(reference) {
            continue;
        }
        match &mut selected {
            Some(selected) if selected.observation != *observation => selected.conflict = true,
            Some(_) => {}
            None => {
                selected = Some(ScopedRow {
                    observation: observation.clone(),
                    conflict: false,
                });
            }
        }
    }
    selected
}

#[derive(PartialEq)]
enum RegistryEvidence {
    Missing,
    Absent,
    Complete(String),
    Incomplete,
}

fn registry_evidence(rows: Option<&serde_json::Map<String, Value>>) -> RegistryEvidence {
    let Some(row) = rows.and_then(|rows| scoped_row(rows, REGISTRY_REFERENCE)) else {
        return RegistryEvidence::Missing;
    };
    if row.conflict {
        return RegistryEvidence::Incomplete;
    }
    match row.observation["status"].as_str() {
        Some("absent") => RegistryEvidence::Absent,
        Some("complete") => {
            let direct = row.observation["value"].as_str();
            let lines = row.observation["lines"].as_array();
            let recorded = lines.and_then(|lines| match lines.as_slice() {
                [value] => value.as_str(),
                _ => None,
            });
            let valid_lines = lines.is_none_or(|lines| {
                lines.len() == 1 && lines.first().and_then(Value::as_str).is_some()
            });
            let value = direct.or(recorded);
            match value {
                Some(value)
                    if valid_lines
                        && matches!(row.observation["type"].as_str(), None | Some("reg_sz"))
                        && (direct.is_none() || recorded.is_none() || direct == recorded)
                        && printable(value) =>
                {
                    RegistryEvidence::Complete(value.to_owned())
                }
                _ => RegistryEvidence::Incomplete,
            }
        }
        _ => RegistryEvidence::Incomplete,
    }
}

fn content(observation: &Value) -> Option<String> {
    let lines = observation["lines"].as_array()?;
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

fn version(observation: &Value) -> Option<String> {
    let content = content(observation)?;
    let document = oval::document(
        content.as_bytes(),
        MAX_CONTENT_BYTES,
        "WebLogic uninstall XML is invalid",
    )
    .ok()?;
    if document.name != "uninstall-definition" || !document.namespace.is_empty() {
        return None;
    }
    let version = document.attributes.get("version")?;
    oval_version(version).then_some(version.clone())
}

fn push_collected(facts: &mut XmlNode, record: XmlNode) {
    facts
        .child_mut(SC, "collected_objects")
        .expect("created collected objects")
        .children
        .push(record);
}

// The generic inventory and old scoped capture may describe the same value.
// Own the pair only when the complete registry/XML profile shape is validated.
pub(super) fn owns_registry(object: &XmlNode, definitions: &XmlNode) -> bool {
    object.attribute("id") == REGISTRY_OBJECT && valid_shape(definitions)
}

fn reconcile_registry(
    scoped: RegistryEvidence,
    recorded: Option<Value>,
) -> RegistryEvidence {
    let Some(row) = recorded else { return scoped };
    let direct = match row["status"].as_str() {
        Some("absent") => RegistryEvidence::Absent,
        Some("complete") if row["type"] == "reg_sz" => row["value"]
            .as_str()
            .filter(|value| printable(value))
            .map(|value| RegistryEvidence::Complete(value.to_owned()))
            .unwrap_or(RegistryEvidence::Incomplete),
        _ => RegistryEvidence::Incomplete,
    };
    if scoped == RegistryEvidence::Missing || direct == scoped {
        direct
    } else {
        RegistryEvidence::Incomplete
    }
}

pub(super) fn merge(
    facts: &mut XmlNode,
    definitions: &XmlNode,
    report: &Value,
    native_view: &str,
    observed: &super::RecordedRegistry<'_>,
) {
    if !valid_shape(definitions) {
        return;
    }
    let registry_object = object(definitions, REGISTRY_OBJECT).expect("validated registry object");
    let xml_object = object(definitions, XML_OBJECT).expect("validated XML object");
    let rows = report["textfilecontent54"].as_object();
    let registry = reconcile_registry(
        registry_evidence(rows),
        super::recorded_registry_observation(observed, 0, REGISTRY_KEY, Some("DisplayIcon"), native_view),
    );
    let registry_flag = match &registry {
        RegistryEvidence::Absent => "does not exist",
        RegistryEvidence::Complete(_) => "complete",
        RegistryEvidence::Missing | RegistryEvidence::Incomplete => "incomplete",
    };
    let mut registry_record = collected_record(registry_object, registry_flag);
    if let RegistryEvidence::Complete(ref display_icon) = registry {
        push_fact_item(
            facts,
            &mut registry_record,
            WIN_FACTS,
            "registry_item",
            vec![
                ("hive".into(), "HKEY_LOCAL_MACHINE".into()),
                ("key".into(), REGISTRY_KEY.into()),
                ("name".into(), "DisplayIcon".into()),
                ("type".into(), "reg_sz".into()),
                ("value".into(), display_icon.clone()),
                ("windows_view".into(), native_view.into()),
            ],
        );
    }
    push_collected(facts, registry_record);

    let path = match &registry {
        RegistryEvidence::Complete(display_icon) => xml_path(display_icon),
        _ => None,
    };
    let scoped = path
        .as_deref()
        .and_then(|path| rows.and_then(|rows| scoped_row(rows, path)));
    let (xml_flag, version) = match &registry {
        RegistryEvidence::Absent => ("does not exist", None),
        RegistryEvidence::Missing | RegistryEvidence::Incomplete => ("incomplete", None),
        RegistryEvidence::Complete(_) => {
            if path.is_none() {
                ("incomplete", None)
            } else {
                match scoped {
                    Some(row) if row.conflict => ("incomplete", None),
                    Some(row) => match row.observation["status"].as_str() {
                        Some("absent") => ("does not exist", None),
                        Some("complete") => match version(&row.observation) {
                            Some(version) => ("complete", Some(version)),
                            None => ("incomplete", None),
                        },
                        _ => ("incomplete", None),
                    },
                    None => ("incomplete", None),
                }
            }
        }
    };
    let mut xml_record = collected_record(xml_object, xml_flag);
    if let Some(path) = path {
        record_binding(&mut xml_record, PATH_VARIABLE, &path);
        if let Some(version) = version {
            let directory = path
                .rsplit_once('\\')
                .map(|(parent, _)| parent.to_owned())
                .unwrap_or_default();
            push_fact_item(
                facts,
                &mut xml_record,
                IND_FACTS,
                "xmlfilecontent_item",
                vec![
                    ("filepath".into(), path),
                    ("path".into(), directory),
                    ("filename".into(), XML_FILENAME.into()),
                    ("xpath".into(), XPATH.into()),
                    ("value_of".into(), version),
                ],
            );
            let item = facts
                .child_mut(SC, "system_data")
                .expect("created system data")
                .children
                .last_mut()
                .expect("created WebLogic XML item");
            item.child_mut(IND_FACTS, "value_of")
                .expect("created WebLogic version")
                .attributes
                .insert("datatype".into(), "version".into());
        }
    }
    push_collected(facts, xml_record);
}

fn weblogic_tests(definitions: &XmlNode) -> BTreeSet<String> {
    definitions
        .child(DEF, "tests")
        .into_iter()
        .flat_map(|tests| &tests.children)
        .filter(|test| {
            test.is(IND_DEF, "xmlfilecontent_test")
                && test.children(IND_DEF, "object").count() == 1
                && test
                    .children(IND_DEF, "object")
                    .next()
                    .is_some_and(|object| object.attribute("object_ref") == XML_OBJECT)
        })
        .map(|test| test.attribute("id").to_owned())
        .collect()
}

pub(super) fn adapted_documents(definitions: &XmlNode, facts: &XmlNode) -> Option<(XmlNode, XmlNode)> {
    if !valid_shape(definitions) {
        return None;
    }
    let tests = weblogic_tests(definitions);
    if tests.is_empty() {
        return None;
    }
    let mut states = BTreeSet::new();
    for test in definitions
        .child(DEF, "tests")?
        .children
        .iter()
        .filter(|test| tests.contains(test.attribute("id")))
    {
        for reference in test.children(IND_DEF, "state") {
            let identifier = reference.attribute("state_ref");
            let state = definitions
                .child(DEF, "states")?
                .children
                .iter()
                .find(|state| state.attribute("id") == identifier)?;
            if !state.is(IND_DEF, "xmlfilecontent_state") || state.children.len() != 1 {
                return None;
            }
            let value = state.children.first()?;
            if !value.is(IND_DEF, "value_of")
                || !value.children.is_empty()
                || value.attribute("datatype") != "version"
                || !value.attribute("var_ref").is_empty()
            {
                return None;
            }
            states.insert(identifier.to_owned());
        }
    }
    for test in definitions
        .child(DEF, "tests")?
        .children
        .iter()
        .filter(|test| !tests.contains(test.attribute("id")))
    {
        if test.children.iter().any(|child| {
            child.name == "state" && states.contains(child.attribute("state_ref"))
        }) {
            return None;
        }
    }

    let mut definitions = definitions.clone();
    let mut facts = facts.clone();
    let object = definitions
        .child_mut(DEF, "objects")?
        .children
        .iter_mut()
        .find(|object| object.attribute("id") == XML_OBJECT)?;
    object.name = "textfilecontent54_object".into();
    object.children = vec![
        object.children.first().cloned()?,
        xml_node(IND_DEF, "pattern", XPATH, None),
        xml_node(IND_DEF, "instance", "1", Some("int")),
    ];
    let bound = facts
        .child(SC, "collected_objects")
        .into_iter()
        .flat_map(|objects| objects.children(SC, "object"))
        .find(|record| record.attribute("id") == XML_OBJECT)
        .is_some_and(|record| {
            record.children(SC, "variable_value").any(|binding| {
                binding.attribute("variable_id") == PATH_VARIABLE && !binding.text.is_empty()
            })
        });
    if !bound {
        object
            .child_mut(IND_DEF, "filepath")?
            .attributes
            .retain(|name, _| name != "var_ref" && name != "var_check");
    }
    for test in definitions
        .child_mut(DEF, "tests")?
        .children
        .iter_mut()
        .filter(|test| tests.contains(test.attribute("id")))
    {
        test.name = "textfilecontent54_test".into();
    }
    for state in definitions
        .child_mut(DEF, "states")?
        .children
        .iter_mut()
        .filter(|state| states.contains(state.attribute("id")))
    {
        state.name = "textfilecontent54_state".into();
        state.children.first_mut()?.name = "subexpression".into();
    }
    let weblogic_items = facts
        .child(SC, "collected_objects")
        .into_iter()
        .flat_map(|objects| objects.children(SC, "object"))
        .filter(|record| record.attribute("id") == XML_OBJECT)
        .flat_map(|record| record.children(SC, "reference"))
        .map(|reference| reference.attribute("item_ref").to_owned())
        .collect::<BTreeSet<_>>();
    for item in facts
        .child_mut(SC, "system_data")?
        .children
        .iter_mut()
        .filter(|item| {
            item.is(IND_FACTS, "xmlfilecontent_item")
                && weblogic_items.contains(item.attribute("id"))
        })
    {
        let filepath = item.child(IND_FACTS, "filepath")?.text.clone();
        let path = item.child(IND_FACTS, "path")?.text.clone();
        let filename = item.child(IND_FACTS, "filename")?.text.clone();
        let xpath = item.child(IND_FACTS, "xpath")?.text.clone();
        let value = item.child(IND_FACTS, "value_of")?;
        if xpath != XPATH || value.attribute("datatype") != "version" {
            return None;
        }
        let version = value.text.clone();
        item.name = "textfilecontent_item".into();
        item.children = vec![
            xml_node(IND_FACTS, "filepath", &filepath, None),
            xml_node(IND_FACTS, "path", &path, None),
            xml_node(IND_FACTS, "filename", &filename, None),
            xml_node(IND_FACTS, "pattern", XPATH, None),
            xml_node(IND_FACTS, "instance", "1", Some("int")),
            xml_node(IND_FACTS, "text", &version, None),
            xml_node(IND_FACTS, "subexpression", &version, Some("string")),
        ];
    }
    Some((definitions, facts))
}

pub(super) fn recorded_results(
    characteristics: &XmlNode,
    definitions: &XmlNode,
    product: &str,
    identifiers: Option<&[String]>,
) -> Result<(Vec<u8>, BTreeMap<String, Vec<Value>>), AuthError> {
    if let Some((definitions, facts)) = adapted_documents(definitions, characteristics) {
        crate::oval_evaluator::recorded_results(&facts, &definitions, product, identifiers)
    } else {
        crate::oval_evaluator::recorded_results(characteristics, definitions, product, identifiers)
    }
}
