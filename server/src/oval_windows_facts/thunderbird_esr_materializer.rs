use std::collections::BTreeMap;

use serde_json::Value;

use super::{
    DEF, IND_DEF, SC, WIN_DEF, WIN_FACTS, XmlNode, captured_executable_roots, collected_record,
    file_version, push_fact_item, record_binding, safe_textfile_path, snapshot_file_observation,
    snapshot_variable_values,
};

const TEXT_OBJECT: &str = "oval:ru.altx-soft.win:obj:49657";
const FILE_OBJECT: &str = "oval:ru.altx-soft.win:obj:49658";
const PATH_VARIABLE: &str = "oval:ru.altx-soft.win:var:3554";
const EXECUTABLE_VARIABLE: &str = "oval:ru.altx-soft.win:var:3669";
const ESR_PATTERN: &str = r"^.*app\.update\.channel.*esr.*$";

fn valid_text_object(object: &XmlNode) -> bool {
    let paths = object.children(IND_DEF, "path").collect::<Vec<_>>();
    let filenames = object.children(IND_DEF, "filename").collect::<Vec<_>>();
    let patterns = object.children(IND_DEF, "pattern").collect::<Vec<_>>();
    let instances = object.children(IND_DEF, "instance").collect::<Vec<_>>();
    let ([path], [filename], [pattern], [instance]) = (
        paths.as_slice(),
        filenames.as_slice(),
        patterns.as_slice(),
        instances.as_slice(),
    ) else {
        return false;
    };
    object.is(IND_DEF, "textfilecontent54_object")
        && object.attribute("id") == TEXT_OBJECT
        && object.attribute("version") == "3"
        && object.children.len() == 4
        && path.attributes.len() == 2
        && path.attribute("var_ref") == PATH_VARIABLE
        && path.attribute("var_check") == "at least one"
        && path.children.is_empty()
        && matches!(filename.attribute("operation"), "" | "equals")
        && filename.text == "channel-prefs.js"
        && pattern.attribute("operation") == "pattern match"
        && pattern.text == ESR_PATTERN
        && instance.attribute("datatype") == "int"
        && matches!(instance.attribute("operation"), "" | "equals")
        && instance.text == "1"
}

fn valid_file_object(object: &XmlNode) -> bool {
    let paths = object.children(WIN_DEF, "path").collect::<Vec<_>>();
    let filenames = object.children(WIN_DEF, "filename").collect::<Vec<_>>();
    let ([path], [filename]) = (paths.as_slice(), filenames.as_slice()) else {
        return false;
    };
    object.is(WIN_DEF, "file_object")
        && object.attribute("id") == FILE_OBJECT
        && object.attribute("version") == "3"
        && object.children.len() == 2
        && path.attributes.len() == 2
        && path.attribute("var_ref") == EXECUTABLE_VARIABLE
        && path.attribute("var_check") == "at least one"
        && path.children.is_empty()
        && matches!(filename.attribute("operation"), "" | "equals")
        && filename.text == "thunderbird.exe"
}

pub(super) fn textfilecontent_request(
    object: &XmlNode,
    definitions: &XmlNode,
    observations: &BTreeMap<String, (Value, Value)>,
) -> Option<(String, String, String, String)> {
    if !valid_text_object(object) {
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
    if roots.len() != 1 || !safe_textfile_path(&roots[0]) {
        return None;
    }
    let path = format!("{}\\channel-prefs.js", roots[0].trim_end_matches('\\'));
    Some((
        path,
        PATH_VARIABLE.into(),
        roots[0].clone(),
        ESR_PATTERN.into(),
    ))
}

pub(super) fn merge_file(
    facts: &mut XmlNode,
    definitions: &XmlNode,
    report: &Value,
    native_view: &str,
) {
    let Some(object) = definitions
        .child(DEF, "objects")
        .into_iter()
        .flat_map(|objects| &objects.children)
        .find(|object| object.attribute("id") == FILE_OBJECT)
    else {
        return;
    };
    if !valid_file_object(object) {
        return;
    }
    let complete_inventory = report
        .pointer("/software_coverage/files/status")
        .and_then(Value::as_str)
        == Some("complete");
    let roots = captured_executable_roots(facts, TEXT_OBJECT);
    if roots.is_empty() {
        if complete_inventory {
            let record = collected_record(object, "not applicable");
            facts
                .child_mut(SC, "collected_objects")
                .expect("created collected objects")
                .children
                .push(record);
        }
        return;
    }
    let mut record = collected_record(object, "complete");
    let mut items = 0usize;
    let mut unavailable = false;
    for root in &roots {
        let path = format!("{}\\thunderbird.exe", root.trim_end_matches('\\'));
        let observation = snapshot_file_observation(report, 0, &path, complete_inventory);
        match observation["status"].as_str() {
            Some("complete") => {
                let directory = path.rsplit_once('\\').unwrap().0.to_owned();
                let mut fields = vec![
                    ("filepath".into(), path.clone()),
                    ("path".into(), directory),
                    ("filename".into(), "thunderbird.exe".into()),
                    (
                        "version".into(),
                        observation["value"].as_str().unwrap_or("").to_owned(),
                    ),
                    ("windows_view".into(), native_view.to_owned()),
                ];
                if let Some(product_version) = observation["product_version"]
                    .as_str()
                    .filter(|value| file_version(value))
                {
                    fields.push(("product_version".into(), product_version.into()));
                }
                push_fact_item(facts, &mut record, WIN_FACTS, "file_item", fields);
                items += 1;
            }
            Some("absent") => {}
            _ => {
                unavailable = true;
                break;
            }
        }
    }
    if unavailable || items == 0 && !complete_inventory {
        return;
    }
    if items == 0 {
        record
            .attributes
            .insert("flag".into(), "does not exist".into());
    }
    for root in roots {
        record_binding(&mut record, EXECUTABLE_VARIABLE, &root);
    }
    facts
        .child_mut(SC, "collected_objects")
        .expect("created collected objects")
        .children
        .push(record);
}
