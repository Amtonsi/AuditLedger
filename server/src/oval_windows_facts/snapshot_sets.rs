//! Projection of already stored evidence. This code never reads a live registry
//! and never evaluates OVAL definitions. Only complete observations may prove
//! that a filtered set has no members.
use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use super::{
    AuthError, DEF, Evaluation, SC, WIN_DEF, WIN_FACTS, XmlNode, collected_record,
    effective_windows_view, field_text, literal, printable, push_fact_item,
};

const DIRECT_UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\";
const WOW_UNINSTALL: &str = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\";
const LOGICAL_UNINSTALL: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\";

pub(super) fn logical_uninstall_key(
    reference: &str,
    native_view: &str,
) -> Option<(String, String)> {
    let key = super::strip_registry_prefix(reference, "HKEY_LOCAL_MACHINE\\")
        .or_else(|| super::strip_registry_prefix(reference, "HKLM\\"))
        .unwrap_or(reference);
    let (suffix, view) = if let Some(suffix) = super::strip_registry_prefix(key, WOW_UNINSTALL) {
        if native_view == "32_bit" {
            return None;
        }
        (suffix, "32_bit")
    } else {
        (
            super::strip_registry_prefix(key, DIRECT_UNINSTALL)?,
            native_view,
        )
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

fn display_name_view(object: &XmlNode, native: &str) -> Option<&'static str> {
    if !object.is(WIN_DEF, "registry_object")
        || literal(object, "hive")? != "HKEY_LOCAL_MACHINE"
        || !literal(object, "name")?.eq_ignore_ascii_case("DisplayName")
        || object.children.iter().any(|child| {
            !child.is(DEF, "notes")
                && !(child.namespace == WIN_DEF
                    && matches!(child.name.as_str(), "behaviors" | "hive" | "key" | "name"))
        })
    {
        return None;
    }
    let mut keys = object.children(WIN_DEF, "key");
    let key = keys.next()?;
    // Only the fixed installed-program list represented by software_coverage.
    // No arbitrary pattern, explicit WOW path or nested software key is inferred.
    if keys.next().is_some()
        || !key.children.is_empty()
        || key.attribute("operation") != "pattern match"
        || !matches!(key.attribute("datatype"), "" | "string")
        || key
            .attributes
            .keys()
            .any(|attr| !matches!(attr.as_str(), "operation" | "datatype"))
        || !key
            .text
            .eq_ignore_ascii_case(r"^Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\.*$")
    {
        return None;
    }
    let mut behaviors = object.children(WIN_DEF, "behaviors");
    let behavior = behaviors.next();
    if behaviors.next().is_some()
        || behavior.is_some_and(|b| {
            !b.children.is_empty() || b.attributes.keys().any(|k| k != "windows_view")
        })
    {
        return None;
    }
    effective_windows_view(behavior, native)
}

type NamedKeys = BTreeMap<String, (String, String)>;

fn machine_names(report: &Value, native: &str) -> Option<BTreeMap<String, NamedKeys>> {
    let coverage = report.pointer("/software_coverage/registry")?;
    if coverage["status"] != "complete"
        || coverage
            .get("errors")
            .is_some_and(|v| v.as_u64() != Some(0))
        || coverage
            .get("limited")
            .is_some_and(|v| v.as_bool() != Some(false))
    {
        return None;
    }
    let mut observed = 0u64;
    let mut views: BTreeMap<String, NamedKeys> = BTreeMap::new();
    let mut invalid = BTreeSet::new();
    for row in report["software"].as_array()? {
        if row["kind"] != "application" {
            continue;
        }
        for evidence in row["evidence"].as_array().into_iter().flatten() {
            if evidence["source"] != "registry" {
                continue;
            }
            observed += 1;
            let reference = evidence["reference"].as_str()?;
            if !reference
                .to_ascii_lowercase()
                .contains("\\currentversion\\uninstall\\")
            {
                continue;
            }
            if evidence["scope"] != "machine" {
                return None;
            }
            let (key, view) = logical_uninstall_key(reference, native)?;
            let Some(name) = row["name"]
                .as_str()
                // The agent limits a name to 320 UTF-16 units. It can stop
                // one unit earlier if the next character needs two units.
                .filter(|name| printable(name) && name.encode_utf16().count() < 319)
            else {
                invalid.insert(view);
                continue;
            };
            let names = views.entry(view.clone()).or_default();
            let existing = names
                .entry(key.to_ascii_lowercase())
                .or_insert_with(|| (key, name.to_owned()));
            if existing.1 != name || names.len() > 4096 {
                invalid.insert(view);
            }
        }
    }
    if coverage
        .get("records")
        .is_some_and(|n| n.as_u64() != Some(observed))
    {
        return None;
    }
    for view in invalid {
        views.remove(&view);
    }
    Some(views)
}

pub(super) fn display_names(
    facts: &mut XmlNode,
    definitions: &XmlNode,
    report: &Value,
    native: &str,
) {
    let Some(views) = machine_names(report, native) else {
        return;
    };
    let mut present: BTreeSet<_> = facts
        .child(SC, "collected_objects")
        .into_iter()
        .flat_map(|list| list.children(SC, "object"))
        .map(|record| record.attribute("id").to_owned())
        .collect();
    let mut references = BTreeMap::<String, Vec<XmlNode>>::new();
    for object in definitions
        .child(DEF, "objects")
        .into_iter()
        .flat_map(|group| &group.children)
    {
        let Some(view) = display_name_view(object, native) else {
            continue;
        };
        // A missing view is not proof of an empty view.
        let Some(keys) = views.get(view) else {
            continue;
        };
        if !present.insert(object.attribute("id").to_owned()) {
            continue;
        }
        let mut record = collected_record(object, "complete");
        if let Some(saved) = references.get(view) {
            record.children = saved.clone();
        } else {
            for (key, name) in keys.values() {
                push_fact_item(
                    facts,
                    &mut record,
                    WIN_FACTS,
                    "registry_item",
                    vec![
                        ("hive".into(), "HKEY_LOCAL_MACHINE".into()),
                        ("key".into(), key.clone()),
                        ("name".into(), "DisplayName".into()),
                        ("type".into(), "reg_sz".into()),
                        ("value".into(), name.clone()),
                        ("windows_view".into(), view.into()),
                    ],
                );
            }
            references.insert(view.into(), record.children.clone());
        }
        facts
            .child_mut(SC, "collected_objects")
            .expect("created collected objects")
            .children
            .push(record);
    }
}

/// Derive missing sets using the same version, item, filter and cycle checks
/// as the report evaluator. The first pass leaves product-specific collectors
/// in charge of their explicitly validated objects.
fn selections(
    facts: &XmlNode,
    definitions: &XmlNode,
    direct_only: bool,
) -> Result<Vec<XmlNode>, AuthError> {
    let engine = Evaluation::for_objects(definitions, facts)?;
    let mut derived = Vec::new();
    for object in engine.objects.values() {
        let Some(set) = object.child(DEF, "set") else {
            continue;
        };
        if direct_only
            && set
                .children
                .iter()
                .any(|child| !child.is(DEF, "object_reference"))
        {
            continue;
        }
        let kind = if object.is(WIN_DEF, "registry_object") {
            "registry"
        } else if !direct_only && object.is(WIN_DEF, "file_object") {
            "file"
        } else {
            continue;
        };
        if let Some(record) = engine.derived_windows_set(object, kind) {
            derived.push(record);
        }
    }
    Ok(derived)
}

pub(super) fn derive(facts: &mut XmlNode, definitions: &XmlNode) -> Result<usize, AuthError> {
    let derived = selections(facts, definitions, false)?;
    let count = derived.len();
    facts
        .child_mut(SC, "collected_objects")
        .expect("created collected objects")
        .children
        .extend(derived);
    Ok(count)
}

pub(super) fn save_registry_sets(
    facts: &XmlNode,
    definitions: &XmlNode,
    observations: &mut BTreeMap<String, (Value, Value)>,
    preliminary: bool,
) -> Result<(), AuthError> {
    let Some(system) = facts.child(SC, "system_data") else {
        return Ok(());
    };
    // Early sets can feed variable bindings, but final records must wait
    // for dedicated collectors. Never emit two records for one instance.
    let pending = if preliminary {
        selections(facts, definitions, true)?
    } else {
        Vec::new()
    };
    let items: BTreeMap<_, _> = system
        .children(WIN_FACTS, "registry_item")
        .map(|item| (item.attribute("id"), item))
        .collect();
    let records: BTreeMap<_, _> = facts
        .child(SC, "collected_objects")
        .into_iter()
        .flat_map(|list| list.children(SC, "object"))
        .chain(pending.iter())
        .map(|record| (record.attribute("id"), record))
        .collect();
    'sets: for object in definitions
        .child(DEF, "objects")
        .into_iter()
        .flat_map(|objects| &objects.children)
        .filter(|object| {
            object.is(WIN_DEF, "registry_object") && object.child(DEF, "set").is_some()
        })
    {
        let id = object.attribute("id");
        let Some(record) = records.get(id) else {
            continue;
        };
        let flag = record.attribute("flag");
        if record.attribute("version") != object.attribute("version")
            || !matches!(flag, "complete" | "does not exist")
            || observations.contains_key(id)
        {
            continue;
        }
        let mut keys = Vec::new();
        let mut values = Vec::new();
        for reference in record.children(SC, "reference") {
            let Some(item) = items.get(reference.attribute("item_ref")) else {
                continue 'sets;
            };
            match item.attribute("status") {
                "does not exist" => continue,
                "" | "exists" => {}
                _ => continue 'sets,
            }
            let key = field_text(item, "key");
            if !key.is_empty() && !keys.iter().any(|saved| saved == key) {
                keys.push(key.to_owned());
            }
            let value = field_text(item, "value");
            if !value.is_empty() && !values.iter().any(|saved| saved == value) {
                values.push(value.to_owned());
            }
        }
        observations.insert(
            id.into(),
            (
                json!({"kind":"registry_set"}),
                json!({"status":flag,"keys":keys,"values":values}),
            ),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oval_windows_facts::{fixture, snapshot_facts};

    fn profile(action: &str) -> XmlNode {
        let rules = format!(
            r#"
        <oval_definitions xmlns="{DEF}" xmlns:w="{WIN_DEF}">
          <objects>
            <w:registry_object id="oval:demo:obj:1" version="1">
              <w:hive>HKEY_LOCAL_MACHINE</w:hive>
              <w:key operation="pattern match">^Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\.*$</w:key>
              <w:name>DisplayName</w:name>
            </w:registry_object>
            <w:registry_object id="oval:demo:obj:2" version="1">
              <w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive>
              <w:key operation="pattern match">^Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\.*$</w:key>
              <w:name>DisplayName</w:name>
            </w:registry_object>
            <w:registry_object id="oval:demo:obj:3" version="1">
              <set><object_reference>oval:demo:obj:1</object_reference>
                <object_reference>oval:demo:obj:2</object_reference>
                <filter {action}>oval:demo:ste:1</filter></set>
            </w:registry_object>
            <w:registry_object id="oval:demo:obj:4" version="1">
              <w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive>
              <w:key var_ref="oval:demo:var:1" var_check="at least one"/><w:name>DisplayVersion</w:name>
            </w:registry_object>
          </objects>
          <states><w:registry_state id="oval:demo:ste:1" version="1">
            <w:value operation="pattern match">^Example (Suite|Tool)$</w:value>
          </w:registry_state></states>
          <variables><local_variable id="oval:demo:var:1" version="1" datatype="string">
            <object_component object_ref="oval:demo:obj:3" item_field="key"/>
          </local_variable></variables>
        </oval_definitions>"#
        );
        crate::oval::document(rules.as_bytes(), 16384, "inventory").unwrap()
    }

    fn sample() -> Value {
        let mut report = fixture::snapshot();
        report["software_coverage"] = json!({"registry":{"status":"complete"}});
        report["software"] = json!([
            {"kind":"application","name":"Example Tool","version":"4.2",
             "evidence":[{"scope":"machine","source":"registry",
                "reference":r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Entry"}]},
            {"kind":"application","name":"Other","version":"6.8",
             "evidence":[{"scope":"machine","source":"registry",
                "reference":r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Entry"}]},
            {"kind":"application","name":"Example Suite","version":"3.3",
             "evidence":[{"scope":"user","source":"user_registry",
                "reference":r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ProfileOnly"}]}
        ]);
        report
    }

    fn record(facts: &XmlNode, number: u8) -> Option<&XmlNode> {
        let id = format!("oval:demo:obj:{number}");
        facts
            .child(SC, "collected_objects")?
            .children(SC, "object")
            .find(|row| row.attribute("id") == id)
    }

    fn values(facts: &XmlNode, number: u8) -> Vec<&str> {
        let record = record(facts, number).unwrap();
        assert_eq!(record.attribute("flag"), "complete");
        record
            .children(SC, "reference")
            .map(|reference| {
                let item = facts
                    .child(SC, "system_data")
                    .unwrap()
                    .children(WIN_FACTS, "registry_item")
                    .find(|item| item.attribute("id") == reference.attribute("item_ref"))
                    .unwrap();
                field_text(item, "value")
            })
            .collect()
    }

    #[test]
    fn filters_select_the_observed_key_and_read_version_in_the_requested_view() {
        let rules = profile(r#"action="include""#);
        let mut facts = snapshot_facts(&sample(), &rules, "2026-01-01T00:00:00Z").unwrap();
        assert_eq!(values(&facts, 1), ["Other"]);
        assert_eq!(values(&facts, 2), ["Example Tool"]);
        assert_eq!(values(&facts, 3), ["Example Tool"]);
        assert_eq!(values(&facts, 4), ["4.2"]);
        assert_eq!(derive(&mut facts, &rules).unwrap(), 0);
        for action in ["", r#"action="exclude""#] {
            let excluded =
                snapshot_facts(&sample(), &profile(action), "2026-01-01T00:00:00Z").unwrap();
            assert_eq!(values(&excluded, 3), ["Other"]);
        }
    }

    #[test]
    fn unavailable_branches_and_conflicting_rows_never_prove_an_empty_selection() {
        let rules = profile(r#"action="include""#);
        for kind in ["missing", "partial", "conflict", "unscoped", "invalid"] {
            let mut report = sample();
            match kind {
                "missing" => {
                    report["software"].as_array_mut().unwrap().remove(1);
                }
                "partial" => report["software_coverage"]["registry"]["status"] = json!("partial"),
                "conflict" => {
                    let mut row = report["software"][0].clone();
                    row["name"] = json!("Conflicting");
                    report["software"].as_array_mut().unwrap().push(row);
                }
                "unscoped" => report["software"][0]["evidence"][0]["scope"] = Value::Null,
                _ => {
                    report["software"][0]["evidence"][0]["reference"] =
                        json!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\bad\subkey")
                }
            }
            let facts = snapshot_facts(&report, &rules, "2026-01-01T00:00:00Z").unwrap();
            assert!(record(&facts, 3).is_none(), "{kind}");
            assert!(record(&facts, 4).is_none(), "{kind}");
        }
    }

    #[test]
    fn a_variable_key_is_derived_only_from_matching_registry_items() {
        for (case, more, expected) in [
            ("mixed", r"<value>SOFTWARE\Demo\B</value>", Some("ok")),
            ("single", "", Some("ok")),
            ("malformed", r"<value>SOFTWARE\Demo\B\</value>", None),
        ] {
            let rules = format!(
                r#"<oval_definitions xmlns="{DEF}" xmlns:w="{WIN_DEF}">
              <objects>
                <w:registry_object id="oval:demo:obj:1" version="1">
                  <w:behaviors windows_view="64_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive>
                  <w:key var_ref="oval:demo:var:1" var_check="at least one"/><w:name>First</w:name>
                </w:registry_object>
                <w:registry_object id="oval:demo:obj:2" version="1">
                  <w:behaviors windows_view="64_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive>
                  <w:key var_ref="oval:demo:var:2" var_check="at least one"/><w:name>Second</w:name>
                </w:registry_object>
              </objects>
              <variables>
                <constant_variable id="oval:demo:var:1" version="1" datatype="string">
                  <value>SOFTWARE\Demo\A</value>{more}
                </constant_variable>
                <local_variable id="oval:demo:var:2" version="1" datatype="string">
                  <object_component object_ref="oval:demo:obj:1" item_field="key"/>
                </local_variable>
              </variables>
            </oval_definitions>"#
            );
            let definitions = crate::oval::document(rules.as_bytes(), 16384, "inventory").unwrap();
            let mut report = sample();
            report["registry_facts"] = json!({
                r"HKEY_LOCAL_MACHINE\SOFTWARE\Demo\A!First":[{"status":"complete","type":"reg_sz","value":"a","windows_view":"64_bit"}],
                r"HKEY_LOCAL_MACHINE\SOFTWARE\Demo\A!Second":[{"status":"complete","type":"reg_sz","value":"ok","windows_view":"64_bit"}],
                r"HKEY_LOCAL_MACHINE\SOFTWARE\Demo\B!First":[{"status":"absent","windows_view":"64_bit"}],
                r"HKEY_LOCAL_MACHINE\SOFTWARE\Demo\B!Second":[{"status":"complete","type":"reg_sz","value":"wrong","windows_view":"64_bit"}]
            });
            let facts = snapshot_facts(&report, &definitions, "2026-01-01T00:00:00Z").unwrap();
            let children = facts
                .child(SC, "collected_objects")
                .unwrap()
                .children(SC, "object")
                .filter(|r| r.attribute("id") == "oval:demo:obj:2")
                .count();
            assert_eq!(children, usize::from(expected.is_some()), "{case}");
            if let Some(value) = expected {
                assert_eq!(values(&facts, 2), [value], "{case}");
            } else {
                assert!(record(&facts, 1).is_none(), "{case}");
            }
        }
    }

    #[test]
    fn a_complete_marker_does_not_override_contradictory_source_metadata_or_truncation() {
        let rules = profile(r#"action="include""#);
        for case in [
            "extra",
            "lost",
            "error",
            "limited",
            "truncated",
            "supplementary",
        ] {
            let mut report = sample();
            let coverage = &mut report["software_coverage"]["registry"];
            match case {
                "extra" => coverage["records"] = json!(1),
                "lost" => coverage["records"] = json!(3),
                "error" => coverage["errors"] = json!(1),
                "limited" => coverage["limited"] = json!(true),
                "truncated" => report["software"][0]["name"] = json!("x".repeat(319)),
                _ => report["software"][0]["name"] = json!("𐐀".repeat(160)),
            }
            let facts = snapshot_facts(&report, &rules, "2026-01-01T00:00:00Z").unwrap();
            assert!(record(&facts, 3).is_none(), "{case}");
        }
    }

    #[test]
    fn confirmed_empty_filter_is_distinct_from_unknown_or_unsupported_filter() {
        let mut input = sample();
        input["software"][0]["name"] = json!("Other Tool");
        let include = profile(r#"action="include""#);
        let empty = snapshot_facts(&input, &include, "2026-01-01T00:00:00Z").unwrap();
        assert_eq!(
            record(&empty, 3).unwrap().attribute("flag"),
            "does not exist"
        );
        let invalid = profile(r#"action="unrecognized""#);
        let unresolved = snapshot_facts(&input, &invalid, "2026-01-01T00:00:00Z").unwrap();
        assert!(record(&unresolved, 3).is_none());
    }
}
