use serde_json::{Value, json};

use super::{Evaluation, Outcome, WIN_FACTS, XmlNode};

pub(crate) const RULES: &str = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:i="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent" xmlns:ns1="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <generator><c:schema_version>5.11</c:schema_version><c:timestamp>2026-11-11T11:08:01</c:timestamp></generator>
  <definitions>
    <definition class="vulnerability" id="oval:ru.altx-soft.win:def:100155" version="3"><metadata><title>ADAudit Plus BDU:2024-05916</title><reference source="CVE" ref_id="CVE-2024-36036"/></metadata><criteria><extend_definition definition_ref="oval:ru.altx-soft.win:def:54627"/><criterion test_ref="oval:ru.altx-soft.win:tst:105749"/></criteria></definition>
    <definition class="inventory" id="oval:ru.altx-soft.win:def:54627" version="2"><metadata><title>Zoho ManageEngine ADAudit Plus is installed</title></metadata><criteria><criterion test_ref="oval:ru.altx-soft.win:tst:53493"/><criterion test_ref="oval:ru.altx-soft.win:tst:53494"/><criterion test_ref="oval:ru.altx-soft.win:tst:53495"/><criterion test_ref="oval:ru.altx-soft.win:tst:53496"/></criteria></definition>
    <definition class="vulnerability" id="oval:ru.altx-soft.win:def:97578" version="2"><metadata><title>ADAudit Plus BDU:2024-00903</title><reference source="CVE" ref_id="CVE-2023-50785"/></metadata><criteria><extend_definition definition_ref="oval:ru.altx-soft.win:def:54627"/><criterion test_ref="oval:ru.altx-soft.win:tst:105749"/></criteria></definition>
    <definition class="vulnerability" id="oval:ru.altx-soft.win:def:100154" version="3"><metadata><title>ADAudit Plus BDU:2024-05915</title><reference source="CVE" ref_id="CVE-2024-36037"/></metadata><criteria><extend_definition definition_ref="oval:ru.altx-soft.win:def:54627"/><criterion test_ref="oval:ru.altx-soft.win:tst:105749"/></criteria></definition>
  </definitions>
  <tests>
    <w:registry_test check="at least one" check_existence="at_least_one_exists" id="oval:ru.altx-soft.win:tst:53493" version="1"><w:object object_ref="oval:ru.altx-soft.win:obj:45037"/></w:registry_test>
    <i:textfilecontent54_test id="oval:ru.altx-soft.win:tst:53494" version="1" check_existence="at_least_one_exists" check="at least one"><i:object object_ref="oval:ru.altx-soft.win:obj:45038"/></i:textfilecontent54_test>
    <i:textfilecontent54_test id="oval:ru.altx-soft.win:tst:53495" version="1" check_existence="at_least_one_exists" check="at least one"><i:object object_ref="oval:ru.altx-soft.win:obj:45039"/></i:textfilecontent54_test>
    <i:variable_test id="oval:ru.altx-soft.win:tst:53496" check="all" check_existence="at_least_one_exists" version="1"><i:object object_ref="oval:ru.altx-soft.win:obj:45041"/></i:variable_test>
    <i:variable_test id="oval:ru.altx-soft.win:tst:105749" check="all" check_existence="at_least_one_exists" version="1"><i:object object_ref="oval:ru.altx-soft.win:obj:45041"/><i:state state_ref="oval:ru.altx-soft.win:ste:51319"/></i:variable_test>
  </tests>
  <objects>
    <w:registry_object id="oval:ru.altx-soft.win:obj:48631" version="5"><w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key operation="pattern match">^Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\.*$</w:key><w:name>DisplayName</w:name></w:registry_object>
    <w:registry_object id="oval:ru.altx-soft.win:obj:45037" version="2"><ns1:set><ns1:object_reference>oval:ru.altx-soft.win:obj:48631</ns1:object_reference><ns1:filter action="include">oval:ru.altx-soft.win:ste:10758</ns1:filter></ns1:set></w:registry_object>
    <i:textfilecontent54_object id="oval:ru.altx-soft.win:obj:45038" version="3"><i:path var_ref="oval:ru.altx-soft.win:var:477" var_check="at least one"/><i:filename>product.conf</i:filename><i:pattern operation="pattern match">^[\w\W]*?product.version=(\d+\.\d+)[\w\W]*$</i:pattern><i:instance datatype="int">1</i:instance></i:textfilecontent54_object>
    <w:registry_object id="oval:ru.altx-soft.win:obj:45040" version="1"><w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key var_ref="oval:ru.altx-soft.win:var:478" var_check="at least one"/><w:name>InstallLocation</w:name></w:registry_object>
    <i:textfilecontent54_object id="oval:ru.altx-soft.win:obj:45039" version="1"><i:path var_ref="oval:ru.altx-soft.win:var:477" var_check="at least one"/><i:filename>product.conf</i:filename><i:pattern operation="pattern match">^[\w\W]*?product.build_number=(.*?)\n[\w\W]*$</i:pattern><i:instance datatype="int">1</i:instance></i:textfilecontent54_object>
    <i:variable_object id="oval:ru.altx-soft.win:obj:45041" version="1"><i:var_ref>oval:ru.altx-soft.win:var:480</i:var_ref></i:variable_object>
  </objects>
  <states>
    <w:registry_state id="oval:ru.altx-soft.win:ste:10758" version="1"><w:value>ADAudit Plus</w:value></w:registry_state>
    <i:variable_state id="oval:ru.altx-soft.win:ste:51319" version="1"><i:value datatype="version" entity_check="at least one" operation="less than">7.2.7270</i:value></i:variable_state>
  </states>
  <variables>
    <local_variable id="oval:ru.altx-soft.win:var:477" version="1" datatype="string"><concat><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:45040"/><literal_component>\conf</literal_component></concat></local_variable>
    <local_variable id="oval:ru.altx-soft.win:var:478" version="1" datatype="string"><object_component item_field="key" object_ref="oval:ru.altx-soft.win:obj:45037"/></local_variable>
    <local_variable id="oval:ru.altx-soft.win:var:480" version="1" datatype="string"><concat><object_component object_ref="oval:ru.altx-soft.win:obj:45038" item_field="subexpression"/><literal_component>.</literal_component><object_component object_ref="oval:ru.altx-soft.win:obj:45039" item_field="subexpression"/></concat></local_variable>
  </variables><ds:Signature/>
</oval_definitions>"#;

pub(crate) const PRODUCT: &str = "oval:ru.altx-soft.win:def:54627";
pub(crate) const VULNERABILITIES: [&str; 3] = [
    "oval:ru.altx-soft.win:def:100155",
    "oval:ru.altx-soft.win:def:97578",
    "oval:ru.altx-soft.win:def:100154",
];
pub(crate) const INSTALL: &str = r"C:\ADAudit";
pub(crate) const PRODUCT_CONF: &str = r"C:\ADAudit\conf\product.conf";
pub(crate) const UNINSTALL_KEY: &str =
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{ADAudit}";

pub(crate) fn definitions() -> XmlNode {
    super::oval::document(
        RULES.as_bytes(),
        super::oval::MAX_DEFINITIONS_FILE,
        "official ADAudit Plus OVAL fixture",
    )
    .unwrap()
}

pub(crate) fn snapshot(build: &str) -> Value {
    let mut report = super::fixture::snapshot();
    report["software_coverage"]["registry"]["capabilities"] = json!(["install_location"]);
    report["software"].as_array_mut().unwrap().push(json!({
        "kind":"application", "name":"ADAudit Plus", "version":"ignored DisplayVersion", "vendor":"Zoho",
        "evidence":[{"source":"registry", "reference":UNINSTALL_KEY, "install_location":INSTALL}]
    }));
    report["textfilecontent54"] = json!({
        PRODUCT_CONF:{"status":"complete", "lines":["product.version=7.2", format!("product.build_number={build}"), ""]}
    });
    report
}

fn facts(report: &Value, definitions: &XmlNode) -> XmlNode {
    super::snapshot_facts(report, definitions, "2026-01-01T00:00:00Z").unwrap()
}

fn evaluate_with(definitions: &XmlNode, report: &Value, identifier: &str) -> Outcome {
    let facts = facts(report, definitions);
    Evaluation::new(definitions, &facts)
        .unwrap()
        .definition(identifier)
        .0
}

fn evaluate(report: &Value, identifier: &str) -> Outcome {
    evaluate_with(&definitions(), report, identifier)
}

fn collected<'a>(facts: &'a XmlNode, identifier: &str) -> &'a XmlNode {
    facts
        .child(super::SC, "collected_objects")
        .unwrap()
        .children(super::SC, "object")
        .find(|object| object.attribute("id") == identifier)
        .unwrap_or_else(|| panic!("missing collected object {identifier}"))
}

fn referenced_items<'a>(facts: &'a XmlNode, record: &'a XmlNode) -> Vec<&'a XmlNode> {
    let items = facts.child(super::SC, "system_data").unwrap();
    record
        .children(super::SC, "reference")
        .map(|reference| {
            items
                .children
                .iter()
                .find(|item| item.attribute("id") == reference.attribute("item_ref"))
                .unwrap()
        })
        .collect()
}

fn push_registry(
    report: &mut Value,
    name: &str,
    source: &str,
    reference: &str,
    install_location: Option<&str>,
) {
    let mut evidence = json!({"source":source, "reference":reference});
    if let Some(path) = install_location {
        evidence["install_location"] = json!(path);
    }
    report["software"].as_array_mut().unwrap().push(json!({
        "kind":"application", "name":name, "version":"ignored DisplayVersion", "vendor":"Zoho",
        "evidence":[evidence]
    }));
}

#[test]
fn adaudit_official_fixture_distinguishes_vulnerable_build_and_safe_boundary() {
    for identifier in VULNERABILITIES {
        assert_eq!(evaluate(&snapshot("7260"), identifier), Outcome::True);
        assert_eq!(evaluate(&snapshot("7270"), identifier), Outcome::False);
    }
    assert_eq!(evaluate(&snapshot("7260"), PRODUCT), Outcome::True);
    assert_eq!(evaluate(&snapshot("7270"), PRODUCT), Outcome::True);
}

#[test]
fn adaudit_exact_filter_multi_install_and_field_provenance_are_materialized() {
    const SECOND: &str = r"D:\ADAudit Second";
    const SECOND_CONF: &str = r"D:\ADAudit Second\conf\product.conf";
    const SECOND_KEY: &str =
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Second";
    let mut report = snapshot("7260");
    push_registry(
        &mut report,
        "ADAudit Plus",
        "registry",
        SECOND_KEY,
        Some(SECOND),
    );
    report["textfilecontent54"][SECOND_CONF] = json!({
        "status":"complete", "lines":["product.version=7.2", "product.build_number=7270", ""]
    });
    push_registry(
        &mut report,
        "ADAudit Plus Trial",
        "registry",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Trial",
        Some(r"C:\Trial"),
    );
    push_registry(
        &mut report,
        "adaudit plus",
        "registry",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Case",
        Some(r"C:\Case"),
    );
    push_registry(
        &mut report,
        "ADAudit Plus",
        "registry",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Native64",
        Some(r"C:\Native64"),
    );
    push_registry(
        &mut report,
        "ADAudit Plus",
        "user_registry",
        r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Uninstall\User",
        Some(r"C:\User"),
    );
    push_registry(
        &mut report,
        "ADAudit Plus",
        "msi",
        UNINSTALL_KEY,
        Some(r"C:\Msi"),
    );

    let definitions = definitions();
    let facts = facts(&report, &definitions);
    let all = collected(&facts, "oval:ru.altx-soft.win:obj:48631");
    assert_eq!(all.attribute("flag"), "complete");
    assert_eq!(referenced_items(&facts, all).len(), 4);
    let filtered = collected(&facts, "oval:ru.altx-soft.win:obj:45037");
    let filtered_items = referenced_items(&facts, filtered);
    assert_eq!(filtered_items.len(), 2);
    for item in filtered_items {
        assert_eq!(
            item.child(WIN_FACTS, "value")
                .map(|node| node.text.as_str()),
            Some("ADAudit Plus")
        );
        let key = item
            .children
            .iter()
            .find(|node| node.name == "key")
            .unwrap();
        assert!(
            key.text
                .starts_with(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\")
        );
        assert!(!key.text.contains("WOW6432Node"));
        let view = item
            .children
            .iter()
            .find(|node| node.name == "windows_view")
            .unwrap();
        assert_eq!(view.text, "32_bit");
    }
    let locations = collected(&facts, "oval:ru.altx-soft.win:obj:45040");
    assert_eq!(referenced_items(&facts, locations).len(), 2);
    assert_eq!(
        locations
            .children(super::SC, "variable_value")
            .map(|binding| binding.text.clone())
            .collect::<std::collections::BTreeSet<_>>(),
        std::collections::BTreeSet::from([
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{ADAudit}".to_string(),
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Second".to_string(),
        ])
    );
    for identifier in [
        "oval:ru.altx-soft.win:obj:45038",
        "oval:ru.altx-soft.win:obj:45039",
    ] {
        let text = collected(&facts, identifier);
        assert_eq!(referenced_items(&facts, text).len(), 2);
        assert_eq!(
            text.children(super::SC, "variable_value")
                .map(|binding| binding.text.clone())
                .collect::<std::collections::BTreeSet<_>>(),
            std::collections::BTreeSet::from([
                r"C:\ADAudit\conf".to_string(),
                r"D:\ADAudit Second\conf".to_string(),
            ])
        );
    }
    let version = collected(&facts, "oval:ru.altx-soft.win:obj:45041");
    let values = version
        .children(super::SC, "variable_value")
        .map(|binding| binding.text.clone())
        .collect::<Vec<_>>();
    assert!(values.contains(&"7.2.7260".to_string()));
    assert!(values.contains(&"7.2.7270".to_string()));
    let provenance = super::variable_provenance(&definitions, &facts);
    let variable = provenance
        .iter()
        .find(|row| row["object"] == "oval:ru.altx-soft.win:obj:45041")
        .unwrap();
    assert_eq!(
        variable["sources"],
        json!([
            "oval:ru.altx-soft.win:obj:45038",
            "oval:ru.altx-soft.win:obj:45039"
        ])
    );
    assert_eq!(
        variable["source_fields"],
        json!([
            {"object":"oval:ru.altx-soft.win:obj:45038", "field":"subexpression"},
            {"object":"oval:ru.altx-soft.win:obj:45039", "field":"subexpression"}
        ])
    );
    let text_provenance = super::textfilecontent_provenance(&definitions, &facts);
    for identifier in [
        "oval:ru.altx-soft.win:obj:45038",
        "oval:ru.altx-soft.win:obj:45039",
    ] {
        let row = text_provenance
            .iter()
            .find(|row| row["object"] == identifier)
            .unwrap();
        assert_eq!(row["references"].as_array().unwrap().len(), 2);
        assert!(
            row["bindings"]
                .as_array()
                .unwrap()
                .iter()
                .all(|binding| { binding["variable_id"] == "oval:ru.altx-soft.win:var:477" })
        );
    }
}

#[test]
fn adaudit_absence_location_file_denial_partial_and_malformed_have_distinct_outcomes() {
    let mut absent = snapshot("7260");
    absent["software"]
        .as_array_mut()
        .unwrap()
        .retain(|row| row["name"] != "ADAudit Plus");
    absent["textfilecontent54"] = json!({});
    assert_eq!(evaluate(&absent, PRODUCT), Outcome::False);
    for identifier in VULNERABILITIES {
        assert_eq!(evaluate(&absent, identifier), Outcome::False);
    }

    let mut no_location = snapshot("7260");
    no_location["software"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|row| row["name"] == "ADAudit Plus")
        .unwrap()["evidence"][0]
        .as_object_mut()
        .unwrap()
        .remove("install_location");
    assert_eq!(evaluate(&no_location, PRODUCT), Outcome::Unknown);

    let mut missing_file = snapshot("7260");
    missing_file["textfilecontent54"] = json!({});
    missing_file["software"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|row| row["name"] == "ADAudit Plus")
        .unwrap()["version"] = json!("7.2.7260");
    let definitions = definitions();
    let facts = facts(&missing_file, &definitions);
    for identifier in [
        "oval:ru.altx-soft.win:obj:45038",
        "oval:ru.altx-soft.win:obj:45039",
    ] {
        assert_eq!(
            collected(&facts, identifier).attribute("flag"),
            "does not exist"
        );
    }
    assert_eq!(
        evaluate_with(&definitions, &missing_file, PRODUCT),
        Outcome::False
    );

    let mut denied = snapshot("7260");
    denied["textfilecontent54"][PRODUCT_CONF] =
        json!({"status":"unavailable", "reason":"access_denied"});
    assert_eq!(evaluate(&denied, PRODUCT), Outcome::Unknown);

    let mut partial = snapshot("7260");
    partial["textfilecontent54"] = json!({});
    partial["software_coverage"]["files"]["status"] = json!("partial");
    assert_eq!(evaluate(&partial, PRODUCT), Outcome::Unknown);

    let mut old_agent = snapshot("7260");
    old_agent["software_coverage"]["registry"]
        .as_object_mut()
        .unwrap()
        .remove("capabilities");
    assert_eq!(evaluate(&old_agent, PRODUCT), Outcome::Unknown);

    let mut partial_registry = snapshot("7260");
    partial_registry["software_coverage"]["registry"]["status"] = json!("partial");
    assert_eq!(evaluate(&partial_registry, PRODUCT), Outcome::Unknown);

    let malformed = snapshot("not-a-build");
    assert_eq!(evaluate(&malformed, PRODUCT), Outcome::Unknown);
}

#[test]
fn adaudit_materializer_rejects_unpinned_shapes() {
    for (from, to) in [
        (">ADAudit Plus</w:value>", ">ADAudit Plus Trial</w:value>"),
        (r#"action="include""#, r#"action="exclude""#),
        (r#"windows_view="32_bit""#, r#"windows_view="64_bit""#),
        (
            r"^[\w\W]*?product.version=(\d+\.\d+)[\w\W]*$",
            r"^[\w\W]*?product.version=(.*?)[\w\W]*$",
        ),
        (
            r#"<literal_component>\conf</literal_component>"#,
            r#"<literal_component>\other</literal_component>"#,
        ),
        (
            r#"object_ref="oval:ru.altx-soft.win:obj:45038" item_field="subexpression""#,
            r#"object_ref="oval:ru.altx-soft.win:obj:45038" item_field="text""#,
        ),
        (">7.2.7270</i:value>", ">7.2.7271</i:value>"),
    ] {
        let changed = super::oval::document(
            RULES.replace(from, to).as_bytes(),
            super::oval::MAX_DEFINITIONS_FILE,
            "mutated ADAudit shape",
        )
        .unwrap();
        assert_eq!(
            evaluate_with(&changed, &snapshot("7260"), PRODUCT),
            Outcome::Unknown,
            "mutation must not be accepted: {from}"
        );
    }
}

#[test]
fn adaudit_server_normalization_requires_machine_registry_capability() {
    let raw = json!({
        "platform":"windows", "host":"example", "os":"Microsoft Windows 10 Pro",
        "release":"10.0.19045", "build":"19045", "architecture":"64-bit",
        "software":[
            {"name":"ADAudit Plus", "version":"ignored", "source":"registry", "reference":UNINSTALL_KEY,
             "install_home":r"D:\InstallHome", "install_location":INSTALL},
            {"name":"User", "version":"1", "source":"user_registry", "reference":"HKCU\\User", "install_location":r"C:\User"},
            {"name":"MSI", "version":"1", "source":"msi", "reference":"{MSI}", "install_location":r"C:\Msi"}
        ],
        "software_coverage":{"registry":{"status":"complete", "capabilities":["install_location"]}}
    });
    let normalized = crate::inventory::windows_report(&raw).unwrap();
    assert_eq!(
        normalized["software"][0]["evidence"][0]["install_location"],
        INSTALL
    );
    assert_eq!(
        normalized["software"][0]["evidence"][0]["install_home"],
        r"D:\InstallHome"
    );
    for row in &normalized["software"].as_array().unwrap()[1..] {
        assert!(row["evidence"][0].get("install_location").is_none());
    }
    let mut old = raw;
    old["software_coverage"]["registry"]
        .as_object_mut()
        .unwrap()
        .remove("capabilities");
    let normalized = crate::inventory::windows_report(&old).unwrap();
    assert!(
        normalized["software"][0]["evidence"][0]
            .get("install_location")
            .is_none()
    );
    assert_eq!(
        normalized["software"][0]["evidence"][0]["install_home"],
        r"D:\InstallHome"
    );
}
