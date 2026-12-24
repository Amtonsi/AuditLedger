use serde_json::{Value, json};

use super::{Evaluation, Outcome, WIN_FACTS, XmlNode};

pub(crate) const RULES: &str = r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:i="http://oval.mitre.org/XMLSchema/oval-definitions-5#independent" xmlns:ns1="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <generator><c:schema_version>5.11</c:schema_version><c:timestamp>2026-11-11T11:08:01</c:timestamp></generator>
  <definitions>
    <definition class="inventory" id="oval:ru.altx-soft.win:def:58951" version="2"><metadata><title>Zoho ManageEngine ADSelfService Plus is installed</title></metadata><criteria><criterion test_ref="oval:ru.altx-soft.win:tst:57427"/><criterion test_ref="oval:ru.altx-soft.win:tst:57428"/><criterion test_ref="oval:ru.altx-soft.win:tst:57429"/><criterion test_ref="oval:ru.altx-soft.win:tst:57430"/></criteria></definition>
    <definition class="vulnerability" id="oval:ru.altx-soft.win:def:78906" version="7"><metadata><title>ADSelfService Plus BDU:2021-05099</title><reference source="CVE" ref_id="CVE-2021-40539"/></metadata><criteria><extend_definition definition_ref="oval:ru.altx-soft.win:def:58951"/><criterion test_ref="oval:ru.altx-soft.win:tst:86050"/></criteria></definition>
    <definition class="vulnerability" id="oval:ru.altx-soft.win:def:100159" version="2"><metadata><title>ADSelfService Plus BDU:2024-05915</title><reference source="CVE" ref_id="CVE-2024-36037"/></metadata><criteria><extend_definition definition_ref="oval:ru.altx-soft.win:def:58951"/><criterion test_ref="oval:ru.altx-soft.win:tst:107728"/></criteria></definition>
    <definition class="vulnerability" id="oval:ru.altx-soft.win:def:97310" version="2"><metadata><title>ADSelfService Plus BDU:2024-01138</title><reference source="CVE" ref_id="CVE-2024-0252"/></metadata><criteria><extend_definition definition_ref="oval:ru.altx-soft.win:def:58951"/><criterion test_ref="oval:ru.altx-soft.win:tst:105572"/></criteria></definition>
    <definition class="vulnerability" id="oval:ru.altx-soft.win:def:114542" version="2"><metadata><title>ADSelfService Plus BDU:2025-02408</title><reference source="CVE" ref_id="CVE-2025-1723"/></metadata><criteria><extend_definition definition_ref="oval:ru.altx-soft.win:def:58951"/><criterion test_ref="oval:ru.altx-soft.win:tst:115887"/></criteria></definition>
  </definitions>
  <tests>
    <w:registry_test check="at least one" check_existence="at_least_one_exists" id="oval:ru.altx-soft.win:tst:57427" version="1"><w:object object_ref="oval:ru.altx-soft.win:obj:45656"/></w:registry_test>
    <i:textfilecontent54_test id="oval:ru.altx-soft.win:tst:57428" version="1" check_existence="at_least_one_exists" check="at least one"><i:object object_ref="oval:ru.altx-soft.win:obj:45657"/></i:textfilecontent54_test>
    <i:textfilecontent54_test id="oval:ru.altx-soft.win:tst:57429" version="1" check_existence="at_least_one_exists" check="at least one"><i:object object_ref="oval:ru.altx-soft.win:obj:45659"/></i:textfilecontent54_test>
    <i:variable_test id="oval:ru.altx-soft.win:tst:57430" check="all" check_existence="at_least_one_exists" version="1"><i:object object_ref="oval:ru.altx-soft.win:obj:45660"/></i:variable_test>
    <i:variable_test id="oval:ru.altx-soft.win:tst:86050" check="all" check_existence="at_least_one_exists" version="1"><i:object object_ref="oval:ru.altx-soft.win:obj:45660"/><i:state state_ref="oval:ru.altx-soft.win:ste:41619"/></i:variable_test>
    <i:variable_test id="oval:ru.altx-soft.win:tst:107728" check="all" check_existence="at_least_one_exists" version="1"><i:object object_ref="oval:ru.altx-soft.win:obj:45660"/><i:state state_ref="oval:ru.altx-soft.win:ste:53217"/></i:variable_test>
    <i:variable_test id="oval:ru.altx-soft.win:tst:105572" check="all" check_existence="at_least_one_exists" version="1"><i:object object_ref="oval:ru.altx-soft.win:obj:45660"/><i:state state_ref="oval:ru.altx-soft.win:ste:51186"/></i:variable_test>
    <i:variable_test id="oval:ru.altx-soft.win:tst:115887" check="all" check_existence="at_least_one_exists" version="1"><i:object object_ref="oval:ru.altx-soft.win:obj:45660"/><i:state state_ref="oval:ru.altx-soft.win:ste:63082"/></i:variable_test>
  </tests>
  <objects>
    <w:registry_object id="oval:ru.altx-soft.win:obj:48631" version="5"><w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key operation="pattern match">^Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\.*$</w:key><w:name>DisplayName</w:name></w:registry_object>
    <w:registry_object id="oval:ru.altx-soft.win:obj:45656" version="2"><ns1:set><ns1:object_reference>oval:ru.altx-soft.win:obj:48631</ns1:object_reference><ns1:filter action="include">oval:ru.altx-soft.win:ste:14985</ns1:filter></ns1:set></w:registry_object>
    <i:textfilecontent54_object id="oval:ru.altx-soft.win:obj:45657" version="1"><i:path var_ref="oval:ru.altx-soft.win:var:2350" var_check="at least one"/><i:filename>product.conf</i:filename><i:pattern operation="pattern match">^[\w\W]*?product.version=(.*?)\n[\w\W]*$</i:pattern><i:instance datatype="int">1</i:instance></i:textfilecontent54_object>
    <w:registry_object id="oval:ru.altx-soft.win:obj:45658" version="1"><w:behaviors windows_view="32_bit"/><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key var_ref="oval:ru.altx-soft.win:var:2351" var_check="at least one"/><w:name>InstallLocation</w:name></w:registry_object>
    <i:textfilecontent54_object id="oval:ru.altx-soft.win:obj:45659" version="2"><i:path var_ref="oval:ru.altx-soft.win:var:2350" var_check="at least one"/><i:filename>product.conf</i:filename><i:pattern operation="pattern match">^[\w\W]*?product.build_number=(.*?)\n[\w\W]*$</i:pattern><i:instance datatype="int">1</i:instance></i:textfilecontent54_object>
    <i:variable_object id="oval:ru.altx-soft.win:obj:45660" version="1"><i:var_ref>oval:ru.altx-soft.win:var:2352</i:var_ref></i:variable_object>
  </objects>
  <states>
    <w:registry_state id="oval:ru.altx-soft.win:ste:14985" version="1"><w:value>ADSelfService Plus</w:value></w:registry_state>
    <i:variable_state id="oval:ru.altx-soft.win:ste:41619" version="1"><i:value datatype="version" entity_check="at least one" operation="less than">6.1.6114</i:value></i:variable_state>
    <i:variable_state id="oval:ru.altx-soft.win:ste:53217" version="1"><i:value datatype="version" entity_check="at least one" operation="less than">6.4.6401</i:value></i:variable_state>
    <i:variable_state id="oval:ru.altx-soft.win:ste:51186" version="1"><i:value datatype="version" entity_check="at least one" operation="less than">6.4.6402</i:value></i:variable_state>
    <i:variable_state id="oval:ru.altx-soft.win:ste:63082" version="1"><i:value datatype="version" entity_check="at least one" operation="less than">6.5.6511</i:value></i:variable_state>
  </states>
  <variables>
    <local_variable id="oval:ru.altx-soft.win:var:2350" version="1" datatype="string"><concat><object_component item_field="value" object_ref="oval:ru.altx-soft.win:obj:45658"/><literal_component>\conf</literal_component></concat></local_variable>
    <local_variable id="oval:ru.altx-soft.win:var:2351" version="1" datatype="string"><object_component item_field="key" object_ref="oval:ru.altx-soft.win:obj:45656"/></local_variable>
    <local_variable id="oval:ru.altx-soft.win:var:2352" version="1" datatype="string"><concat><object_component object_ref="oval:ru.altx-soft.win:obj:45657" item_field="subexpression"/><literal_component>.</literal_component><object_component object_ref="oval:ru.altx-soft.win:obj:45659" item_field="subexpression"/></concat></local_variable>
  </variables><ds:Signature/>
</oval_definitions>"#;

pub(crate) const PRODUCT: &str = "oval:ru.altx-soft.win:def:58951";
pub(crate) const VULNERABILITIES: [&str; 4] = [
    "oval:ru.altx-soft.win:def:78906",
    "oval:ru.altx-soft.win:def:100159",
    "oval:ru.altx-soft.win:def:97310",
    "oval:ru.altx-soft.win:def:114542",
];
const BOUNDARIES: [(&str, &str, &str, &str); 4] = [
    (VULNERABILITIES[0], "6.1", "6113", "6114"),
    (VULNERABILITIES[1], "6.4", "6400", "6401"),
    (VULNERABILITIES[2], "6.4", "6401", "6402"),
    (VULNERABILITIES[3], "6.5", "6510", "6511"),
];
pub(crate) const INSTALL: &str = r"C:\ADSelfService Plus";
pub(crate) const PRODUCT_CONF: &str = r"C:\ADSelfService Plus\conf\product.conf";
pub(crate) const UNINSTALL_KEY: &str =
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{ADSelfService Plus}";

pub(crate) fn definitions() -> XmlNode {
    super::oval::document(
        RULES.as_bytes(),
        super::oval::MAX_DEFINITIONS_FILE,
        "official ADSelfService Plus OVAL fixture",
    )
    .unwrap()
}

pub(crate) fn snapshot(version: &str, build: &str) -> Value {
    let mut report = super::fixture::snapshot();
    report["software_coverage"]["registry"]["capabilities"] = json!(["install_location"]);
    report["software"].as_array_mut().unwrap().push(json!({
        "kind":"application", "name":"ADSelfService Plus", "version":"ignored DisplayVersion", "vendor":"Zoho",
        "evidence":[{"source":"registry", "reference":UNINSTALL_KEY, "install_location":INSTALL}]
    }));
    report["textfilecontent54"] = json!({
        PRODUCT_CONF:{"status":"complete", "lines":[format!("product.version={version}"), format!("product.build_number={build}"), ""]}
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
fn adselfservice_official_fixture_distinguishes_all_vulnerability_boundaries() {
    for (identifier, version, vulnerable, safe) in BOUNDARIES {
        assert_eq!(
            evaluate(&snapshot(version, vulnerable), identifier),
            Outcome::True,
            "{identifier} must be vulnerable below its official boundary"
        );
        assert_eq!(
            evaluate(&snapshot(version, safe), identifier),
            Outcome::False,
            "{identifier} must be safe at its official boundary"
        );
    }
    for identifier in VULNERABILITIES {
        assert_eq!(
            evaluate(&snapshot("6.1", "6113"), identifier),
            Outcome::True
        );
        assert_eq!(
            evaluate(&snapshot("6.5", "6511"), identifier),
            Outcome::False
        );
    }
    assert_eq!(evaluate(&snapshot("6.1", "6113"), PRODUCT), Outcome::True);
    assert_eq!(evaluate(&snapshot("6.5", "6511"), PRODUCT), Outcome::True);
}

#[test]
fn adselfservice_exact_filter_multi_install_provenance_and_mixed_versions() {
    const SECOND: &str = r"D:\ADSelfService Second";
    const SECOND_CONF: &str = r"D:\ADSelfService Second\conf\product.conf";
    const SECOND_KEY: &str =
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Second";
    let mut report = snapshot("6.1", "6113");
    push_registry(
        &mut report,
        "ADSelfService Plus",
        "registry",
        SECOND_KEY,
        Some(SECOND),
    );
    report["textfilecontent54"][SECOND_CONF] = json!({
        "status":"complete", "lines":["product.version=6.5", "product.build_number=6511", ""]
    });
    for (name, key) in [
        ("ADSelfService Plus Trial", "Trial"),
        ("adselfservice plus", "Case"),
        ("Zoho ManageEngine ADSelfService Plus", "FullZoho"),
    ] {
        push_registry(
            &mut report,
            name,
            "registry",
            &format!(r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{key}"),
            Some(r"C:\Excluded"),
        );
    }
    push_registry(
        &mut report,
        "ADSelfService Plus",
        "registry",
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Native64",
        Some(r"C:\Native64"),
    );
    push_registry(
        &mut report,
        "ADSelfService Plus",
        "user_registry",
        r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Uninstall\User",
        Some(r"C:\User"),
    );
    push_registry(
        &mut report,
        "ADSelfService Plus",
        "msi",
        UNINSTALL_KEY,
        Some(r"C:\Msi"),
    );

    let definitions = definitions();
    let facts = facts(&report, &definitions);
    let all = collected(&facts, "oval:ru.altx-soft.win:obj:48631");
    assert_eq!(all.attribute("flag"), "complete");
    assert_eq!(referenced_items(&facts, all).len(), 5);
    let filtered = collected(&facts, "oval:ru.altx-soft.win:obj:45656");
    let filtered_items = referenced_items(&facts, filtered);
    assert_eq!(filtered_items.len(), 2);
    for item in filtered_items {
        assert_eq!(
            item.child(WIN_FACTS, "value")
                .map(|node| node.text.as_str()),
            Some("ADSelfService Plus")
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
        assert_eq!(
            item.children
                .iter()
                .find(|node| node.name == "windows_view")
                .unwrap()
                .text,
            "32_bit"
        );
    }
    let locations = collected(&facts, "oval:ru.altx-soft.win:obj:45658");
    assert_eq!(referenced_items(&facts, locations).len(), 2);
    assert_eq!(
        locations
            .children(super::SC, "variable_value")
            .map(|binding| binding.text.clone())
            .collect::<std::collections::BTreeSet<_>>(),
        std::collections::BTreeSet::from([
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{ADSelfService Plus}".to_string(),
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Second".to_string(),
        ])
    );
    for identifier in [
        "oval:ru.altx-soft.win:obj:45657",
        "oval:ru.altx-soft.win:obj:45659",
    ] {
        let text = collected(&facts, identifier);
        assert_eq!(referenced_items(&facts, text).len(), 2);
        assert_eq!(
            text.children(super::SC, "variable_value")
                .map(|binding| binding.text.clone())
                .collect::<std::collections::BTreeSet<_>>(),
            std::collections::BTreeSet::from([
                r"C:\ADSelfService Plus\conf".to_string(),
                r"D:\ADSelfService Second\conf".to_string(),
            ])
        );
    }
    let version = collected(&facts, "oval:ru.altx-soft.win:obj:45660");
    let values = version
        .children(super::SC, "variable_value")
        .map(|binding| binding.text.clone())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        values,
        std::collections::BTreeSet::from([
            "6.1.6113".to_string(),
            "6.1.6511".to_string(),
            "6.5.6113".to_string(),
            "6.5.6511".to_string(),
        ])
    );
    assert_eq!(evaluate_with(&definitions, &report, PRODUCT), Outcome::True);
    for identifier in VULNERABILITIES {
        assert_eq!(
            evaluate_with(&definitions, &report, identifier),
            Outcome::False,
            "the official variable tests use check=all for every mixed-install value"
        );
    }
    let provenance = super::variable_provenance(&definitions, &facts);
    let variable = provenance
        .iter()
        .find(|row| row["object"] == "oval:ru.altx-soft.win:obj:45660")
        .unwrap();
    assert_eq!(
        variable["sources"],
        json!([
            "oval:ru.altx-soft.win:obj:45657",
            "oval:ru.altx-soft.win:obj:45659"
        ])
    );
    assert_eq!(
        variable["source_fields"],
        json!([
            {"object":"oval:ru.altx-soft.win:obj:45657", "field":"subexpression"},
            {"object":"oval:ru.altx-soft.win:obj:45659", "field":"subexpression"}
        ])
    );
    let text_provenance = super::textfilecontent_provenance(&definitions, &facts);
    for identifier in [
        "oval:ru.altx-soft.win:obj:45657",
        "oval:ru.altx-soft.win:obj:45659",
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
                .all(|binding| binding["variable_id"] == "oval:ru.altx-soft.win:var:2350")
        );
    }
}

#[test]
fn adselfservice_outcome_matrix_distinguishes_absence_unknown_and_missing_lf() {
    let mut absent = snapshot("6.1", "6113");
    absent["software"]
        .as_array_mut()
        .unwrap()
        .retain(|row| row["name"] != "ADSelfService Plus");
    absent["textfilecontent54"] = json!({});
    assert_eq!(evaluate(&absent, PRODUCT), Outcome::False);
    for identifier in VULNERABILITIES {
        assert_eq!(evaluate(&absent, identifier), Outcome::False);
    }

    let mut no_location = snapshot("6.1", "6113");
    no_location["software"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|row| row["name"] == "ADSelfService Plus")
        .unwrap()["evidence"][0]
        .as_object_mut()
        .unwrap()
        .remove("install_location");
    assert_eq!(evaluate(&no_location, PRODUCT), Outcome::Unknown);

    let mut missing_file = snapshot("6.1", "6113");
    missing_file["textfilecontent54"] = json!({});
    let definitions = definitions();
    let missing_facts = facts(&missing_file, &definitions);
    for identifier in [
        "oval:ru.altx-soft.win:obj:45657",
        "oval:ru.altx-soft.win:obj:45659",
    ] {
        assert_eq!(
            collected(&missing_facts, identifier).attribute("flag"),
            "does not exist"
        );
    }
    assert_eq!(
        evaluate_with(&definitions, &missing_file, PRODUCT),
        Outcome::False
    );
    for identifier in VULNERABILITIES {
        assert_eq!(
            evaluate_with(&definitions, &missing_file, identifier),
            Outcome::False
        );
    }

    for status in ["unavailable", "stale"] {
        let mut denied = snapshot("6.1", "6113");
        denied["textfilecontent54"][PRODUCT_CONF] =
            json!({"status":status, "reason":"access_denied"});
        assert_eq!(evaluate(&denied, PRODUCT), Outcome::Unknown, "{status}");
    }

    let mut partial = snapshot("6.1", "6113");
    partial["textfilecontent54"] = json!({});
    partial["software_coverage"]["files"]["status"] = json!("partial");
    assert_eq!(evaluate(&partial, PRODUCT), Outcome::Unknown);

    let mut old_agent = snapshot("6.1", "6113");
    old_agent["software_coverage"]["registry"]
        .as_object_mut()
        .unwrap()
        .remove("capabilities");
    assert_eq!(evaluate(&old_agent, PRODUCT), Outcome::Unknown);

    let mut partial_registry = snapshot("6.1", "6113");
    partial_registry["software_coverage"]["registry"]["status"] = json!("partial");
    assert_eq!(evaluate(&partial_registry, PRODUCT), Outcome::Unknown);

    assert_eq!(
        evaluate(&snapshot("6.x", "6113"), PRODUCT),
        Outcome::Unknown
    );

    let mut no_lf = snapshot("6.1", "6113");
    no_lf["textfilecontent54"][PRODUCT_CONF]["lines"] =
        json!(["product.version=6.1", "product.build_number=6113"]);
    let no_lf_facts = facts(&no_lf, &definitions);
    assert_eq!(
        collected(&no_lf_facts, "oval:ru.altx-soft.win:obj:45657").attribute("flag"),
        "complete"
    );
    assert_eq!(
        collected(&no_lf_facts, "oval:ru.altx-soft.win:obj:45659").attribute("flag"),
        "does not exist"
    );
    assert_eq!(evaluate_with(&definitions, &no_lf, PRODUCT), Outcome::False);
    for identifier in VULNERABILITIES {
        assert_eq!(
            evaluate_with(&definitions, &no_lf, identifier),
            Outcome::False
        );
    }
}

#[test]
fn adselfservice_materializer_rejects_unpinned_shapes_versions_and_boundaries() {
    for (from, to) in [
        (
            ">ADSelfService Plus</w:value>",
            ">ADSelfService Plus Trial</w:value>",
        ),
        (r#"action="include""#, r#"action="exclude""#),
        (r#"windows_view="32_bit""#, r#"windows_view="64_bit""#),
        (
            r"^[\w\W]*?product.version=(.*?)\n[\w\W]*$",
            r"^[\w\W]*?product.version=(\d+\.\d+)[\w\W]*$",
        ),
        (
            r#"id="oval:ru.altx-soft.win:obj:45657" version="1""#,
            r#"id="oval:ru.altx-soft.win:obj:45657" version="2""#,
        ),
        (
            r#"id="oval:ru.altx-soft.win:obj:45659" version="2""#,
            r#"id="oval:ru.altx-soft.win:obj:45659" version="1""#,
        ),
        (
            r#"<literal_component>\conf</literal_component>"#,
            r#"<literal_component>\other</literal_component>"#,
        ),
        (
            r#"object_ref="oval:ru.altx-soft.win:obj:45657" item_field="subexpression""#,
            r#"object_ref="oval:ru.altx-soft.win:obj:45657" item_field="text""#,
        ),
        (">6.1.6114</i:value>", ">6.1.6115</i:value>"),
        (">6.4.6401</i:value>", ">6.4.6402</i:value>"),
        (">6.4.6402</i:value>", ">6.4.6403</i:value>"),
        (">6.5.6511</i:value>", ">6.5.6512</i:value>"),
    ] {
        let changed = super::oval::document(
            RULES.replace(from, to).as_bytes(),
            super::oval::MAX_DEFINITIONS_FILE,
            "mutated ADSelfService shape",
        )
        .unwrap();
        assert_eq!(
            evaluate_with(&changed, &snapshot("6.1", "6113"), PRODUCT),
            Outcome::Unknown,
            "mutation must not be accepted: {from}"
        );
    }
}
