use postgres::GenericClient;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

const VERSION_CONSTRAINTS: [&str; 4] = [
    "versionStartIncluding",
    "versionStartExcluding",
    "versionEndIncluding",
    "versionEndExcluding",
];

#[cfg(test)]
fn identity(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'.' | b'_' | b'+' | b'~' | b'-')
        })
}

#[cfg(test)]
pub(crate) fn normalize(value: impl Into<Value>) -> Option<String> {
    let value = value.into();
    let value = value
        .as_str()?
        .trim()
        .trim_matches(['"', '\''])
        .to_ascii_lowercase();
    if let Some(rest) = value.strip_prefix("cpe:/o:") {
        let fields = rest.split(':').collect::<Vec<_>>();
        if fields.len() == 3 && fields.iter().all(|field| identity(field)) {
            return Some(format!("cpe:2.3:o:{rest}:*:*:*:*:*:*:*"));
        }
        return None;
    }
    let rest = value.strip_prefix("cpe:2.3:o:")?;
    let fields = rest.split(':').collect::<Vec<_>>();
    if fields.len() == 10
        && fields[..3].iter().all(|field| identity(field))
        && fields[3..].iter().all(|field| *field == "*")
    {
        return Some(value);
    }
    None
}

fn objects(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or(&[])
}

fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(Value::Number(value)) => value.as_f64() != Some(0.0),
        Some(Value::String(value)) => !value.is_empty(),
        Some(Value::Array(value)) => !value.is_empty(),
        Some(Value::Object(value)) => !value.is_empty(),
    }
}

pub(crate) fn matches(record: &Value, cpe: &str, mapped: Option<&BTreeMap<String, Value>>) -> bool {
    let Some(record) = record.as_object() else {
        return false;
    };
    if matches!(
        record.get("vulnStatus").and_then(Value::as_str),
        Some("Rejected" | "Deferred" | "Awaiting Analysis")
    ) {
        return false;
    }
    for configuration in objects(record.get("configurations").unwrap_or(&Value::Null)) {
        let Some(configuration) = configuration.as_object() else {
            continue;
        };
        let nodes = configuration.get("nodes").and_then(Value::as_array);
        if nodes.is_none_or(|nodes| nodes.len() != 1)
            || truthy(configuration.get("negate"))
            || !matches!(
                configuration
                    .get("operator")
                    .and_then(Value::as_str)
                    .unwrap_or("OR"),
                "AND" | "OR"
            )
        {
            continue;
        }
        let Some(node) = nodes.unwrap()[0].as_object() else {
            continue;
        };
        if truthy(node.get("negate"))
            || truthy(node.get("children"))
            || node.get("operator").and_then(Value::as_str) != Some("OR")
        {
            continue;
        }
        for entry in objects(node.get("cpeMatch").unwrap_or(&Value::Null)) {
            let Some(entry) = entry.as_object() else {
                continue;
            };
            if entry.get("vulnerable") != Some(&Value::Bool(true)) {
                continue;
            }
            if entry.get("criteria").and_then(Value::as_str) == Some(cpe)
                && !VERSION_CONSTRAINTS
                    .iter()
                    .any(|key| entry.contains_key(*key))
            {
                return true;
            }
            let identifier = entry
                .get("matchCriteriaId")
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase);
            let criterion =
                identifier.and_then(|identifier| mapped.and_then(|mapped| mapped.get(&identifier)));
            if let Some(criterion) = criterion.filter(|criterion| {
                criterion
                    .as_object()
                    .is_some_and(|criterion| !criterion.is_empty())
            }) {
                if entry.get("criteria") == criterion.get("criteria")
                    && VERSION_CONSTRAINTS
                        .iter()
                        .all(|key| entry.get(*key) == criterion.get(*key))
                {
                    return true;
                }
            }
        }
    }
    false
}

fn valid_cve(value: &str) -> bool {
    value.strip_prefix("CVE-").is_some_and(|rest| {
        rest.split_once('-').is_some_and(|(year, sequence)| {
            year.len() == 4
                && year.bytes().all(|byte| byte.is_ascii_digit())
                && (4..=19).contains(&sequence.len())
                && sequence.bytes().all(|byte| byte.is_ascii_digit())
        })
    })
}

fn dictionary_matches(
    database: &mut impl GenericClient,
    cpe: &str,
) -> Result<BTreeMap<String, Value>, postgres::Error> {
    let products = database.query(
        "SELECT r.external_id FROM catalog_sources s JOIN catalog_records r ON r.revision_id = s.active_revision
         WHERE s.name = 'nvd-cpe' AND r.kind = 'cpe' AND r.normalized @> $1",
        &[&json!({"cpeName":cpe, "deprecated":false})],
    )?;
    if products.is_empty() {
        return Ok(BTreeMap::new());
    }
    let names = products
        .into_iter()
        .map(|row| row.get::<_, String>(0).to_ascii_lowercase())
        .collect::<BTreeSet<_>>();
    let rows = database.query(
        "SELECT r.external_id, r.normalized FROM catalog_sources s JOIN catalog_records r ON r.revision_id = s.active_revision
         WHERE s.name = 'nvd-match' AND r.kind = 'cpe_match' AND r.normalized @> $1",
        &[&json!({"status":"Active", "matches":[{"cpeName":cpe}]})],
    )?;
    let mut mapped = BTreeMap::new();
    for row in rows {
        let criterion: Value = row.get(1);
        if !criterion
            .get("criteria")
            .and_then(Value::as_str)
            .is_some_and(|value| !value.is_empty())
        {
            continue;
        }
        let linked = objects(criterion.get("matches").unwrap_or(&Value::Null))
            .iter()
            .any(|name| {
                name.get("cpeName").and_then(Value::as_str) == Some(cpe)
                    && name
                        .get("cpeNameId")
                        .and_then(Value::as_str)
                        .is_some_and(|identifier| names.contains(&identifier.to_ascii_lowercase()))
            });
        if !linked {
            continue;
        }
        let identifier: String = row.get(0);
        if crate::consolidation::valid_uuid(&identifier) {
            mapped.insert(identifier.to_ascii_lowercase(), criterion);
        }
    }
    Ok(mapped)
}

pub(crate) fn evaluate(database: &mut impl GenericClient, cpe: &str) -> Value {
    let unavailable = json!({"source":"nvd-cve", "cpe":cpe, "status":"unavailable", "findings":[]});
    let evaluated: Result<Option<_>, postgres::Error> = (|| {
        let mut transaction = database.transaction()?;
        let revision = transaction.query_opt(
            "SELECT r.id::text, r.revision_label, r.coverage FROM catalog_sources s JOIN catalog_revisions r ON r.id = s.active_revision
             WHERE s.name = 'nvd-cve'",
            &[],
        )?;
        let Some(revision) = revision else {
            transaction.commit()?;
            return Ok(None);
        };
        let revision_id: String = revision.get(0);
        let revision_label: String = revision.get(1);
        let coverage: String = revision.get(2);
        let old_timeout: String = transaction
            .query_one("SELECT current_setting('statement_timeout') AS value", &[])?
            .get(0);
        transaction.execute("SELECT set_config('statement_timeout', '5s', true)", &[])?;
        let mapped = dictionary_matches(&mut transaction, cpe)?;
        let identifiers = mapped.keys().cloned().collect::<Vec<_>>();
        let documents = transaction.query(
            "SELECT external_id, normalized FROM catalog_records
             WHERE revision_id = $1::text::uuid AND kind = 'vulnerability' AND EXISTS (
                 SELECT FROM jsonb_path_query(normalized,
                     '$.configurations[*].nodes[*].cpeMatch[*] ? (@.vulnerable == true)') AS entry(value)
                 WHERE entry.value->>'criteria' = $2 OR lower(entry.value->>'matchCriteriaId') = ANY($3::text[])
             ) ORDER BY external_id",
            &[&revision_id, &cpe, &identifiers],
        )?;
        transaction.execute(
            "SELECT set_config('statement_timeout', $1, true)",
            &[&old_timeout],
        )?;
        transaction.commit()?;
        Ok(Some((revision_label, coverage, documents, mapped)))
    })();
    let Ok(Some((revision, coverage, documents, mapped))) = evaluated else {
        return unavailable;
    };
    let mut findings = Vec::new();
    for row in documents {
        let identifier: String = row.get(0);
        let record: Value = row.get(1);
        if !valid_cve(&identifier) || !matches(&record, cpe, Some(&mapped)) {
            continue;
        }
        let direct = matches(&record, cpe, None);
        findings.push(json!({
            "id":identifier, "status":"probable", "source":"nvd-cve",
            "reason":if direct {
                "Точный CPE выпуска Linux совпадает с записанным условием NVD."
            } else {
                "Точный CPE выпуска Linux связан с условием CVE через NVD CPE и NVD CPE Match."
            }
        }));
    }
    json!({
        "source":"nvd-cve", "cpe":cpe, "status":"evaluated", "revision":revision,
        "coverage":coverage, "findings":findings,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use std::collections::BTreeMap;

    const CPE: &str = "cpe:2.3:o:canonical:ubuntu_linux:24.04:*:*:*:*:*:*:*";

    #[test]
    fn normalizes_only_literal_linux_os_cpe() {
        assert_eq!(
            super::normalize("\"cpe:/o:canonical:ubuntu_linux:24.04\"").as_deref(),
            Some(CPE)
        );
        assert_eq!(
            super::normalize("cpe:2.3:o:canonical:ubuntu_linux:24.04:*:*:*:*:*:*:*").as_deref(),
            Some(CPE)
        );
        assert_eq!(
            super::normalize("cpe:/a:canonical:ubuntu_linux:24.04"),
            None
        );
        assert_eq!(super::normalize("cpe:/o:canonical:ubuntu_linux:*"), None);
        assert_eq!(
            super::normalize("cpe:/o:canonical:ubuntu_linux:24.04:en"),
            None
        );
        assert_eq!(super::normalize(json!(null)), None);
    }

    fn document(entry: Value) -> Value {
        json!({"configurations":[{"nodes":[{"operator":"OR", "cpeMatch":[entry]}]}]})
    }

    #[test]
    fn matches_only_an_exact_unbounded_leaf() {
        let entry = json!({"vulnerable":true, "criteria":CPE});
        let mut record = document(entry.clone());
        assert!(super::matches(&record, CPE, None));
        record["vulnStatus"] = json!("Rejected");
        assert!(!super::matches(&record, CPE, None));
        record["vulnStatus"] = json!("Analyzed");
        let mut bounded = entry.clone();
        bounded["versionEndExcluding"] = json!("24.05");
        assert!(!super::matches(&document(bounded), CPE, None));
        record["configurations"][0]["nodes"]
            .as_array_mut()
            .unwrap()
            .push(json!({"operator":"OR", "cpeMatch":[entry]}));
        assert!(!super::matches(&record, CPE, None));
    }

    #[test]
    #[ignore = "requires an isolated PostgreSQL test database"]
    fn active_catalog_evaluates_direct_and_mapped_findings_and_restores_timeout() {
        crate::db::migrate(false).unwrap();
        let mut database = crate::db::connect_from_environment().unwrap();
        let mut transaction = database.transaction().unwrap();
        let before: String = transaction
            .query_one("SELECT current_setting('statement_timeout')", &[])
            .unwrap()
            .get(0);
        let revision: String = transaction
            .query_one(
                "INSERT INTO catalog_revisions(source,content_sha256,revision_label,coverage)
                 VALUES ('nvd-cve',repeat('3',64),'fixture-cpe','selection') RETURNING id::text",
                &[],
            )
            .unwrap()
            .get(0);
        transaction
            .execute(
                "INSERT INTO catalog_documents VALUES ($1::text::uuid,'cpe.json','https://nvd.nist.gov/','fixture',repeat('4',64))",
                &[&revision],
            )
            .unwrap();
        transaction
            .execute(
                "UPDATE catalog_sources SET active_revision=$1::text::uuid WHERE name='nvd-cve'",
                &[&revision],
            )
            .unwrap();
        let leaf = json!({"operator":"OR", "cpeMatch":[{"criteria":CPE, "vulnerable":true}]});
        for (suffix, nodes) in [(1, vec![leaf.clone()]), (2, vec![leaf.clone(), leaf])] {
            transaction
                .execute(
                    "INSERT INTO catalog_records VALUES ($1::text::uuid,$2,'vulnerability',$3,'cpe.json',repeat('5',64))",
                    &[&revision, &format!("CVE-2099-5000{suffix}"), &json!({"configurations":[{"nodes":nodes}]})],
                )
                .unwrap();
        }
        let evaluated = super::evaluate(&mut transaction, CPE);
        assert_eq!(evaluated["revision"], "fixture-cpe");
        assert_eq!(evaluated["findings"].as_array().unwrap().len(), 1);
        assert_eq!(evaluated["findings"][0]["id"], "CVE-2099-50001");
        assert!(
            evaluated["findings"][0]["reason"]
                .as_str()
                .unwrap()
                .contains("совпадает")
        );
        let product = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
        let matched = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        let criterion =
            json!({"criteria":CPE.replace(":24.04:", ":*:"), "versionEndIncluding":"24.04"});
        let mut match_document = criterion.clone();
        match_document["status"] = json!("Active");
        match_document["matches"] = json!([{"cpeName":CPE, "cpeNameId":product}]);
        for (source, kind, external, normalized, digest) in [
            (
                "nvd-cpe",
                "cpe",
                product,
                json!({"cpeName":CPE, "deprecated":false}),
                "6",
            ),
            ("nvd-match", "cpe_match", matched, match_document, "7"),
        ] {
            let id: String = transaction
                .query_one(
                    "INSERT INTO catalog_revisions(source,content_sha256,revision_label,coverage)
                     VALUES ($1,repeat($2,64),'fixture-dictionary','selection') RETURNING id::text",
                    &[&source, &digest],
                )
                .unwrap()
                .get(0);
            transaction
                .execute(
                    "INSERT INTO catalog_documents VALUES ($1::text::uuid,'link.json','https://nvd.nist.gov/','fixture',repeat('4',64))",
                    &[&id],
                )
                .unwrap();
            transaction
                .execute(
                    "UPDATE catalog_sources SET active_revision=$1::text::uuid WHERE name=$2",
                    &[&id, &source],
                )
                .unwrap();
            transaction
                .execute(
                    "INSERT INTO catalog_records VALUES ($1::text::uuid,$2,$3,$4,'link.json',repeat('5',64))",
                    &[&id, &external, &kind, &normalized],
                )
                .unwrap();
        }
        let mut linked = criterion;
        linked["vulnerable"] = json!(true);
        linked["matchCriteriaId"] = json!(matched.to_ascii_uppercase());
        transaction
            .execute(
                "INSERT INTO catalog_records VALUES ($1::text::uuid,'CVE-2099-50003','vulnerability',$2,'cpe.json',repeat('5',64))",
                &[&revision, &json!({"configurations":[{"nodes":[{"operator":"OR", "cpeMatch":[linked]}]}]})],
            )
            .unwrap();
        let evaluated = super::evaluate(&mut transaction, CPE);
        let identifiers = evaluated["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(identifiers, ["CVE-2099-50001", "CVE-2099-50003"]);
        assert!(
            evaluated["findings"][1]["reason"]
                .as_str()
                .unwrap()
                .contains("NVD CPE Match")
        );
        let after: String = transaction
            .query_one("SELECT current_setting('statement_timeout')", &[])
            .unwrap()
            .get(0);
        assert_eq!(after, before);
        transaction
            .execute(
                "UPDATE catalog_sources SET active_revision=NULL WHERE name='nvd-cve'",
                &[],
            )
            .unwrap();
        assert_eq!(
            super::evaluate(&mut transaction, CPE)["status"],
            "unavailable"
        );
        transaction.rollback().unwrap();
    }

    #[test]
    fn mapped_match_requires_the_same_criterion_and_version_constraints() {
        let criterion =
            json!({"criteria":CPE.replace(":24.04:", ":*:"), "versionEndIncluding":"24.04"});
        let mapped = BTreeMap::from([(
            "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa".to_string(),
            criterion.clone(),
        )]);
        let mut entry = criterion;
        entry["vulnerable"] = json!(true);
        entry["matchCriteriaId"] = json!("AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA");
        assert!(super::matches(&document(entry.clone()), CPE, Some(&mapped)));
        let mut changed = entry;
        changed["versionEndIncluding"] = json!("24.05");
        assert!(!super::matches(&document(changed), CPE, Some(&mapped)));
    }
}
