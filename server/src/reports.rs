use std::net::IpAddr;

use minijinja::context;
use postgres::{Client, GenericClient, error::SqlState};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{auth::AuthError, db::connect_from_environment, projects, sessions::Session};

pub(crate) const READERS: [&str; 4] = ["administrator", "operator", "analyst", "observer"];
pub(crate) const WRITERS: [&str; 2] = ["administrator", "operator"];
pub(crate) const MAX_OVAL_UPLOAD: usize = 240 * 1024;

pub(crate) fn detail(user: &Session, project: &str, run: &str) -> Result<Value, AuthError> {
    let mut db = connect_from_environment()?;
    let mut transaction = db.transaction()?;
    projects::access(&mut transaction, user, project, &READERS)?;
    let row = transaction.query_opt(
        "SELECT r.id::text, r.project_id::text, r.asset_id::text, r.snapshot_id::text, r.status,
            r.created_at::text, r.completed_at::text, r.operation, r.origin_run_id::text,
            r.engine_version, r.rule_sha256, r.rule_pack->>'version', r.source_revisions,
            a.label, s.sha256, s.captured_at::text,
            s.body->>'platform', s.body->>'os_release', s.body->>'architecture', s.body->>'collector'
         FROM runs r JOIN assets a ON a.id = r.asset_id JOIN snapshots s ON s.id = r.snapshot_id
         WHERE r.project_id = $1::text::uuid AND r.id = $2::text::uuid",
        &[&project, &run],
    ).map_err(id_error)?.ok_or(AuthError::NotFound("Обследование не найдено"))?;
    let results = transaction.query(
        "SELECT res.rule_id, res.rule_version, res.status, res.reason, res.confidence, res.severity,
            res.actual, res.expected, spec.item->>'title' AS title,
            spec.item->>'remediation' AS remediation, spec.item->'references' AS references,
            CASE WHEN e.rule_id IS NOT NULL THEN jsonb_build_object(
                'source', e.source, 'method', e.method, 'observed_at', e.observed_at,
                'sha256', e.sha256, 'fragment', e.fragment, 'redacted', e.redacted
            ) END AS evidence
         FROM results res JOIN runs r ON r.id = res.run_id
         JOIN LATERAL jsonb_array_elements(r.rule_pack->'rules') AS spec(item)
            ON spec.item->>'id' = res.rule_id
         LEFT JOIN evidence e ON (e.run_id, e.rule_id) = (res.run_id, res.rule_id)
         WHERE res.run_id = $1::text::uuid ORDER BY res.rule_id",
        &[&run],
    )?.into_iter().map(|row| json!({
        "rule_id": row.get::<_, &str>(0), "rule_version": row.get::<_, &str>(1),
        "status": row.get::<_, &str>(2), "reason": row.get::<_, &str>(3),
        "confidence": row.get::<_, Option<&str>>(4), "severity": row.get::<_, &str>(5),
        "actual": row.get::<_, Value>(6), "expected": row.get::<_, Value>(7),
        "title": row.get::<_, Option<&str>>(8), "remediation": row.get::<_, Option<&str>>(9),
        "references": row.get::<_, Option<Value>>(10), "evidence": row.get::<_, Option<Value>>(11),
    })).collect::<Vec<_>>();
    let attempts = transaction
        .query(
            "SELECT fencing_token, state, started_at::text, completed_at::text FROM attempts
         WHERE run_id = $1::text::uuid ORDER BY fencing_token",
            &[&run],
        )?
        .into_iter()
        .map(|row| {
            json!({
                "fencing_token": row.get::<_, i32>(0), "state": row.get::<_, &str>(1),
                "started_at": row.get::<_, &str>(2), "completed_at": row.get::<_, Option<&str>>(3),
            })
        })
        .collect::<Vec<_>>();
    transaction.commit()?;
    Ok(json!({
        "id": row.get::<_, &str>(0), "project_id": row.get::<_, &str>(1),
        "asset_id": row.get::<_, &str>(2), "snapshot_id": row.get::<_, &str>(3),
        "status": row.get::<_, &str>(4), "created_at": row.get::<_, &str>(5),
        "completed_at": row.get::<_, Option<&str>>(6), "operation": row.get::<_, &str>(7),
        "origin_run_id": row.get::<_, Option<&str>>(8),
        "engine_version": row.get::<_, &str>(9), "rule_sha256": row.get::<_, &str>(10),
        "rule_pack_version": row.get::<_, Option<&str>>(11),
        "source_revisions": row.get::<_, Value>(12),
        "label": row.get::<_, &str>(13), "snapshot_sha256": row.get::<_, &str>(14),
        "captured_at": row.get::<_, &str>(15), "platform": row.get::<_, Option<&str>>(16),
        "os_release": row.get::<_, Option<&str>>(17),
        "architecture": row.get::<_, Option<&str>>(18), "collector": row.get::<_, Option<&str>>(19),
        "results": results, "attempts": attempts,
    }))
}

pub(crate) fn normalize_asset(value: &str) -> Result<String, AuthError> {
    let value = value.trim();
    if value.is_empty()
        || value.chars().count() > 160
        || value
            .chars()
            .any(|character| character <= '\u{001f}' || character == '\u{007f}')
    {
        return Err(AuthError::InvalidInput(
            "Укажите IP или имя узла без управляющих символов.".into(),
        ));
    }
    Ok(value
        .parse::<IpAddr>()
        .map_or_else(|_| value.to_owned(), |address| address.to_string()))
}

pub(crate) fn parse_oval_upload(
    data: &[u8],
    asset: &str,
    platform: &str,
) -> Result<(String, Value), AuthError> {
    if data.len() > MAX_OVAL_UPLOAD {
        return Err(AuthError::InvalidInput(
            "Файл превышает 240 КиБ. Для больших отчётов используйте настроенный источник.".into(),
        ));
    }
    if !matches!(platform, "windows" | "linux") {
        return Err(AuthError::InvalidInput(
            "Выберите платформу Windows или Linux.".into(),
        ));
    }
    let asset = normalize_asset(asset)?;
    let report = crate::oval::parse(data, None)?;
    crate::oval::validate_node(&report, platform, None, &asset)?;
    Ok((asset, report))
}

pub(crate) fn result_page(rows: &[Value], page: usize) -> Result<(Vec<Value>, usize), AuthError> {
    if page == 0 {
        return Err(AuthError::InvalidInput(
            "Номер страницы должен быть положительным.".into(),
        ));
    }
    let pages = rows.len().div_ceil(50);
    if page > pages.max(1) {
        return Err(AuthError::NotFound("Страница отчёта не найдена."));
    }
    Ok((
        rows[(page - 1) * 50..rows.len().min(page * 50)].to_vec(),
        pages,
    ))
}

pub(crate) fn node_report_access(
    db: &mut impl GenericClient,
    user: &Session,
    project: &str,
) -> Result<(), AuthError> {
    projects::access(db, user, project, &WRITERS)?;
    let training: bool = db
        .query_one(
            "SELECT training FROM projects WHERE id = $1::text::uuid",
            &[&project],
        )?
        .get(0);
    if training {
        return Err(AuthError::InvalidInput(
            "Для чтения отчёта выберите рабочий проект.".into(),
        ));
    }
    Ok(())
}

pub(crate) fn save_oval(
    db: &mut impl GenericClient,
    project: &str,
    submitter: &str,
    asset: &str,
    platform: &str,
    source_key: &str,
    source_name: &str,
    data: &[u8],
    report: &Value,
    evidence: Option<&Value>,
) -> Result<String, AuthError> {
    let digest = format!("{:x}", Sha256::digest(data));
    let inserted = db.query_opt(
        "INSERT INTO oval_reports(project_id, asset, platform, source_key, input_sha256, source_name, submitter, report, collector_evidence)
         VALUES ($1::text::uuid, $2, $3, $4, $5, $6, $7::text::uuid, $8, $9)
         ON CONFLICT (project_id, asset, platform, source_key, input_sha256) DO NOTHING RETURNING id::text",
        &[&project, &asset, &platform, &source_key, &digest, &source_name, &submitter, &report, &evidence],
    )?;
    if let Some(row) = inserted {
        let id: &str = row.get(0);
        db.execute("INSERT INTO audit_events(project_id, user_id, event, object_id) VALUES ($1::text::uuid, $2::text::uuid, 'oval_report_imported', $3::text::uuid)",
            &[&project, &submitter, &id])?;
        return Ok(id.to_owned());
    }
    let existing: String = db.query_one(
        "SELECT id::text FROM oval_reports WHERE project_id = $1::text::uuid AND asset = $2 AND platform = $3 AND source_key = $4 AND input_sha256 = $5",
        &[&project, &asset, &platform, &source_key, &digest],
    )?.get(0);
    if evidence.is_some() {
        db.execute("UPDATE oval_reports SET collector_evidence = $2 WHERE id = $1::text::uuid AND collector_evidence IS NULL", &[&existing, &evidence])?;
    }
    Ok(existing)
}

pub(crate) fn import_oval(
    user: &Session,
    project: &str,
    asset: &str,
    platform: &str,
    data: &[u8],
) -> Result<String, AuthError> {
    let mut db = connect_from_environment()?;
    let mut transaction = db.transaction()?;
    node_report_access(&mut transaction, user, project)?;
    let (asset, report) = parse_oval_upload(data, asset, platform)?;
    let id = save_oval(
        &mut transaction,
        project,
        &user.id,
        &asset,
        platform,
        "upload",
        "Загрузка XML",
        data,
        &report,
        None,
    )?;
    transaction.commit()?;
    Ok(id)
}

pub(crate) fn save_applicability(
    db: &mut impl GenericClient,
    project: &str,
    submitter: &str,
    data: &[u8],
    inventory: &crate::applicability::Inventory,
    source: Option<&crate::node_sources::Source>,
    evidence: Option<&Value>,
) -> Result<String, AuthError> {
    save_applicability_revisions(
        db, project, submitter, data, inventory, source, evidence, None,
    )
}

pub(crate) fn save_applicability_revisions(
    db: &mut impl GenericClient,
    project: &str,
    submitter: &str,
    data: &[u8],
    inventory: &crate::applicability::Inventory,
    source: Option<&crate::node_sources::Source>,
    evidence: Option<&Value>,
    selected: Option<&Value>,
) -> Result<String, AuthError> {
    let mut facts = serde_json::to_value(inventory).map_err(|_| AuthError::Unavailable)?;
    if let Some(source) = source {
        facts["import_source"] =
            json!({"id":source.id, "name":source.name, "platform":source.platform});
    }
    let mut references = inventory.references();
    references.sort();
    references.dedup();
    let revisions = if let Some(selected) = selected {
        selected
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(_, value)| value.as_str().map(str::to_owned))
            .collect::<Vec<_>>()
    } else {
        db.query(
            "SELECT active_revision::text FROM catalog_sources WHERE name IN ('bdu', 'bda', 'cve') AND active_revision IS NOT NULL", &[],
        )?.into_iter().map(|row| row.get::<_, String>(0)).collect::<Vec<_>>()
    };
    let records = db.query(
        "SELECT r.external_id, r.normalized, r.revision_id::text, r.sha256, v.revision_label, v.coverage
         FROM catalog_revisions AS v JOIN catalog_records AS r ON r.revision_id = v.id
         WHERE v.id = ANY($1::text[]::uuid[]) AND r.external_id = ANY($2::text[])",
        &[&revisions, &references],
    )?.into_iter().map(|row| {
        let external_id = row.get::<_, String>(0);
        (external_id.clone(), json!({"external_id":external_id, "normalized":row.get::<_, Value>(1),
            "revision":row.get::<_, &str>(2), "sha256":row.get::<_, &str>(3),
            "revision_label":row.get::<_, &str>(4), "coverage":row.get::<_, &str>(5)}))
    }).collect::<std::collections::BTreeMap<_, _>>();
    let results = json!(crate::applicability::evaluate(inventory, &records));
    let digest = format!("{:x}", Sha256::digest(data));
    let id: String = db.query_one(
        "INSERT INTO applicability_reports(project_id, submitter, asset, input_sha256, ruleset, inventory, results, collector_evidence)
         VALUES ($1::text::uuid, $2::text::uuid, $3, $4, $5, $6, $7, $8) RETURNING id::text",
        &[&project, &submitter, &inventory.asset, &digest, &crate::applicability::RULESET, &facts, &results, &evidence],
    )?.get(0);
    db.execute("INSERT INTO audit_events(project_id, user_id, event, object_id) VALUES ($1::text::uuid, $2::text::uuid, 'applicability_report_created', $3::text::uuid)",
        &[&project, &submitter, &id])?;
    Ok(id)
}

pub(crate) fn import_applicability(
    user: &Session,
    project: &str,
    data: &[u8],
) -> Result<String, AuthError> {
    let mut db = connect_from_environment()?;
    let mut transaction = db.transaction()?;
    node_report_access(&mut transaction, user, project)?;
    let inventory = crate::applicability::parse(data)?;
    let id = save_applicability(
        &mut transaction,
        project,
        &user.id,
        data,
        &inventory,
        None,
        None,
    )?;
    transaction.commit()?;
    Ok(id)
}

pub(crate) fn applicability_page(
    user: &Session,
    project: &str,
    asset: &str,
    report_id: Option<&str>,
    scenario: Option<&str>,
    message: Option<&str>,
) -> Result<minijinja::Value, AuthError> {
    let mut db = connect_from_environment()?;
    let role = projects::access(&mut db, user, project, &READERS)?;
    let workspace = crate::views::workspace_project(&mut db, project)?;
    let training = workspace.training;
    let reports = db.query(
        "SELECT id::text, asset, to_char(created_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM'),
            inventory->>'completeness', inventory->>'method'
         FROM applicability_reports WHERE project_id = $1::text::uuid AND ($2 = '' OR asset = $2)
         ORDER BY created_at DESC, id DESC LIMIT 20", &[&project, &asset],
    )?.into_iter().map(|row| json!({"id":row.get::<_, &str>(0), "asset":row.get::<_, &str>(1),
        "created_at":row.get::<_, &str>(2), "completeness":row.get::<_, &str>(3), "method":row.get::<_, &str>(4)})).collect::<Vec<_>>();
    let mut selected = report_id.map(|id| db.query_opt(
        "SELECT id::text, asset, ruleset, inventory, results, input_sha256,
            to_char(created_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM'), collector_evidence
         FROM applicability_reports WHERE project_id = $1::text::uuid AND id = $2::text::uuid", &[&project, &id],
    ).map_err(|error| if error.code() == Some(&SqlState::INVALID_TEXT_REPRESENTATION) {
        AuthError::InvalidInput("Некорректный идентификатор отчёта применимости.".into())
    } else { error.into() })).transpose()?.flatten().map(|row| json!({
        "id":row.get::<_, &str>(0), "asset":row.get::<_, &str>(1), "ruleset":row.get::<_, &str>(2),
        "inventory":row.get::<_, Value>(3), "results":row.get::<_, Value>(4), "input_sha256":row.get::<_, &str>(5),
        "created_at":row.get::<_, &str>(6), "collector_evidence":row.get::<_, Option<Value>>(7)
    }));
    if report_id.is_some() && selected.is_none() {
        return Err(AuthError::NotFound("Отчёт не найден"));
    }
    if let Some(scenario) = scenario {
        selected = Some(crate::applicability::demo(scenario)?);
    }
    Ok(
        context!(request => crate::views::request(&format!("/projects/{project}/network/applicability")),
        project_id => project, project => workspace, user => user, asset => asset,
        can_write => !training && matches!(role.as_str(), "administrator" | "operator"),
        reports => reports, selected => selected, scenario => scenario, message => message),
    )
}

pub(crate) fn get_node_report(
    db: &mut impl GenericClient,
    project: &str,
    report: &str,
) -> Result<Value, AuthError> {
    let row = db
        .query_opt(
            "SELECT id::text, asset, platform, source_key, source_name, input_sha256,
            to_char(created_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM'), report, collector_evidence
         FROM oval_reports WHERE project_id = $1::text::uuid AND id = $2::text::uuid",
            &[&project, &report],
        )
        .map_err(|error| {
            if error.code() == Some(&SqlState::INVALID_TEXT_REPRESENTATION) {
                AuthError::InvalidInput("Некорректный идентификатор отчёта OVAL.".into())
            } else {
                error.into()
            }
        })?
        .ok_or(AuthError::NotFound("Отчёт OVAL не найден."))?;
    Ok(
        json!({"id":row.get::<_, &str>(0), "asset":row.get::<_, &str>(1), "platform":row.get::<_, &str>(2),
        "source_key":row.get::<_, &str>(3), "source_name":row.get::<_, &str>(4), "input_sha256":row.get::<_, &str>(5),
        "created_at":row.get::<_, &str>(6), "report":row.get::<_, Value>(7), "collector_evidence":row.get::<_, Option<Value>>(8)}),
    )
}

fn auth_message(error: &AuthError) -> String {
    match error {
        AuthError::InvalidInput(message) => message.clone(),
        AuthError::NotFound(message) | AuthError::Forbidden(message) => (*message).into(),
        AuthError::Conflict(message) => (*message).into(),
        AuthError::ConflictOwned(message) => message.clone(),
        AuthError::Limited | AuthError::QueueFull => "Повторите попытку позже.".into(),
        _ => "Сервер временно недоступен.".into(),
    }
}

pub(crate) fn coverage_oval(
    user: &Session,
    project: &str,
    source_id: &str,
) -> Result<(String, Value), AuthError> {
    let mut db = connect_from_environment()?;
    node_report_access(&mut db, user, project)?;
    let (sources, _) = crate::node_sources::discover(&mut db, project)?;
    let source = sources
        .into_iter()
        .find(|source| source.id == source_id && source.format == "oval-syschar")
        .ok_or(AuthError::NotFound("Источник характеристик не найден."))?;
    let definitions = source.definitions.as_ref().ok_or_else(|| {
        AuthError::InvalidInput("Для этого источника не заданы определения OVAL.".into())
    })?;
    let (facts, _) =
        crate::node_sources::read_verified_export(&source, crate::oval::MAX_RESULTS_FILE)?;
    let (rules, _) = crate::node_sources::read_definitions(
        definitions,
        crate::oval::MAX_DEFINITIONS_FILE,
        Some(&source.platform),
    )?;
    let characteristics = crate::oval::document(
        &facts,
        crate::oval::MAX_RESULTS_FILE,
        "Файл характеристик OVAL пуст, повреждён или превышает 16 МиБ.",
    )?;
    if !characteristics.is(
        crate::oval::CHARACTERISTICS_NS,
        "oval_system_characteristics",
    ) {
        return Err(AuthError::InvalidInput(
            "Ожидается XML OVAL System Characteristics 5.".into(),
        ));
    }
    let metadata = Value::Object(crate::oval::system_metadata(
        characteristics.child(crate::oval::CHARACTERISTICS_NS, "system_info"),
    ));
    crate::oval::validate_node(
        &metadata,
        &source.platform,
        source.expected_hostname.as_deref(),
        &source.asset,
    )?;
    let definitions = crate::oval::document(
        &rules,
        crate::oval::MAX_DEFINITIONS_FILE,
        "Ожидается OVAL Definitions до 160 МиБ без внешних включений.",
    )?;
    if !definitions.is(crate::oval::DEFINITIONS_NS, "oval_definitions") {
        return Err(AuthError::InvalidInput(
            "Ожидается OVAL Definitions 5.".into(),
        ));
    }
    let mut coverage = crate::oval_evaluator::coverage(&definitions, &characteristics);
    coverage["source"] = json!(source.name);
    Ok((source.asset, coverage))
}

pub(crate) fn pull_oval(
    user: &Session,
    project: &str,
    source_id: &str,
    scope: &str,
) -> Result<(Vec<Value>, Option<String>), AuthError> {
    if source_id.is_empty() == scope.trim().is_empty() {
        return Err(AuthError::InvalidInput(
            "Выберите один источник или диапазон.".into(),
        ));
    }
    let mut db = connect_from_environment()?;
    node_report_access(&mut db, user, project)?;
    let (sources, _) = crate::node_sources::discover(&mut db, project)?;
    let sources = if source_id.is_empty() {
        crate::node_sources::select_sources(sources, scope.trim())?
    } else {
        sources
            .into_iter()
            .filter(|source| source.id == source_id)
            .collect()
    };
    if sources.is_empty() {
        return Err(AuthError::NotFound("Подходящих источников в проекте нет."));
    }
    let mut outcomes = Vec::new();
    let mut redirect = None;
    for source in sources {
        let mut outcome = json!({"source":source.name, "source_key":source.id, "asset":source.asset,
            "message":"", "link":"", "status":200});
        let result = if source.format == "windows-snapshot" {
            Err(AuthError::InvalidInput(
                "Для снимка Windows используйте задание «Оценка подписанных выгрузок».".into(),
            ))
        } else if source.format == "inventory" {
            crate::node_sources::read_verified_export(&source, crate::applicability::MAX_REPORT)
                .and_then(|(data, evidence)| {
                    let mut inventory = crate::applicability::parse(&data)?;
                    crate::applicability::validate_source(&source, &mut inventory)?;
                    Ok((data, evidence, inventory))
                })
                .map(|import| (source.clone(), FetchedNode::Inventory(import)))
        } else {
            crate::node_sources::fetch_oval(&source)
                .map(|fetched| (source.clone(), FetchedNode::Oval(fetched)))
        };
        let mut db = connect_from_environment()?;
        let mut transaction = db.transaction()?;
        node_report_access(&mut transaction, user, project)?;
        match result {
            Ok((source, FetchedNode::Inventory((data, evidence, inventory)))) => {
                match save_applicability(
                    &mut transaction,
                    project,
                    &user.id,
                    &data,
                    &inventory,
                    Some(&source),
                    evidence.as_ref(),
                ) {
                    Ok(id) => {
                        let link =
                            format!("/projects/{project}/network/applicability?report_id={id}");
                        outcome["link"] = json!(link.clone());
                        if !source_id.is_empty() {
                            redirect = Some(link);
                        }
                    }
                    Err(error) => {
                        outcome["status"] = json!(503);
                        outcome["message"] = json!(auth_message(&error));
                    }
                }
            }
            Ok((source, FetchedNode::Oval(fetched))) => {
                match save_oval(
                    &mut transaction,
                    project,
                    &user.id,
                    &source.asset,
                    &source.platform,
                    &format!("source:{}", source.id),
                    &source.name,
                    &fetched.data,
                    &fetched.report,
                    fetched.evidence.as_ref(),
                ) {
                    Ok(id) => {
                        let link =
                            format!("/projects/{project}/network/node-reports?report_id={id}");
                        outcome["link"] = json!(link.clone());
                        if !source_id.is_empty() {
                            redirect = Some(link);
                        }
                    }
                    Err(error) => {
                        outcome["status"] = json!(503);
                        outcome["message"] = json!(auth_message(&error));
                    }
                }
            }
            Ok((_, FetchedNode::Snapshot(_))) => {
                outcome["status"] = json!(422);
                outcome["message"] =
                    json!("Для снимка Windows используйте задание «Оценка подписанных выгрузок».");
            }
            Err(error) => {
                outcome["status"] = json!(if matches!(error, AuthError::InvalidInput(_)) {
                    422
                } else {
                    503
                });
                outcome["message"] = json!(auth_message(&error));
            }
        }
        let read_status = outcome["status"].as_i64().unwrap_or(503) as i32;
        transaction.execute("INSERT INTO node_read_outcomes(project_id, source_key, asset, source_name, status, message, attempted_at)
            VALUES ($1::text::uuid, $2, $3, $4, $5, $6, now())
            ON CONFLICT (project_id, source_key) DO UPDATE SET asset = EXCLUDED.asset, source_name = EXCLUDED.source_name,
                status = EXCLUDED.status, message = EXCLUDED.message, attempted_at = EXCLUDED.attempted_at
            WHERE node_read_outcomes.attempted_at <= EXCLUDED.attempted_at",
            &[&project, &source.id, &source.asset, &source.name, &read_status, &outcome["message"].as_str().unwrap_or("")])?;
        transaction.commit()?;
        outcomes.push(outcome);
    }
    Ok((outcomes, redirect))
}

enum FetchedNode {
    Inventory((Vec<u8>, Option<Value>, crate::applicability::Inventory)),
    Oval(crate::node_sources::FetchedOval),
    Snapshot((Value, Value)),
}

struct TrackedFetch {
    source: crate::node_sources::Source,
    imported: bool,
    result: Result<FetchedNode, AuthError>,
}

fn fetch_tracked(source: &crate::node_sources::Source) -> TrackedFetch {
    let mut imported = false;
    let result = (|| {
        if source.format == "windows-snapshot" {
            let (data, evidence) =
                crate::node_sources::read_verified_export(source, 32 * 1024 * 1024)?;
            imported = true;
            let evidence = evidence.ok_or_else(|| {
                AuthError::InvalidInput("Для снимка Windows нужна подпись сборщика.".into())
            })?;
            let report = crate::windows_snapshots::parse(
                &data,
                &source.asset,
                source.expected_hostname.as_deref(),
                None,
                None,
            )?;
            return Ok(FetchedNode::Snapshot((report, evidence)));
        }
        if source.format == "inventory" {
            let (data, evidence) = crate::node_sources::read_verified_export(
                source,
                crate::applicability::MAX_REPORT,
            )?;
            imported = true;
            let mut inventory = crate::applicability::parse(&data)?;
            crate::applicability::validate_source(source, &mut inventory)?;
            return Ok(FetchedNode::Inventory((data, evidence, inventory)));
        }
        let (mut data, evidence) =
            crate::node_sources::read_verified_export(source, crate::oval::MAX_RESULTS_FILE)?;
        imported = true;
        let report = if source.format == "oval-syschar" {
            let definitions = source.definitions.as_ref().ok_or_else(|| {
                AuthError::InvalidInput("Для этого источника не заданы определения OVAL.".into())
            })?;
            let (rules, verification) = crate::node_sources::read_definitions(
                definitions,
                crate::oval::MAX_DEFINITIONS_FILE,
                Some(&source.platform),
            )?;
            let (evaluated, mut report) =
                crate::oval_evaluator::evaluate(&data, &rules, Some(&source.platform))?;
            data = evaluated;
            if let Some(verification) = verification {
                report["evaluation"]["signature"] = verification;
            }
            report
        } else if source.format == "oval-results" {
            if source.definitions.as_ref().is_some_and(Value::is_object) {
                let definitions = source.definitions.as_ref().ok_or(AuthError::Unavailable)?;
                let (rules, verification) = crate::node_sources::read_definitions(
                    definitions,
                    crate::oval::MAX_DEFINITIONS_FILE,
                    Some(&source.platform),
                )?;
                let mut report = crate::oval::parse(&data, Some(&rules))?;
                report["evaluation"] = json!({"mode":"imported-with-definitions", "definitions_sha256":format!("{:x}", Sha256::digest(&rules)), "signature":verification});
                report
            } else {
                crate::oval::parse(&data, None)?
            }
        } else {
            return Err(AuthError::InvalidInput(
                "Неподдерживаемый формат подписанной выгрузки.".into(),
            ));
        };
        crate::oval::validate_node(
            &report,
            &source.platform,
            source.expected_hostname.as_deref(),
            &source.asset,
        )?;
        Ok(FetchedNode::Oval(crate::node_sources::FetchedOval {
            data,
            report,
            evidence,
        }))
    })();
    TrackedFetch {
        source: source.clone(),
        imported,
        result,
    }
}

fn save_snapshot(
    transaction: &mut postgres::Transaction<'_>,
    operation: &str,
    project: &str,
    source: &crate::node_sources::Source,
    mut report: Value,
    proof: Value,
    catalogs: Option<&Value>,
) -> Result<String, AuthError> {
    let identity = proof
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| AuthError::InvalidInput("Подпись сборщика не содержит имени ключа.".into()))?
        .to_owned();
    report["input_signature"] = proof;
    crate::windows_catalog::read_and_assess(transaction, &mut report, catalogs)?;
    report["collection"] = crate::inventory::inventory_receipt(&report, "offline");
    let digest = crate::canonical::digest(&report);
    let stored =
        crate::snapshot_storage::seal(&report, project, operation, &source.asset, &digest)?;
    let hostname = report
        .get("host")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let role = report
        .get("role")
        .and_then(Value::as_str)
        .filter(|role| matches!(*role, "workstation" | "server"));
    let dns = report
        .pointer("/node_identity/dns_name")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty());
    let netbios = report
        .pointer("/node_identity/netbios_name")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty());
    let captured = report.get("facts_captured_at").and_then(Value::as_str);
    let saved = transaction.query_one("INSERT INTO managed_inventory_snapshots
        (project_id, operation_id, asset, hostname, platform, transport, identity, report, sha256,
         origin_snapshot_id, device_role, dns_name, netbios_name, facts_captured_at)
        VALUES ($1::text::uuid, $2::text::uuid, $3::text::inet, $4, 'windows', 'offline', $5, $6, $7,
                NULL, $8, $9, $10, $11::text::timestamptz) RETURNING id::text",
        &[&project, &operation, &source.asset, &hostname, &identity, &stored, &digest,
          &role, &dns, &netbios, &captured])?;
    Ok(saved.get(0))
}

fn fetch_in_order<T, R, F>(
    sources: &[T],
    parallelism: i32,
    fetch: F,
) -> Result<Vec<R>, AuthError>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    let mut fetched = Vec::with_capacity(sources.len());
    let workers = parallelism.max(1) as usize;
    for chunk in sources.chunks(workers) {
        let mut completed = std::thread::scope(|scope| {
            let handles: Vec<_> = chunk
                .iter()
                .map(|source| {
                    let fetch = &fetch;
                    scope.spawn(move || fetch(source))
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().map_err(|_| AuthError::Unavailable))
                .collect::<Result<Vec<_>, _>>()
        })?;
        fetched.append(&mut completed);
    }
    Ok(fetched)
}

pub(crate) fn collect_operation(
    database: &mut Client,
    operation: &str,
    project: &str,
    submitter: &str,
    sources: &[crate::node_sources::Source],
    parallelism: i32,
    track_stages: bool,
    catalogs: Option<&Value>,
) -> Result<Vec<Value>, AuthError> {
    let fetched = fetch_in_order(sources, parallelism, fetch_tracked)?;
    let mut outcomes = Vec::with_capacity(fetched.len());
    for item in fetched {
        let source = item.source;
        let mut outcome = json!({"source":source.name, "source_key":source.id, "asset":source.asset,
            "message":"", "link":"", "status":200});
        if track_stages {
            outcome["imported"] = json!(item.imported);
            outcome["origin"] = json!(source.format);
            outcome["evaluated"] = json!(false);
        }
        let mut transaction = database.transaction()?;
        if track_stages && transaction.query_opt(
            "SELECT id FROM server_operations WHERE id = $1::text::uuid AND project_id = $2::text::uuid AND status = 'running' FOR SHARE",
            &[&operation, &project],
        )?.is_none() {
            return Err(AuthError::InvalidInput("Этот запуск уже завершён.".into()));
        }
        match item.result {
            Ok(FetchedNode::Inventory((data, evidence, inventory))) => {
                let saved = save_applicability_revisions(
                    &mut transaction,
                    project,
                    submitter,
                    &data,
                    &inventory,
                    Some(&source),
                    evidence.as_ref(),
                    catalogs,
                )?;
                outcome["link"] = json!(format!(
                    "/projects/{project}/network/applicability?report_id={saved}"
                ));
            }
            Ok(FetchedNode::Oval(fetched)) => {
                let saved = save_oval(
                    &mut transaction,
                    project,
                    submitter,
                    &source.asset,
                    &source.platform,
                    &format!("source:{}", source.id),
                    &source.name,
                    &fetched.data,
                    &fetched.report,
                    fetched.evidence.as_ref(),
                )?;
                outcome["link"] = json!(format!(
                    "/projects/{project}/network/node-reports?report_id={saved}"
                ));
            }
            Ok(FetchedNode::Snapshot((report, evidence))) => {
                let duplicate = transaction.query_opt(
                    "SELECT 1 FROM managed_inventory_snapshots WHERE operation_id = $1::text::uuid AND asset = $2::text::inet",
                    &[&operation, &source.asset],
                )?.is_some();
                if duplicate {
                    outcome["status"] = json!(409);
                    outcome["message"] =
                        json!("В этом запуске уже сохранён снимок для данного адреса.");
                } else {
                    let saved = save_snapshot(
                        &mut transaction,
                        operation,
                        project,
                        &source,
                        report,
                        evidence,
                        catalogs,
                    )?;
                    outcome["link"] = json!(format!(
                        "/projects/{project}/network/managed-inventory?report={saved}"
                    ));
                }
            }
            Err(error) => {
                outcome["status"] = json!(if matches!(error, AuthError::InvalidInput(_)) {
                    422
                } else {
                    503
                });
                outcome["message"] = json!(auth_message(&error));
            }
        }
        if track_stages {
            outcome["evaluated"] = json!(
                !outcome["link"].as_str().unwrap_or("").is_empty()
                    && source.format != "oval-results"
            );
        }
        let status = outcome["status"].as_i64().unwrap_or(503) as i32;
        transaction.execute("INSERT INTO node_read_outcomes(project_id, source_key, asset, source_name, status, message, attempted_at)
            VALUES ($1::text::uuid, $2, $3, $4, $5, $6, now())
            ON CONFLICT (project_id, source_key) DO UPDATE SET asset = EXCLUDED.asset, source_name = EXCLUDED.source_name,
                status = EXCLUDED.status, message = EXCLUDED.message, attempted_at = EXCLUDED.attempted_at
            WHERE node_read_outcomes.attempted_at <= EXCLUDED.attempted_at",
            &[&project, &source.id, &source.asset, &source.name, &status, &outcome["message"].as_str().unwrap_or("")])?;
        if track_stages {
            transaction.execute("INSERT INTO project_task_receipts(operation_id, source_key, outcome) VALUES ($1::text::uuid, $2, $3)",
                &[&operation, &source.id, &outcome])?;
        }
        transaction.commit()?;
        outcomes.push(outcome);
    }
    Ok(outcomes)
}

pub(crate) fn targeted_oval(
    user: &Session,
    project: &str,
    report_id: &str,
    group_id: &str,
    definition_id: &str,
) -> Result<String, AuthError> {
    targeted_oval_with(
        user,
        project,
        report_id,
        group_id,
        definition_id,
        |group, asset, identity, plan| {
            crate::managed_targeted::collect(group, asset, identity, plan)
        },
    )
}

pub(crate) fn targeted_oval_with<F>(
    user: &Session,
    project: &str,
    report_id: &str,
    group_id: &str,
    definition_id: &str,
    mut collect: F,
) -> Result<String, AuthError>
where
    F: FnMut(&crate::managed_targeted::Group, &str, &Value, &[Value]) -> Result<Value, AuthError>,
{
    let selected = {
        let mut db = connect_from_environment()?;
        let mut transaction = db.transaction()?;
        node_report_access(&mut transaction, user, project)?;
        projects::access(&mut transaction, user, project, &["administrator"])?;
        let selected = get_node_report(&mut transaction, project, report_id)?;
        transaction.commit()?;
        selected
    };
    let evaluation = selected["report"]
        .get("evaluation")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if selected["platform"] != "windows"
        || !matches!(
            evaluation.get("mode").and_then(Value::as_str),
            Some("windows-recorded" | "altex-recorded")
        )
        || !selected["source_key"]
            .as_str()
            .is_some_and(|key| key.starts_with("source:"))
        || !selected["report"]["results"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|row| {
                row["id"] == definition_id
                    && matches!(
                        row["result"].as_str(),
                        Some("unknown" | "error" | "not evaluated")
                    )
            })
    {
        return Err(AuthError::InvalidInput(
            "Выберите неопределённый результат из отчёта Windows по сохранённым характеристикам."
                .into(),
        ));
    }
    let asset = selected["asset"].as_str().ok_or(AuthError::Unavailable)?;
    let groups = crate::managed_targeted::configured_groups()?;
    let group = crate::managed_targeted::groups_for_target(&groups, project, asset)?
        .into_iter()
        .find(|group| group.id == group_id)
        .ok_or_else(|| {
            AuthError::InvalidInput(
                "Для адреса узла требуется разрешённая группа инвентаризации Windows.".into(),
            )
        })?;
    let expected_fingerprint = group.fingerprint()?;
    let mut db = connect_from_environment()?;
    let (sources, _) = crate::node_sources::discover(&mut db, project)?;
    let source = sources
        .into_iter()
        .find(|source| {
            format!("source:{}", source.id) == selected["source_key"]
                && source.asset == asset
                && source.format == "oval-syschar"
                && source.platform == "windows"
        })
        .ok_or_else(|| {
            AuthError::InvalidInput(
                "Исходные характеристики или их определения OVAL недоступны.".into(),
            )
        })?;
    let definitions = source.definitions.as_ref().ok_or_else(|| {
        AuthError::InvalidInput(
            "Исходные характеристики или их определения OVAL недоступны.".into(),
        )
    })?;
    let (facts, evidence) =
        crate::node_sources::read_verified_export(&source, crate::oval::MAX_RESULTS_FILE)?;
    let (rules, verification) = crate::node_sources::read_definitions(
        definitions,
        crate::oval::MAX_DEFINITIONS_FILE,
        Some("windows"),
    )?;
    if format!("{:x}", Sha256::digest(&facts))
        != evaluation
            .get("facts_sha256")
            .and_then(Value::as_str)
            .unwrap_or("")
        || format!("{:x}", Sha256::digest(&rules))
            != evaluation
                .get("definitions_sha256")
                .and_then(Value::as_str)
                .unwrap_or("")
    {
        return Err(AuthError::InvalidInput(
            "Снимок или редакция OVAL изменились. Импортируйте текущие характеристики узла.".into(),
        ));
    }
    let (data, mut report) = crate::oval_windows_facts::evaluate_targeted(
        &facts,
        &rules,
        &[definition_id.to_owned()],
        |identity, plan| {
            let current = {
                let mut db = connect_from_environment()?;
                let mut transaction = db.transaction()?;
                node_report_access(&mut transaction, user, project)?;
                projects::access(&mut transaction, user, project, &["administrator"])?;
                let groups = crate::managed_targeted::configured_groups()?;
                let current = crate::managed_targeted::groups_for_target(&groups, project, asset)?
                    .into_iter()
                    .find(|current| {
                        current.id == group_id
                            && current.fingerprint().ok().as_deref()
                                == Some(expected_fingerprint.as_str())
                    })
                    .ok_or_else(|| {
                        AuthError::InvalidInput(
                            "Настройки группы изменились. Повторите точечную проверку.".into(),
                        )
                    })?;
                transaction.commit()?;
                current
            };
            collect(&current, &source.asset, identity, plan)
        },
    )?;
    crate::oval::validate_node(
        &report,
        "windows",
        source.expected_hostname.as_deref(),
        &source.asset,
    )?;
    report["evaluation"]["targeted"]["origin_report_id"] = json!(selected["id"]);
    if let Some(verification) = verification {
        report["evaluation"]["signature"] = verification;
    }
    let mut db = connect_from_environment()?;
    let mut transaction = db.transaction()?;
    node_report_access(&mut transaction, user, project)?;
    projects::access(&mut transaction, user, project, &["administrator"])?;
    let saved = save_oval(
        &mut transaction,
        project,
        &user.id,
        &source.asset,
        "windows",
        &format!("targeted:{}", source.id),
        &format!("{} · точечная оценка", source.name),
        &data,
        &report,
        evidence.as_ref(),
    )?;
    transaction.commit()?;
    Ok(saved)
}

pub(crate) fn node_page(
    user: &Session,
    project: &str,
    asset: &str,
    scope: &str,
    report_id: Option<&str>,
    page: usize,
    message: Option<&str>,
    batch: Option<Vec<Value>>,
    coverage_preview: Option<Value>,
) -> Result<minijinja::Value, AuthError> {
    let mut db = connect_from_environment()?;
    let role = projects::access(&mut db, user, project, &READERS)?;
    let workspace = crate::views::workspace_project(&mut db, project)?;
    let training = workspace.training;
    let reports: Vec<Value> = db.query(
        "SELECT id::text, asset, platform, source_name, to_char(created_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM')
         FROM oval_reports WHERE project_id = $1::text::uuid AND ($2 = '' OR asset = $2)
         ORDER BY created_at DESC, id LIMIT 20", &[&project, &asset],
    )?.into_iter().map(|row| json!({"id":row.get::<_, &str>(0), "asset":row.get::<_, &str>(1),
        "platform":row.get::<_, &str>(2), "source_name":row.get::<_, &str>(3), "created_at":row.get::<_, &str>(4)})).collect();
    let managed_reports: Vec<Value> = db.query(
        "WITH current_snapshots AS (
             SELECT DISTINCT ON (asset) id, asset, hostname, platform, captured_at
             FROM managed_inventory_snapshots
             WHERE project_id = $1::text::uuid AND origin_snapshot_id IS NULL
             ORDER BY asset, coalesce(facts_captured_at, captured_at) DESC, captured_at DESC, id DESC
         )
         SELECT id::text, host(asset), hostname, platform, to_char(captured_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM')
         FROM current_snapshots
         WHERE $2 = '' OR host(asset) = $2 OR lower(hostname) = lower($2)
         ORDER BY captured_at DESC, id LIMIT 20",
        &[&project, &asset],
    )?.into_iter().map(|row| json!({"id":row.get::<_, &str>(0), "address":row.get::<_, &str>(1),
        "hostname":row.get::<_, &str>(2), "platform":row.get::<_, &str>(3), "captured_at":row.get::<_, &str>(4)})).collect();
    let selected = report_id
        .map(|id| get_node_report(&mut db, project, id))
        .transpose()?;
    let baselines = if let Some(selected) = &selected {
        db.query("SELECT id::text, source_name, to_char(created_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM') FROM oval_reports
            WHERE project_id = $1::text::uuid AND asset = $2 AND platform = $3 AND id <> $4::text::uuid
            ORDER BY created_at DESC, id LIMIT 100",
            &[&project, &selected["asset"].as_str().unwrap_or(""), &selected["platform"].as_str().unwrap_or(""), &selected["id"].as_str().unwrap_or("")])?
            .into_iter().map(|row| json!({"id":row.get::<_, &str>(0), "source_name":row.get::<_, &str>(1), "created_at":row.get::<_, &str>(2)})).collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let can_write = !training && matches!(role.as_str(), "administrator" | "operator");
    let mut sources = Vec::new();
    let mut source_warnings = Vec::new();
    if can_write {
        let (mut configured, warnings, _) = crate::node_sources::configured(&mut db, project)?;
        source_warnings = warnings;
        if !asset.is_empty() {
            configured.retain(|source| source["asset"] == asset);
        }
        if !scope.is_empty() {
            sources = crate::node_sources::select_range(configured, scope)?;
        } else {
            sources = configured;
        }
    }
    let all_rows = selected
        .as_ref()
        .and_then(|selected| selected["report"]["results"].as_array())
        .cloned()
        .unwrap_or_default();
    let targeted_groups = selected
        .as_ref()
        .filter(|selected| {
            can_write
                && role == "administrator"
                && selected["platform"] == "windows"
                && matches!(
                    selected["report"]["evaluation"]["mode"].as_str(),
                    Some("windows-recorded" | "altex-recorded")
                )
                && selected["source_key"]
                    .as_str()
                    .is_some_and(|key| key.starts_with("source:"))
                && all_rows.iter().any(|row| {
                    matches!(
                        row["result"].as_str(),
                        Some("unknown" | "error" | "not evaluated")
                    )
                })
        })
        .map(|selected| {
            crate::managed_targeted::configured_groups()
                .and_then(|groups| {
                    crate::managed_targeted::groups_for_target(
                        &groups,
                        project,
                        selected["asset"].as_str().unwrap_or(""),
                    )
                })
                .map(|groups| {
                    groups
                        .into_iter()
                        .map(|group| json!({"id":group.id, "name":group.name}))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        })
        .unwrap_or_default();
    let (rows, pages) = if selected.is_some() {
        result_page(&all_rows, page)?
    } else if page == 1 {
        (Vec::new(), 0)
    } else {
        return Err(AuthError::NotFound("Страница отчёта не найдена."));
    };
    Ok(
        context!(request => crate::views::request(&format!("/projects/{project}/network/node-reports")),
        project_id => project, project => workspace, user => user, asset => asset, scope => scope, can_write => can_write,
        sources => sources, source_warnings => source_warnings, reports => reports, managed_reports => managed_reports,
        rows => rows, pages => pages, page_number => page, selected => selected, baselines => baselines, message => message,
        batch => batch.unwrap_or_default(), coverage_preview => coverage_preview, targeted_groups => targeted_groups,
        result_labels => result_labels(), evaluation_reasons => evaluation_reasons()),
    )
}

pub(crate) fn compare_node_reports(
    user: &Session,
    project: &str,
    report_id: &str,
    baseline_id: &str,
    status: Option<&str>,
    page: usize,
) -> Result<minijinja::Value, AuthError> {
    if report_id == baseline_id {
        return Err(AuthError::InvalidInput(
            "Выберите два разных отчёта.".into(),
        ));
    }
    if status.is_some_and(|status| {
        !matches!(
            status,
            "introduced" | "persistent" | "resolved" | "inconclusive" | "clear" | "not_applicable"
        )
    }) {
        return Err(AuthError::InvalidInput(
            "Неизвестный итог сравнения.".into(),
        ));
    }
    let mut db = connect_from_environment()?;
    projects::access(&mut db, user, project, &READERS)?;
    let workspace = crate::views::workspace_project(&mut db, project)?;
    let current = get_node_report(&mut db, project, report_id)?;
    let baseline = get_node_report(&mut db, project, baseline_id)?;
    if current["asset"] != baseline["asset"] || current["platform"] != baseline["platform"] {
        return Err(AuthError::InvalidInput(
            "Выберите отчёты одного узла и платформы.".into(),
        ));
    }
    let host = |report: &Value| {
        report["report"]["host"]
            .as_str()
            .unwrap_or("")
            .trim_end_matches('.')
            .to_owned()
    };
    if !host(&current).is_empty()
        && !host(&baseline).is_empty()
        && !host(&current).eq_ignore_ascii_case(&host(&baseline))
    {
        return Err(AuthError::InvalidInput(
            "В отчётах указаны разные имена компьютеров.".into(),
        ));
    }
    let (mut rows, counts) = crate::oval_compare::compare(&baseline["report"], &current["report"]);
    if let Some(status) = status {
        rows.retain(|row| row["status"] == status);
    }
    let (rows, pages) = result_page(&rows, page)?;
    let pages = pages.max(1);
    Ok(
        context!(request => crate::views::request(&format!("/projects/{project}/network/node-reports/compare")),
        project_id => project, project => workspace, user => user, current => current, baseline => baseline, rows => rows, counts => counts,
        status => status, page_number => page, pages => pages, statuses => comparison_labels(), reasons => comparison_reasons(),
        result_labels => result_labels()),
    )
}

pub(crate) fn comparison_labels() -> Value {
    json!({"introduced":["detected", "Появилось"], "persistent":["affected", "Осталось"], "resolved":["completed", "Устранено"],
        "inconclusive":["unknown", "Недостаточно данных"], "clear":["not_detected", "Отсутствовало в обоих отчётах"],
        "not_applicable":["not_applicable", "Неприменимо в обоих отчётах"]})
}
pub(crate) fn comparison_reasons() -> Value {
    json!({"origin":"Исходный профиль или номер экземпляра не совпадает либо не подтверждён.",
        "duplicate":"Одному экземпляру определения соответствуют несколько записей одной версии.",
        "version":"В отчётах разные версии определения.", "ambiguous":"У определения несколько версий. Однозначное сопоставление невозможно.",
        "missing":"Определение отсутствует в одном из отчётов.", "result":"Проверки не дали сопоставимых результатов.",
        "chronology":"Факты сравниваемого отчёта собраны раньше базового. Выберите отчёты в порядке сбора.",
        "catalogs":"Редакции определений OVAL различаются или не подтверждены. Для сравнения нужна одна проверенная редакция.",
        "conflict":"В отчётах с одной контрольной суммой результата записаны разные ответы. Проверьте исходные данные.",
        "incomplete":"Состав отчёта или заявленное число результатов не совпадает с полученными строками.",
        "host":"Имена узлов в отчётах не совпадают или указаны некорректно.",
        "invalid":"Некорректный идентификатор, версия или номер экземпляра определения.",
        "same_snapshot":"Две оценки одного исходного снимка дали разные результаты. Для подтверждения изменения нужен новый снимок узла."})
}

pub(crate) fn result_labels() -> Value {
    json!({"true":["detected", "Условие уязвимости выполнено"], "false":["not_detected", "Условие уязвимости не выполнено"],
        "unknown":["unknown", "Недостаточно данных"], "error":["error", "Ошибка проверки"],
        "not evaluated":["skipped", "Проверка пропущена"], "not applicable":["not_applicable", "Неприменимо"]})
}

pub(crate) fn evaluation_reasons() -> Value {
    json!({"command":"Требуется исполнение команды", "unsupported":"Операция или форма правила вне поддерживаемого набора",
        "collection":"Статус сбора или наличия объекта", "comparison":"Сравнение со значением из снимка",
        "unknown.comparison":"Для сравнения не хватило данных. Проверьте наличие, формат и доступность нужного поля.",
        "unknown.collection":"Статус сбора не позволяет сделать вывод. Проверьте полноту данных и состояние элементов.",
        "test_missing":"Тест отсутствует в определениях", "object_missing":"В снимке нет записи об объекте этой версии. Отсутствие объекта на узле не подтверждено.",
        "item_missing":"Элемент характеристик отсутствует или другого типа", "state_missing":"Искомое состояние отсутствует в определениях",
        "variable_binding":"Связь с переменной OVAL не подтверждена", "standard_oval":"Тест требует внешнего движка OVAL"})
}

fn id_error(error: postgres::Error) -> AuthError {
    if error.code() == Some(&SqlState::INVALID_TEXT_REPRESENTATION) {
        AuthError::InvalidInput("Некорректный идентификатор обследования.".into())
    } else {
        error.into()
    }
}

fn safe_cell(value: &str) -> String {
    let trimmed = value.trim_start();
    if trimmed.starts_with(['=', '+', '-', '@']) || value.starts_with(['\r', '\t', '\n']) {
        format!("'{value}")
    } else {
        value.to_owned()
    }
}

fn csv_cell(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

fn write_row(output: &mut String, cells: &[String]) {
    let mut first = true;
    for cell in cells {
        if !first {
            output.push(',');
        }
        first = false;
        let cell = safe_cell(cell);
        if cell.contains([',', '"', '\r', '\n']) {
            output.push('"');
            output.push_str(&cell.replace('"', "\"\""));
            output.push('"');
        } else {
            output.push_str(&cell);
        }
    }
    output.push_str("\r\n");
}

pub(crate) fn report_csv(detail: &Value) -> Result<String, AuthError> {
    let keys = [
        "rule_id",
        "rule_version",
        "title",
        "status",
        "reason",
        "actual",
        "expected",
        "severity",
    ];
    let mut output = String::new();
    write_row(
        &mut output,
        &[
            "asset",
            "captured_at",
            "collector",
            "operation",
            "pack_version",
        ]
        .into_iter()
        .chain(keys)
        .chain(["evidence_sha256"])
        .map(str::to_owned)
        .collect::<Vec<_>>(),
    );
    for row in detail["results"].as_array().ok_or(AuthError::Unavailable)? {
        let mut cells = vec![
            csv_cell(&detail["label"]),
            csv_cell(&detail["captured_at"]),
            csv_cell(&detail["collector"]),
            csv_cell(&detail["operation"]),
            csv_cell(&detail["rule_pack_version"]),
        ];
        cells.extend(keys.iter().map(|key| csv_cell(&row[*key])));
        cells.push(csv_cell(&row["evidence"]["sha256"]));
        write_row(&mut output, &cells);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESULT: &[u8] = br#"<oval_results xmlns="http://oval.mitre.org/XMLSchema/oval-results-5" xmlns:s="http://oval.mitre.org/XMLSchema/oval-system-characteristics-5"><results><system><definitions><definition definition_id="oval:test:def:1" version="1" class="vulnerability" result="false"/></definitions><s:oval_system_characteristics><s:system_info><s:os_name>Linux</s:os_name><s:primary_host_name>host.example</s:primary_host_name></s:system_info></s:oval_system_characteristics></system></results></oval_results>"#;

    #[test]
    fn upload_is_bounded_normalized_and_bound_to_platform() {
        let (asset, report) = parse_oval_upload(RESULT, " 2001:0db8::1 ", "linux").unwrap();
        assert_eq!(asset, "2001:db8::1");
        assert_eq!(report["host"], "host.example");
        assert!(parse_oval_upload(RESULT, "host.example", "windows").is_err());
        assert!(parse_oval_upload(RESULT, "bad\nname", "linux").is_err());
        assert!(
            parse_oval_upload(&vec![b' '; MAX_OVAL_UPLOAD + 1], "host.example", "linux").is_err()
        );
    }

    #[test]
    fn report_pages_contain_fifty_rows_and_reject_missing_pages() {
        let rows = (0..51).map(|index| json!({"id":index})).collect::<Vec<_>>();
        let (first, pages) = result_page(&rows, 1).unwrap();
        assert_eq!((first.len(), pages), (50, 2));
        assert_eq!(result_page(&rows, 2).unwrap().0.len(), 1);
        assert!(result_page(&rows, 0).is_err());
        assert!(result_page(&rows, 3).is_err());
    }

    #[test]
    fn collection_queue_uses_one_thousand_workers_and_preserves_order() {
        use std::sync::{Arc, Condvar, Mutex, mpsc};
        use std::time::Duration;

        let sources = (0..1000).collect::<Vec<_>>();
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let (ready, waiting) = mpsc::channel();
        let controller_gate = Arc::clone(&gate);
        let controller = std::thread::spawn(move || {
            let started = (0..1000)
                .take_while(|_| waiting.recv_timeout(Duration::from_secs(10)).is_ok())
                .count();
            let (released, wake) = &*controller_gate;
            *released.lock().unwrap() = true;
            wake.notify_all();
            started
        });

        let results = fetch_in_order(&sources, 1000, |source| {
            let _ = ready.send(());
            let (released, wake) = &*gate;
            let mut released = released.lock().unwrap();
            while !*released {
                released = wake.wait(released).unwrap();
            }
            *source
        })
        .unwrap();

        assert_eq!(controller.join().unwrap(), 1000);
        assert_eq!(results, sources);
    }
}
