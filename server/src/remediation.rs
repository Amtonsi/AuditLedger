use chrono::{DateTime, NaiveDate, Utc};
use postgres::{GenericClient, Transaction};
use serde_json::{Value, json};

use crate::{auth::AuthError, db::connect_from_environment, projects};

pub(crate) const STATUS_LABELS: &str = r#"{
    "open": "Подтверждено", "awaiting": "Ожидает переоценки", "persistent": "Сохраняется",
    "verified": "Устранение подтверждено", "inconclusive": "Недостаточно данных"
}"#;
const IDENTITY: &[&str] = &[
    "vendor",
    "product",
    "platform",
    "distribution",
    "origin",
    "package_name",
    "package_collection",
];

fn checks<'a>(
    inventory: &'a Value,
    results: &'a Value,
    reference: &str,
) -> Vec<(&'a Value, &'a Value)> {
    inventory
        .get("checks")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .zip(results.as_array().into_iter().flatten())
        .filter(|(_, result)| result.get("reference").and_then(Value::as_str) == Some(reference))
        .collect()
}

fn matches(baseline: &Value, new: &Value) -> bool {
    baseline.get("rule") == new.get("rule")
        && IDENTITY.iter().all(|key| {
            let left = baseline
                .get("product")
                .and_then(|product| product.get(*key))
                .and_then(Value::as_str)
                .unwrap_or("");
            let right = new
                .get("product")
                .and_then(|product| product.get(*key))
                .and_then(Value::as_str)
                .unwrap_or("");
            left.to_lowercase() == right.to_lowercase()
        })
}

fn captured_at(value: &Value) -> Option<DateTime<chrono::FixedOffset>> {
    value
        .get("captured_at")
        .and_then(Value::as_str)
        .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
}

fn state(row: &Value, reference: &str, today: NaiveDate) -> (&'static str, bool) {
    let status = if row.get("id") == row.get("baseline_report_id") {
        "awaiting"
    } else if match (
        captured_at(&row["inventory"]),
        captured_at(&row["baseline_inventory"]),
    ) {
        (Some(current), Some(baseline)) => current <= baseline,
        _ => true,
    } {
        "inconclusive"
    } else {
        let confirmed: Vec<&Value> = checks(
            &row["baseline_inventory"],
            &row["baseline_results"],
            reference,
        )
        .into_iter()
        .filter(|(_, result)| result["status"] == "affected")
        .map(|(check, _)| check)
        .collect();
        let evaluated = checks(&row["inventory"], &row["results"], reference);
        let outcomes: Vec<Vec<&str>> = confirmed
            .into_iter()
            .map(|initial| {
                evaluated
                    .iter()
                    .filter(|(check, _)| matches(initial, check))
                    .filter_map(|(_, result)| result["status"].as_str())
                    .collect()
            })
            .collect();
        if outcomes
            .iter()
            .any(|statuses| statuses.contains(&"affected"))
        {
            "persistent"
        } else if row["inventory"].get("completeness").and_then(Value::as_str) == Some("complete")
            && !outcomes.is_empty()
            && outcomes
                .iter()
                .all(|statuses| statuses.as_slice() == ["unaffected"])
        {
            "verified"
        } else {
            "inconclusive"
        }
    };
    let overdue = status != "verified"
        && row["due_date"]
            .as_str()
            .and_then(|value| NaiveDate::parse_from_str(value, "%Y-%m-%d").ok())
            .is_some_and(|due| due < today);
    (status, overdue)
}

fn confirmation(revision: &str, reference: &str) -> Value {
    json!([{"reference": reference, "status": "affected", "catalog": {"revision": revision}}])
}

pub(crate) fn evidence(
    db: &mut impl GenericClient,
    user_id: &str,
    revision: &str,
    reference: &str,
) -> Result<Vec<Value>, AuthError> {
    let confirmation = confirmation(revision, reference);
    let rows = db.query(
        "WITH latest AS (
            SELECT DISTINCT ON (r.project_id, r.asset) r.*, p.name AS project_name, m.role
            FROM memberships m
            JOIN users u ON u.id = m.user_id AND u.disabled_at IS NULL AND NOT u.must_change_password
            JOIN projects p ON p.id = m.project_id AND NOT p.training
            JOIN applicability_reports r ON r.project_id = p.id AND r.inventory->>'method' <> 'synthetic'
            WHERE m.user_id = $1::text::uuid
            ORDER BY r.project_id, r.asset, r.created_at DESC, r.id DESC
        )
        SELECT r.id::text, r.project_id::text, r.asset,
            to_char(r.created_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM'), r.inventory, r.results,
            r.project_name, r.role, t.id::text AS tracking_id,
            to_char(t.due_date, 'YYYY-MM-DD'), t.note, t.baseline_report_id::text,
            b.inventory AS baseline_inventory, b.results AS baseline_results
        FROM latest r
        LEFT JOIN remediation_tracking t ON (t.project_id, t.asset, t.reference) = (r.project_id, r.asset, $2)
        LEFT JOIN applicability_reports b ON b.id = t.baseline_report_id
        WHERE t.id IS NOT NULL OR r.results @> $3::jsonb
        ORDER BY r.project_id, r.asset, r.created_at DESC, r.id DESC LIMIT 201",
        &[&user_id, &reference, &confirmation],
    )?;
    let today = Utc::now().date_naive();
    let mut result = Vec::new();
    for row in rows {
        let mut item = json!({
            "id": row.get::<_, &str>(0), "project_id": row.get::<_, &str>(1), "asset": row.get::<_, &str>(2),
            "created_at": row.get::<_, &str>(3), "inventory": row.get::<_, Value>(4), "results": row.get::<_, Value>(5),
            "project_name": row.get::<_, &str>(6), "role": row.get::<_, &str>(7),
            "tracking_id": row.get::<_, Option<&str>>(8), "due_date": row.get::<_, Option<&str>>(9),
            "note": row.get::<_, Option<&str>>(10), "baseline_report_id": row.get::<_, Option<&str>>(11),
            "baseline_inventory": row.get::<_, Option<Value>>(12), "baseline_results": row.get::<_, Option<Value>>(13),
            "can_write": matches!(row.get::<_, &str>(7), "administrator" | "operator"),
        });
        let (status, overdue) = if item["tracking_id"].is_string() {
            state(&item, reference, today)
        } else {
            ("open", false)
        };
        item["status"] = Value::from(status);
        item["overdue"] = Value::from(overdue);
        result.push(item);
    }
    Ok(result)
}

pub(crate) fn save(
    user: &crate::sessions::Session,
    project_id: &str,
    name: &str,
    revision: &str,
    reference: &str,
    report_id: &str,
    due: &str,
    note: &str,
) -> Result<(), AuthError> {
    if note.is_empty() || note.chars().count() > 600 {
        return Err(AuthError::InvalidInput(
            "Добавьте комментарий к сроку".into(),
        ));
    }
    NaiveDate::parse_from_str(due, "%Y-%m-%d")
        .map_err(|_| AuthError::InvalidInput("Укажите срок в формате ГГГГ-ММ-ДД".into()))?;
    let mut db = connect_from_environment()?;
    let mut transaction = db.transaction()?;
    projects::access(
        &mut transaction,
        user,
        project_id,
        &["administrator", "operator"],
    )?;
    transaction.query_one(
        "SELECT id FROM projects WHERE id = $1::text::uuid FOR NO KEY UPDATE",
        &[&project_id],
    )?;
    let record = transaction.query_opt(
        "SELECT FROM catalog_records r JOIN catalog_revisions v ON r.revision_id = v.id
         WHERE v.source = $1 AND v.id = $2::text::uuid AND r.external_id = $3",
        &[&name, &revision, &reference],
    )?;
    if record.is_none() {
        return Err(AuthError::NotFound("Запись не найдена"));
    }
    let confirmation = confirmation(revision, reference);
    let row = transaction.query_opt(
        "SELECT r.asset, r.results @> $1::jsonb AS confirmed
         FROM applicability_reports r JOIN projects p ON p.id = r.project_id AND NOT p.training
         WHERE r.project_id = $2::text::uuid AND r.id = $3::text::uuid AND r.inventory->>'method' <> 'synthetic'
         AND NOT EXISTS (
            SELECT FROM applicability_reports n
            WHERE (n.project_id, n.asset) = (r.project_id, r.asset)
              AND n.inventory->>'method' <> 'synthetic' AND (n.created_at, n.id) > (r.created_at, r.id)
         )",
        &[&confirmation, &project_id, &report_id],
    )?.ok_or(AuthError::Conflict("Обновите карточку. Последний отчёт по узлу изменился."))?;
    let asset = row.get::<_, &str>(0);
    let existing = transaction.query_opt(
        "SELECT id::text, baseline_report_id::text FROM remediation_tracking
         WHERE project_id = $1::text::uuid AND asset = $2 AND reference = $3",
        &[&project_id, &asset, &reference],
    )?;
    if existing.is_none() && !row.get::<_, bool>(1) {
        return Err(AuthError::Conflict(
            "Для постановки срока нужна подтверждённая находка в последнем отчёте.",
        ));
    }
    let baseline = existing
        .as_ref()
        .map(|row| row.get::<_, &str>(1))
        .unwrap_or(report_id);
    let tracked = transaction.query_one(
        "INSERT INTO remediation_tracking(project_id, asset, reference, baseline_report_id, due_date, note)
         VALUES ($1::text::uuid, $2, $3, $4::text::uuid, $5::text::date, $6)
         ON CONFLICT (project_id, asset, reference) DO UPDATE
         SET due_date = excluded.due_date, note = excluded.note, updated_at = now()
         RETURNING id::text",
        &[&project_id, &asset, &reference, &baseline, &due, &note],
    )?;
    transaction.execute(
        "INSERT INTO audit_events(project_id, user_id, event, object_id)
         VALUES ($1::text::uuid, $2::text::uuid, 'remediation_deadline_saved', $3::text::uuid)",
        &[&project_id, &user.id, &tracked.get::<_, &str>(0)],
    )?;
    transaction.commit()?;
    Ok(())
}

pub(crate) fn project_deadlines(
    db: &mut impl GenericClient,
    project_id: &str,
    after_due: Option<&str>,
    after_id: Option<&str>,
) -> Result<(Vec<Value>, Option<Value>), AuthError> {
    if after_due.is_some() != after_id.is_some() {
        return Err(AuthError::InvalidInput(
            "Неполный указатель страницы".into(),
        ));
    }
    let after_due = after_due.unwrap_or("0001-01-01");
    let after_id = after_id.unwrap_or("00000000-0000-0000-0000-000000000000");
    let limit: i64 = 61;
    let rows = db.query(
        "SELECT r.id::text, to_char(r.created_at, 'YYYY-MM-DD\"T\"HH24:MI:SSTZH:TZM'), r.inventory, r.results,
            t.id::text AS tracking_id, t.asset, t.reference, to_char(t.due_date, 'YYYY-MM-DD'), t.note,
            t.baseline_report_id::text, b.inventory AS baseline_inventory, b.results AS baseline_results
        FROM remediation_tracking t
        JOIN applicability_reports b ON b.id = t.baseline_report_id
        JOIN LATERAL (
            SELECT id, created_at, inventory, results FROM applicability_reports
            WHERE (project_id, asset) = (t.project_id, t.asset) AND inventory->>'method' <> 'synthetic'
            ORDER BY created_at DESC, id DESC LIMIT 1
        ) r ON true
        WHERE t.project_id = $1::text::uuid AND (t.due_date, t.id) > ($2::text::date, $3::text::uuid)
        ORDER BY t.due_date, t.id LIMIT $4::bigint",
        &[&project_id, &after_due, &after_id, &limit],
    )?;
    let today = Utc::now().date_naive();
    let mut result = Vec::new();
    for row in rows.iter().take(60) {
        let mut item = json!({
            "id": row.get::<_, &str>(0), "created_at": row.get::<_, &str>(1),
            "inventory": row.get::<_, Value>(2), "results": row.get::<_, Value>(3),
            "tracking_id": row.get::<_, &str>(4), "asset": row.get::<_, &str>(5), "reference": row.get::<_, &str>(6),
            "due_date": row.get::<_, &str>(7), "note": row.get::<_, &str>(8), "baseline_report_id": row.get::<_, &str>(9),
            "baseline_inventory": row.get::<_, Value>(10), "baseline_results": row.get::<_, Value>(11),
        });
        let (status, overdue) = state(
            &item,
            &item["reference"].as_str().unwrap_or("").to_owned(),
            today,
        );
        item["status"] = Value::from(status);
        item["overdue"] = Value::from(overdue);
        let reference = item["reference"].as_str().unwrap_or("");
        item["revision"] = item["baseline_results"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|entry| {
                entry["reference"] == reference
                    && entry["status"] == "affected"
                    && entry.get("catalog").is_some()
            })
            .and_then(|entry| entry["catalog"]["revision"].as_str())
            .into();
        result.push(item);
    }
    let more = if rows.len() > 60 {
        Some(json!([
            rows[59].get::<_, &str>(7),
            rows[59].get::<_, &str>(4)
        ]))
    } else {
        None
    };
    Ok((result, more))
}

#[allow(dead_code)]
fn _assert_transaction_is_generic(_: &mut Transaction<'_>) {}
