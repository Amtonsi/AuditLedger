use super::{Migration, ensure_known_history, migration_plan};
use std::collections::BTreeMap;

const FIRST: Migration = Migration {
    name: "001_core.sql",
    sql: "SELECT 1;\n",
};
const SECOND: Migration = Migration {
    name: "002_catalog.sql",
    sql: "SELECT 2;\n",
};
const MIGRATIONS: &[Migration] = &[FIRST, SECOND];

#[test]
fn accepts_the_legacy_history_and_only_schedules_pending_files() {
    let history = BTreeMap::from([(FIRST.name.to_owned(), FIRST.checksum())]);
    let pending = migration_plan(MIGRATIONS, &history).unwrap();
    assert_eq!(
        pending.iter().map(|entry| entry.name).collect::<Vec<_>>(),
        [SECOND.name]
    );
}

#[test]
fn uses_the_same_checksum_for_windows_and_unix_checkouts() {
    let windows = Migration {
        name: FIRST.name,
        sql: "SELECT 1;\r\n",
    };
    assert_eq!(windows.checksum(), FIRST.checksum());
    assert_eq!(
        FIRST.checksum(),
        "b4e0497804e46e0a0b0b8c31975b062152d551bac49c3c2e80932567b4085dcd"
    );
}

#[test]
fn rejects_changed_history_even_when_an_earlier_file_is_pending() {
    let history = BTreeMap::from([(SECOND.name.to_owned(), "changed".to_owned())]);
    assert!(migration_plan(MIGRATIONS, &history).is_err());
}

#[test]
fn rejects_a_database_from_a_newer_or_unrecognized_build() {
    let history = BTreeMap::from([("003_new.sql".to_owned(), "checksum".to_owned())]);
    assert!(ensure_known_history(MIGRATIONS, &history).is_err());
}

#[test]
fn embeds_the_project_migrations_in_lexical_order() {
    let files = super::MIGRATIONS;
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../migrations");
    let mut disk: Vec<_> = std::fs::read_dir(&directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.is_file() && path.extension().is_some_and(|ext| ext == "sql"))
        .collect();
    disk.sort();
    assert_eq!(files.len(), disk.len(), "stale migration manifest");
    for (embedded, path) in files.iter().zip(disk) {
        assert_eq!(Some(embedded.name), path.file_name().unwrap().to_str());
        assert_eq!(embedded.sql, std::fs::read_to_string(path).unwrap());
    }
    assert_eq!(files[0].name, "001_core.sql");
    assert!(files.windows(2).all(|pair| pair[0].name < pair[1].name));
}

#[test]
fn legacy_windows_versions_have_an_additive_explicit_migration() {
    let files = super::MIGRATIONS;
    let original = files
        .iter()
        .find(|migration| migration.name == "046_endpoint_collectors.sql")
        .unwrap();
    assert!(
        original
            .sql
            .contains("CHECK (windows_version IN ('10', '11'))")
    );

    let migration = files
        .iter()
        .find(|migration| migration.name == "052_legacy_windows_endpoint_collectors.sql")
        .expect("Windows 7 and XP require a new migration; applied 046 must stay unchanged");
    assert!(
        migration
            .sql
            .contains("DROP CONSTRAINT endpoint_collectors_windows_version_check")
    );
    assert!(
        migration
            .sql
            .contains("ADD CONSTRAINT endpoint_collectors_windows_version_check")
    );
    assert!(
        migration
            .sql
            .contains("windows_version IN ('7', 'XP', '10', '11')")
    );
}

#[test]
#[ignore = "requires AUDIT_TEST_DATABASE_URL for an isolated PostgreSQL test database"]
fn applies_all_migrations_then_applies_none_on_postgresql() {
    let url = std::env::var("AUDIT_TEST_DATABASE_URL")
        .expect("Set AUDIT_TEST_DATABASE_URL to a dedicated test database");
    let mut database = super::connect(&url).expect("Connect to the test database");
    let mut transaction = database.transaction().unwrap();
    let backend: i32 = transaction
        .query_one("SELECT pg_backend_pid()", &[])
        .unwrap()
        .get(0);
    let schema = format!("auditledger_migration_test_{backend}");
    transaction
        .batch_execute(&format!(
            "CREATE SCHEMA {schema}; SET LOCAL search_path = {schema};"
        ))
        .unwrap();

    assert_eq!(
        super::apply_migrations(&mut transaction).unwrap(),
        super::MIGRATIONS.len()
    );
    assert_eq!(super::apply_migrations(&mut transaction).unwrap(), 0);

    let constraints = transaction.query(
        "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint
         WHERE connamespace = current_schema()::regnamespace
           AND conname IN ('project_tasks_parallelism_check', 'assessment_profiles_parallelism_check')
         ORDER BY conname", &[]).unwrap();
    assert_eq!(constraints.len(), 2);
    for constraint in constraints {
        assert!(constraint.get::<_, String>(1).contains("parallelism > 0"));
    }
    assert!(transaction.query_opt(
        "SELECT 1 FROM schema_migrations WHERE name = '050_unbounded_parallelism.sql'", &[]).unwrap().is_some());

    let columns = transaction.query(
        "SELECT table_name, is_nullable, column_default FROM information_schema.columns
         WHERE table_schema = current_schema() AND column_name = 'parallelism'
           AND table_name IN ('project_tasks', 'assessment_profiles')", &[]).unwrap();
    assert_eq!(columns.len(), 2);
    for column in columns {
        let table = column.get::<_, String>(0);
        assert_eq!(column.get::<_, String>(1), "NO");
        let expected = (table == "project_tasks").then_some("4");
        assert_eq!(column.get::<_, Option<String>>(2).as_deref(), expected);
    }

    let user = "00000000-0000-0000-0000-000000000001";
    let project = "00000000-0000-0000-0000-000000000002";
    transaction.execute(
        "INSERT INTO users(id, username, password_hash) VALUES ($1::text::uuid, 'migration_owner', 'test')",
        &[&user]).unwrap();
    transaction.execute(
        "INSERT INTO projects(id, name) VALUES ($1::text::uuid, 'Migration parallelism')",
        &[&project]).unwrap();
    transaction.execute(
        "INSERT INTO assessment_profiles(project_id, name, mode, platform, parallelism)
         VALUES ($1::text::uuid, 'Parallelism 1000', 'inventory', 'any', 1000)",
        &[&project]).unwrap();
    transaction.execute(
        "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes, parallelism)
         VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'Parallelism 1000', 'inventory', 'any', 0, 1000)",
        &[&project, &user]).unwrap();

    transaction.batch_execute("SAVEPOINT assessment_parallelism_zero").unwrap();
    let assessment_zero = transaction.execute(
        "INSERT INTO assessment_profiles(project_id, name, mode, platform, parallelism)
         VALUES ($1::text::uuid, 'Parallelism zero', 'inventory', 'any', 0)",
        &[&project]).unwrap_err();
    assert_eq!(assessment_zero.code(), Some(&postgres::error::SqlState::CHECK_VIOLATION));
    transaction.batch_execute("ROLLBACK TO SAVEPOINT assessment_parallelism_zero").unwrap();

    transaction.batch_execute("SAVEPOINT task_parallelism_zero").unwrap();
    let task_zero = transaction.execute(
        "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes, parallelism)
         VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'Parallelism zero', 'inventory', 'any', 0, 0)",
        &[&project, &user]).unwrap_err();
    assert_eq!(task_zero.code(), Some(&postgres::error::SqlState::CHECK_VIOLATION));
    transaction.batch_execute("ROLLBACK TO SAVEPOINT task_parallelism_zero").unwrap();

    let legacy_task: String = transaction
        .query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes, inventory_group)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'Legacy Windows agents', 'managed_inventory', 'windows', 0, 'registered-agents')
             RETURNING id::text",
            &[&project, &user],
        )
        .unwrap()
        .get(0);
    let legacy_operation: String = transaction
        .query_one(
            "INSERT INTO server_operations(kind, project_id, task_id, requested_by, status, payload)
         VALUES ('task', $1::text::uuid, $2::text::uuid, $3::text::uuid, 'running',
                 '{\"mode\":\"managed_inventory\",\"agent_only\":true,\"platform\":\"windows\"}')
         RETURNING id::text",
            &[&project, &legacy_task, &user],
        )
        .unwrap()
        .get(0);
    for (asset, hostname, version, digest) in [
        ("192.168.152.142", "WINDOWS-7", "7", "a"),
        ("192.168.152.143", "WINDOWS-XP", "XP", "b"),
    ] {
        transaction.execute(
            "INSERT INTO endpoint_collectors(project_id, asset, hostname, platform, windows_version, credential_sha256, last_seen)
             VALUES ($1::text::uuid, $2::text::inet, $3, 'windows', $4, repeat($5, 64), now())",
            &[&project, &asset, &hostname, &version, &digest],
        ).unwrap();
    }
    assert_eq!(
        crate::managed_inventory::drive_agent_only(&mut transaction).unwrap(),
        1
    );
    let scheduled: i64 = transaction
        .query_one(
            "SELECT count(*) FROM endpoint_collection_requests
         WHERE operation_id = $1::text::uuid AND status = 'pending'",
            &[&legacy_operation],
        )
        .unwrap()
        .get(0);
    assert_eq!(scheduled, 2);

    transaction
        .batch_execute("SAVEPOINT unknown_windows_version")
        .unwrap();
    let unknown = transaction.execute(
        "INSERT INTO endpoint_collectors(project_id, asset, hostname, platform, windows_version, credential_sha256)
         VALUES ($1::text::uuid, '192.168.152.144', 'WINDOWS-8', 'windows', '8', repeat('c', 64))",
        &[&project],
    ).unwrap_err();
    assert_eq!(
        unknown.code(),
        Some(&postgres::error::SqlState::CHECK_VIOLATION)
    );
    transaction
        .batch_execute("ROLLBACK TO SAVEPOINT unknown_windows_version")
        .unwrap();

    // Изолированная схема и все изменения, сделанные этим тестом, откатываются.
    transaction.rollback().unwrap();
}

#[test]
#[ignore = "requires the isolated PostgreSQL test database"]
fn parallel_running_projects_preserve_worker_slot_uniqueness_and_exclusive_claims() {
    let mut database = crate::db::connect_from_environment().unwrap();
    let account: String = database
        .query_one("SELECT id::text FROM users WHERE username = 'qa_owner'", &[])
        .unwrap()
        .get(0);
    let project: String = database
        .query_one("SELECT id::text FROM projects WHERE name = 'Контрольный проект'", &[])
        .unwrap()
        .get(0);
    let mut ordinary = Vec::new();
    for name in ["Migration parallel first", "Migration parallel second"] {
        let task: String = database.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, $3, 'inventory', 'any', 0)
             RETURNING id::text", &[&project, &account, &name]).unwrap().get(0);
        let operation: String = database.query_one(
            "INSERT INTO server_operations(kind, project_id, task_id, requested_by, payload)
             VALUES ('task', $1::text::uuid, $2::text::uuid, $3::text::uuid,
                     '{\"exclusive\":false,\"window_policy\":{\"timezone\":\"UTC\",\"allow\":[],\"deny\":[]}}')
             RETURNING id::text", &[&project, &task, &account]).unwrap().get(0);
        ordinary.push(operation);
    }

    let mut first_client = crate::db::connect_from_environment().unwrap();
    let first = crate::server_jobs::claim_project(&mut first_client)
        .unwrap()
        .expect("first ordinary operation");
    assert_eq!(first.id, ordinary[0]);
    assert_eq!(first.worker_slot, Some(1));

    let mut second_client = crate::db::connect_from_environment().unwrap();
    let second = crate::server_jobs::claim_project(&mut second_client)
        .expect("second ordinary operation must not violate server_running_project")
        .expect("second ordinary operation");
    assert_eq!(second.id, ordinary[1]);
    assert_eq!(second.worker_slot, Some(2));

    let duplicate_task: String = database.query_one(
        "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes)
         VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'Migration duplicate slot', 'inventory', 'any', 0)
         RETURNING id::text", &[&project, &account]).unwrap().get(0);
    let duplicate = database.execute(
        "INSERT INTO server_operations(kind, project_id, task_id, requested_by, status, worker_slot)
         VALUES ('task', $1::text::uuid, $2::text::uuid, $3::text::uuid, 'running', 1)",
        &[&project, &duplicate_task, &account]).unwrap_err();
    assert_eq!(duplicate.code(), Some(&postgres::error::SqlState::UNIQUE_VIOLATION));
    assert!(format!("{duplicate:?}").contains("server_running_worker_slot"));

    database.execute(
        "UPDATE server_operations SET status = 'completed', finished_at = now(), worker_slot = NULL
         WHERE id = $1::text::uuid", &[&ordinary[1]]).unwrap();
    drop(second_client);
    let exclusive_task: String = database.query_one(
        "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes, exclusive)
         VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'Migration exclusive', 'inventory', 'any', 0, true)
         RETURNING id::text", &[&project, &account]).unwrap().get(0);
    let exclusive: String = database.query_one(
        "INSERT INTO server_operations(kind, project_id, task_id, requested_by, payload)
         VALUES ('task', $1::text::uuid, $2::text::uuid, $3::text::uuid,
                 '{\"exclusive\":true,\"window_policy\":{\"timezone\":\"UTC\",\"allow\":[],\"deny\":[]}}')
         RETURNING id::text", &[&project, &exclusive_task, &account]).unwrap().get(0);
    let mut exclusive_client = crate::db::connect_from_environment().unwrap();
    assert!(crate::server_jobs::claim_project(&mut exclusive_client).unwrap().is_none());
    let status: String = database
        .query_one("SELECT status FROM server_operations WHERE id = $1::text::uuid", &[&exclusive])
        .unwrap()
        .get(0);
    assert_eq!(status, "queued");
    drop(first_client);
    drop(exclusive_client);
    let cleanup = vec![ordinary[0].clone(), ordinary[1].clone(), exclusive];
    database.execute(
        "UPDATE server_operations SET status = 'completed', finished_at = now(), worker_slot = NULL
         WHERE id = ANY($1::text[]::uuid[]) AND status IN ('queued', 'running')",
        &[&cleanup],
    ).unwrap();
}

#[test]
#[ignore = "requires a fresh isolated PostgreSQL cluster and AUDIT_TEST_DATABASE_URL"]
fn provisions_runtime_role_and_persists_project_access() {
    let url = std::env::var("AUDIT_TEST_DATABASE_URL")
        .expect("Set AUDIT_TEST_DATABASE_URL to a dedicated test database");
    let mut config: postgres::Config = url.parse().unwrap();
    assert_eq!(config.get_dbname(), Some("auditledger_rust_qa"));
    assert_eq!(
        std::env::var("AUDIT_DATABASE_URL").as_deref(),
        Ok(url.as_str())
    );
    let mut database = super::connect(&url).unwrap();
    assert!(
        database
            .query_opt(
                "SELECT 1 FROM pg_roles WHERE rolname = 'audit_runtime'",
                &[]
            )
            .unwrap()
            .is_none()
    );
    assert_eq!(super::migrate(false).unwrap(), super::MIGRATIONS.len());
    assert_eq!(super::migrate(false).unwrap(), 0);

    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).unwrap();
    use base64::Engine;
    let password = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret);
    let mut transaction = database.transaction().unwrap();
    crate::runtime_role::provision(&mut transaction, &password, config.get_password()).unwrap();
    transaction.commit().unwrap();

    config.user("audit_runtime").password(password.as_bytes());
    let mut application = config.connect(postgres::NoTls).unwrap();
    let access = application
        .query_one(
            "SELECT has_table_privilege('public.users', 'INSERT'),
                has_table_privilege('public.audit_events', 'INSERT'),
                has_table_privilege('public.audit_events', 'DELETE'),
                has_table_privilege('public.schema_migrations', 'DELETE')",
            &[],
        )
        .unwrap();
    assert!(access.get::<_, bool>(0));
    assert!(access.get::<_, bool>(1));
    assert!(!access.get::<_, bool>(2));
    assert!(!access.get::<_, bool>(3));

    crate::accounts::register("qa_owner", &password, &password, None).unwrap();
    database
        .batch_execute(
            "INSERT INTO users(username, password_hash) VALUES ('qa_observer', 'test_fixture')",
        )
        .unwrap();
    let hash: String = database
        .query_one(
            "SELECT password_hash FROM users WHERE username = 'qa_owner'",
            &[],
        )
        .unwrap()
        .get(0);
    assert!(
        hash.split_once(':')
            .is_some_and(|(salt, key)| salt.len() == 32 && key.len() == 128)
    );
    assert_ne!(hash, password);
    let project = crate::projects::add("Контрольный проект", "qa_owner", false).unwrap();
    crate::projects::grant(&project, "qa_observer", "observer").unwrap();
    let roles: Vec<String> = database
        .query(
            "SELECT m.role FROM memberships m WHERE m.project_id = $1::text::uuid ORDER BY m.role",
            &[&project],
        )
        .unwrap()
        .into_iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(roles, ["administrator", "observer"]);
    assert!(database.query_opt(
        "SELECT 1 FROM audit_events WHERE project_id = $1::text::uuid AND event = 'role_assigned:observer'",
        &[&project]
    ).unwrap().is_some());

    let account: String = database
        .query_one(
            "SELECT id::text FROM users WHERE username = 'qa_owner'",
            &[],
        )
        .unwrap()
        .get(0);
    let recovery = crate::mfa::test_factor(&mut database, &account).unwrap();
    let login =
        crate::auth::login("qa_owner", &password, "127.0.0.42", false, false, &recovery).unwrap();
    let session =
        crate::sessions::load(&login.token, "/welcome", false, false, false, None).unwrap();
    assert_eq!(session.mfa_state, "verified");
    assert!(matches!(
        crate::auth::login("qa_owner", &password, "127.0.0.42", false, false, &recovery),
        Err(crate::auth::AuthError::Invalid),
    ));

    let operation: String = database.query_one(
        "INSERT INTO server_operations(kind, project_id, requested_by, status) VALUES ('snapshot-folder', $1::text::uuid, $2::text::uuid, 'completed') RETURNING id::text",
        &[&project, &account],
    ).unwrap().get(0);
    let current_snapshot: String = database.query_one(
        "INSERT INTO managed_inventory_snapshots(project_id, operation_id, asset, hostname, platform, transport, identity, report, sha256, captured_at, facts_captured_at)
         VALUES ($1::text::uuid, $2::text::uuid, '192.0.2.25', 'lab-current.example', 'windows', 'agent', 'qa', '{}', repeat('a', 64), '2025-01-01T00:00:00Z', '2025-01-03T00:00:00Z') RETURNING id::text",
        &[&project, &operation],
    ).unwrap().get(0);
    let reassessment_operation: String = database.query_one(
        "INSERT INTO server_operations(kind, project_id, requested_by, status) VALUES ('snapshot-folder', $1::text::uuid, $2::text::uuid, 'completed') RETURNING id::text",
        &[&project, &account],
    ).unwrap().get(0);
    database.execute(
        "INSERT INTO managed_inventory_snapshots(project_id, operation_id, asset, hostname, platform, transport, identity, report, sha256, captured_at, origin_snapshot_id)
         VALUES ($1::text::uuid, $2::text::uuid, '192.0.2.25', 'lab-reassessment.example', 'windows', 'agent', 'qa', '{}', repeat('b', 64), '2025-01-04T00:00:00Z', $3::text::uuid)",
        &[&project, &reassessment_operation, &current_snapshot],
    ).unwrap();
    let inventory_page = crate::reports::node_page(
        &session,
        &project,
        "192.0.2.25",
        "",
        None,
        1,
        None,
        None,
        None,
    )
    .unwrap();
    let inventory_html = crate::templates::render("node_reports.html", inventory_page).unwrap();
    assert!(inventory_html.contains("workspace-rail-desktop"));
    assert!(inventory_html.contains("node-reports\" aria-current=\"page\""));
    assert!(inventory_html.contains("lab-current.example"));
    for format in ["json", "pdf", "html"] {
        assert!(inventory_html.contains(&format!(
            "managed-inventory&#x2f;{current_snapshot}&#x2f;download?format={format}"
        )));
    }
    assert!(!inventory_html.contains("lab-reassessment.example"));

    let first_xml = br#"<oval_results xmlns="http://oval.mitre.org/XMLSchema/oval-results-5" xmlns:s="http://oval.mitre.org/XMLSchema/oval-system-characteristics-5"><results><system><definitions><definition definition_id="oval:test:def:1" version="1" class="vulnerability" result="false"/></definitions><s:oval_system_characteristics><s:system_info><s:os_name>Linux</s:os_name><s:primary_host_name>db-host.example</s:primary_host_name></s:system_info></s:oval_system_characteristics></system></results></oval_results>"#;
    let second_xml = String::from_utf8(first_xml.to_vec())
        .unwrap()
        .replace("result=\"false\"", "result=\"true\"");
    let first =
        crate::reports::import_oval(&session, &project, "db-host.example", "linux", first_xml)
            .unwrap();
    assert_eq!(
        crate::reports::import_oval(&session, &project, "db-host.example", "linux", first_xml)
            .unwrap(),
        first
    );
    let second = crate::reports::import_oval(
        &session,
        &project,
        "db-host.example",
        "linux",
        second_xml.as_bytes(),
    )
    .unwrap();
    assert_ne!(first, second);
    assert_eq!(
        database
            .query_one(
                "SELECT count(*) FROM oval_reports WHERE project_id = $1::text::uuid",
                &[&project]
            )
            .unwrap()
            .get::<_, i64>(0),
        2
    );
    let page = crate::reports::node_page(
        &session,
        &project,
        "db-host.example",
        "",
        Some(&first),
        1,
        None,
        None,
        None,
    )
    .unwrap();
    assert!(
        crate::templates::render("node_reports.html", page)
            .unwrap()
            .contains("OVAL Results для db-host.example")
    );
    let comparison = crate::reports::compare_node_reports(
        &session,
        &project,
        &second,
        &first,
        Some("introduced"),
        1,
    )
    .unwrap();
    let comparison = crate::templates::render("node_reports_compare.html", comparison).unwrap();
    assert!(comparison.contains("Появилось"));
    assert!(comparison.contains("workspace-rail-desktop"));
    assert!(comparison.contains("node-reports\" aria-current=\"page\""));
    assert!(comparison.contains(&format!("?report_id={second}&amp;baseline_id={first}")));
    assert!(comparison.contains(&format!("node-reports?report_id={second}")));

    let revision: String = database.query_one(
        "INSERT INTO catalog_revisions(source, content_sha256, revision_label, coverage) VALUES ('cve', repeat('c', 64), 'QA CVE', 'selection') RETURNING id::text", &[],
    ).unwrap().get(0);
    database.execute(
        "INSERT INTO catalog_documents(revision_id, original_name, upstream_url, original, sha256) VALUES ($1::text::uuid, 'qa.json', 'https://example.invalid/', $2, repeat('d', 64))",
        &[&revision, &b"catalog".as_slice()],
    ).unwrap();
    database.execute(
        "INSERT INTO catalog_records(revision_id, external_id, kind, normalized, original_name, sha256) VALUES ($1::text::uuid, 'CVE-2099-0001', 'cve', $2, 'qa.json', repeat('e', 64))",
        &[&revision, &serde_json::json!({"state":"PUBLISHED", "containers":[{"origin":"cna", "data":{"affected":[{
            "vendor":"Example Labs", "product":"ExampleServer", "platforms":["linux"], "defaultStatus":"unaffected",
            "versions":[{"version":"2.4.0", "lessThanOrEqual":"2.4.6", "versionType":"semver", "status":"affected"}]
        }]}}]})],
    ).unwrap();
    database
        .execute(
            "UPDATE catalog_sources SET active_revision = $1::text::uuid WHERE name = 'cve'",
            &[&revision],
        )
        .unwrap();
    let mut uploaded = crate::applicability::demo("affected").unwrap()["inventory"].clone();
    uploaded["asset"] = serde_json::json!("2001:0db8::20");
    uploaded["completeness"] = serde_json::json!("partial");
    uploaded["collection_detail"] = serde_json::json!("Неполный лабораторный снимок");
    let mut catalog_check = uploaded["checks"][0].clone();
    catalog_check["rule"] = serde_json::Value::Null;
    uploaded["checks"]
        .as_array_mut()
        .unwrap()
        .push(catalog_check);
    let uploaded_data = serde_json::to_vec(&uploaded).unwrap();
    let applicability =
        crate::reports::import_applicability(&session, &project, &uploaded_data).unwrap();
    let applicability_page = crate::reports::applicability_page(
        &session,
        &project,
        "",
        Some(&applicability),
        None,
        None,
    )
    .unwrap();
    let applicability_html =
        crate::templates::render("applicability.html", applicability_page).unwrap();
    for expected in [
        "2001:db8::20",
        "Применима по фактам",
        "Неполный лабораторный снимок",
        "QA CVE",
    ] {
        assert!(applicability_html.contains(expected), "missing {expected}");
    }
    assert_eq!(database.query_one("SELECT count(*) FROM audit_events WHERE event = 'applicability_report_created' AND object_id = $1::text::uuid", &[&applicability]).unwrap().get::<_, i64>(0), 1);

    let root = std::env::temp_dir().join(format!("auditledger-db-source-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let facts = root.join("facts.xml");
    let rules = root.join("rules.xml");
    let sources = root.join("sources.json");
    let mut source_inventory = crate::applicability::demo("affected").unwrap()["inventory"].clone();
    source_inventory["asset"] = serde_json::json!("192.0.2.26");
    source_inventory["method"] = serde_json::json!("local_snapshot");
    source_inventory["checks"][0]["rule"] = serde_json::Value::Null;
    let inventory_export = root.join("inventory.json");
    std::fs::write(
        &inventory_export,
        serde_json::to_vec(&source_inventory).unwrap(),
    )
    .unwrap();
    std::fs::write(&facts, r#"<oval_system_characteristics xmlns="http://oval.mitre.org/XMLSchema/oval-system-characteristics-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-system-characteristics-5#windows" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5"><generator><c:timestamp>2025-01-01T03:00:00Z</c:timestamp></generator><system_info><os_name>Windows 11</os_name><os_version>10.0.19045</os_version><architecture>x64</architecture><primary_host_name>lab.example</primary_host_name><interfaces><interface><ip_address>192.0.2.25</ip_address></interface></interfaces></system_info><collected_objects><object id="oval:fixture:obj:1" version="1" flag="complete"><reference item_ref="1"/></object><object id="oval:fixture:obj:2" version="1" flag="not collected"/><object id="oval:fixture:obj:3" version="1" flag="complete"><reference item_ref="3"/></object></collected_objects><system_data><w:file_item id="1"><w:version datatype="version">2.1</w:version></w:file_item><w:registry_item id="3" status="exists"><w:hive>HKEY_LOCAL_MACHINE</w:hive><w:key>SOFTWARE\Microsoft\Windows NT\CurrentVersion</w:key><w:name>UBR</w:name><w:type>reg_dword</w:type><w:windows_view>64_bit</w:windows_view><w:value datatype="int">2006</w:value></w:registry_item></system_data></oval_system_characteristics>"#).unwrap();
    std::fs::write(&rules, r#"<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:w="http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" xmlns:c="http://oval.mitre.org/XMLSchema/oval-common-5"><generator><c:schema_version>5.11.1</c:schema_version></generator><definitions><definition id="oval:fixture:def:1" version="3" class="vulnerability"><metadata><title>Example rule</title><reference ref_id="CVE-2099-0001"/></metadata><criteria><criterion test_ref="oval:fixture:tst:1"/></criteria></definition><definition id="oval:fixture:def:2" version="1" class="vulnerability"><metadata><title>Targeted rule</title><reference ref_id="CVE-2099-0002"/></metadata><criteria><criterion test_ref="oval:fixture:tst:2"/></criteria></definition></definitions><tests><w:file_test id="oval:fixture:tst:1" version="1" check="all"><w:object object_ref="oval:fixture:obj:1"/><w:state state_ref="oval:fixture:ste:1"/></w:file_test><w:file_test id="oval:fixture:tst:2" version="1" check="all"><w:object object_ref="oval:fixture:obj:2"/><w:state state_ref="oval:fixture:ste:2"/></w:file_test></tests><objects><w:file_object id="oval:fixture:obj:1" version="1"><w:filepath>C:\Example.dll</w:filepath></w:file_object><w:file_object id="oval:fixture:obj:2" version="1"><w:filepath>C:\Windows\System32\ntdll.dll</w:filepath></w:file_object></objects><states><w:file_state id="oval:fixture:ste:1" version="1"><w:version datatype="version" operation="greater than or equal">2.0</w:version></w:file_state><w:file_state id="oval:fixture:ste:2" version="1"><w:version datatype="version" operation="less than">10.0.19045.2007</w:version></w:file_state></states></oval_definitions>"#).unwrap();
    std::fs::write(&sources, serde_json::to_vec(&serde_json::json!({"sources":[{
        "id":"qa-recorded", "project_id":project, "name":"Recorded QA", "asset":"192.0.2.25",
        "format":"oval-syschar", "path":facts, "platform":"windows", "expected_hostname":"lab.example",
        "definitions":rules
    }, {
        "id":"qa-inventory", "project_id":project, "name":"Inventory QA", "asset":"192.0.2.26",
        "format":"inventory", "path":inventory_export, "platform":"linux"
    }]})).unwrap()).unwrap();
    let groups = root.join("groups.json");
    std::fs::write(&groups, serde_json::to_vec(&serde_json::json!({"groups":[{
        "id":"exact-windows", "project_id":project, "name":"Windows Test", "networks":["192.0.2.25/32"],
        "windows":{"username":"AuditLedger", "dns_suffixes":["example.test"], "transport":"ssh",
                   "identity_file":root.join("test.key"), "known_hosts":root.join("known_hosts")}
    }]})).unwrap()).unwrap();
    // Этот набор интеграционных тестов выполняется последовательно в изолированном процессе.
    unsafe {
        std::env::set_var("AUDIT_NODE_SOURCES_FILE", &sources);
        std::env::set_var("AUDIT_MANAGED_INVENTORY_FILE", &groups);
        std::env::set_var("AUDIT_UPDATE_ROOT", &root);
    }
    let (asset, coverage) =
        crate::reports::coverage_oval(&session, &project, "qa-recorded").unwrap();
    assert_eq!(asset, "192.0.2.25");
    assert_eq!(coverage["available"], 1);
    let (outcomes, redirect) =
        crate::reports::pull_oval(&session, &project, "qa-recorded", "").unwrap();
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0]["status"], 200);
    let pulled_link = redirect.expect("A single successful source returns its saved report link");
    assert!(pulled_link.starts_with(&format!(
        "/projects/{project}/network/node-reports?report_id="
    )));
    let pulled = pulled_link.rsplit('=').next().unwrap().to_owned();
    let saved = crate::reports::get_node_report(&mut database, &project, &pulled).unwrap();
    assert_eq!(saved["report"]["evaluation"]["mode"], "windows-recorded");
    assert_eq!(saved["report"]["results"][0]["result"], "true");
    let (inventory_outcomes, inventory_redirect) =
        crate::reports::pull_oval(&session, &project, "qa-inventory", "").unwrap();
    assert_eq!(inventory_outcomes[0]["status"], 200);
    let inventory_link = inventory_redirect.unwrap();
    assert!(inventory_link.starts_with(&format!(
        "/projects/{project}/network/applicability?report_id="
    )));
    let pulled_inventory = database.query_one(
        "SELECT inventory, results FROM applicability_reports WHERE project_id = $1::text::uuid AND asset = '192.0.2.26'", &[&project],
    ).unwrap();
    assert_eq!(
        pulled_inventory.get::<_, serde_json::Value>(0)["method"],
        "authenticated_export"
    );
    assert_eq!(
        pulled_inventory.get::<_, serde_json::Value>(0)["import_source"]["id"],
        "qa-inventory"
    );
    assert_eq!(
        pulled_inventory.get::<_, serde_json::Value>(1)[0]["reason"],
        "catalog_match"
    );
    let targeted_page = crate::reports::node_page(
        &session,
        &project,
        "192.0.2.25",
        "",
        Some(&pulled),
        1,
        None,
        None,
        None,
    )
    .unwrap();
    let targeted_html = crate::templates::render("node_reports.html", targeted_page).unwrap();
    assert!(targeted_html.contains("Точечная проверка Windows"));
    assert!(targeted_html.contains("Windows Test"));
    let mut collector_calls = 0;
    let missing_group = crate::reports::targeted_oval_with(
        &session,
        &project,
        &pulled,
        "missing",
        "oval:fixture:def:2",
        |_, _, _, _| {
            collector_calls += 1;
            Ok(serde_json::json!({}))
        },
    );
    assert!(missing_group.is_err());
    assert_eq!(collector_calls, 0);
    let targeted = crate::reports::targeted_oval_with(
        &session, &project, &pulled, "exact-windows", "oval:fixture:def:2",
        |group, asset, identity, plan| {
            collector_calls += 1;
            assert_eq!(group.id, "exact-windows");
            assert_eq!(asset, "192.0.2.25");
            assert_eq!(identity, &serde_json::json!({"host":"lab", "version":"10.0.19045", "ubr":2006, "arch":"x64"}));
            assert_eq!(plan.len(), 1);
            assert_eq!(plan[0]["path"], "C:\\Windows\\System32\\ntdll.dll");
            Ok(serde_json::json!({"identity":identity, "facts":[{"id":0, "status":"complete", "value":"10.0.19045.2006"}]}))
        },
    ).unwrap();
    assert_eq!(collector_calls, 1);
    let original = crate::reports::get_node_report(&mut database, &project, &pulled).unwrap();
    assert!(
        original["report"]["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == "oval:fixture:def:2" && row["result"] == "unknown")
    );
    let targeted_report =
        crate::reports::get_node_report(&mut database, &project, &targeted).unwrap();
    assert_eq!(targeted_report["source_key"], "targeted:qa-recorded");
    assert_eq!(
        targeted_report["report"]["evaluation"]["mode"],
        "windows-targeted"
    );
    assert_eq!(
        targeted_report["report"]["evaluation"]["targeted"]["origin_report_id"],
        pulled
    );
    assert_eq!(targeted_report["report"]["counts"]["true"], 1);
    std::fs::write(
        &facts,
        [std::fs::read(&facts).unwrap(), b"\n".to_vec()].concat(),
    )
    .unwrap();
    assert!(
        crate::reports::targeted_oval_with(
            &session,
            &project,
            &pulled,
            "exact-windows",
            "oval:fixture:def:2",
            |_, _, _, _| {
                collector_calls += 1;
                Ok(serde_json::json!({}))
            },
        )
        .is_err()
    );
    assert_eq!(collector_calls, 1);
    assert_eq!(database.query_one("SELECT status FROM node_read_outcomes WHERE project_id = $1::text::uuid AND source_key = 'qa-recorded'", &[&project]).unwrap().get::<_, i32>(0), 200);

    let signed_facts = root.join("signed-facts.xml");
    let signed_data = std::fs::read(&facts).unwrap();
    std::fs::write(&signed_facts, &signed_data).unwrap();
    use ed25519_dalek::Signer as _;
    use sha2::Digest as _;
    let signing = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
    let public_key = signing
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let metadata = serde_json::json!({
        "version":"auditledger-export-v1", "project":project, "source":"qa-signed",
        "asset":"192.0.2.25", "platform":"windows", "format":"oval-syschar",
        "digest":format!("{:x}", sha2::Sha256::digest(&signed_data)),
        "signed_at":chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
    });
    let signature = signing
        .sign(&crate::canonical::encode(&metadata))
        .to_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    std::fs::write(
        format!("{}.sig.json", signed_facts.to_string_lossy()),
        serde_json::to_vec(&serde_json::json!({
            "metadata":metadata, "signature":signature, "public_key":public_key
        }))
        .unwrap(),
    )
    .unwrap();
    let mut signed_manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&sources).unwrap()).unwrap();
    signed_manifest["sources"].as_array_mut().unwrap().push(serde_json::json!({
        "id":"qa-signed", "project_id":project, "name":"Signed QA", "asset":"192.0.2.25",
        "format":"oval-syschar", "path":signed_facts, "platform":"windows", "expected_hostname":"lab.example",
        "definitions":rules, "collector_keys":[{"name":"QA collector", "public_key":public_key}]
    }));
    std::fs::write(&sources, serde_json::to_vec(&signed_manifest).unwrap()).unwrap();
    let pipeline_task: String = database.query_one(
        "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, scope, interval_minutes)
         VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA signed pipeline', 'pipeline', 'windows', '192.0.2.25', 0)
         RETURNING id::text", &[&project, &account]).unwrap().get(0);
    let pipeline_operation = crate::server_jobs::enqueue(
        &mut database,
        "task",
        &account,
        Some(&project),
        Some(&pipeline_task),
        None,
    )
    .unwrap()
    .unwrap();
    assert!(crate::server_jobs::process_next().unwrap());
    let pipeline = database
        .query_one(
            "SELECT status, result, error FROM server_operations WHERE id = $1::text::uuid",
            &[&pipeline_operation],
        )
        .unwrap();
    let pipeline_result = pipeline.get::<_, serde_json::Value>(1);
    assert_eq!(
        pipeline.get::<_, String>(0),
        "completed",
        "{:?}",
        pipeline.get::<_, Option<String>>(2)
    );
    assert_eq!(
        pipeline_result["stages"],
        serde_json::json!({
            "expected":1, "processed":1, "imported":1, "evaluated":1,
            "accepted_from_collector":0, "reports":1, "failed":0
        }),
        "{pipeline_result}"
    );
    assert_eq!(
        pipeline_result["catalogs"]["cve"],
        serde_json::json!(revision)
    );
    assert_eq!(pipeline_result["outcomes"][0]["origin"], "oval-syschar");
    assert!(
        pipeline_result["outcomes"][0]["link"]
            .as_str()
            .unwrap()
            .contains("node-reports?report_id=")
    );
    assert_eq!(
        database
            .query_one(
                "SELECT count(*) FROM project_task_receipts WHERE operation_id = $1::text::uuid",
                &[&pipeline_operation]
            )
            .unwrap()
            .get::<_, i64>(0),
        1
    );

    database.execute(
        "INSERT INTO catalog_records(revision_id, external_id, kind, normalized, original_name, sha256) VALUES ($1::text::uuid, 'CVE-2099-0003', 'cve', $2, 'qa.json', repeat('f', 64))",
        &[&revision, &serde_json::json!({"state":"PUBLISHED", "containers":[{"origin":"cna", "data":{"affected":[{
            "vendor":"Example Labs", "product":"ExampleServer", "platforms":["windows"], "defaultStatus":"unaffected",
            "versions":[{"version":"2.4.0", "lessThanOrEqual":"2.4.6", "versionType":"semver", "status":"affected"}]
        }]}}]})],
    ).unwrap();
    database.execute(
        "INSERT INTO catalog_records(revision_id, external_id, kind, normalized, original_name, sha256) VALUES ($1::text::uuid, 'CVE-2025-29822', 'cve', $2, 'qa.json', repeat('e', 64))",
        &[&revision, &serde_json::json!({"state":"PUBLISHED", "containers":[{"origin":"cna", "data":{"affected":[{
            "vendor":"Microsoft Corporation", "product":"Microsoft OneNote", "platforms":["macOS"], "defaultStatus":"unaffected",
            "versions":[{"version":"16.0.0", "lessThan":"16.0.2", "versionType":"semver", "status":"affected"}]
        }]}}]})],
    ).unwrap();
    let bdu_revision: String = database.query_one(
        "INSERT INTO catalog_revisions(source, content_sha256, revision_label, coverage, record_count) VALUES ('bdu', repeat('1', 64), 'QA BDU', 'selection', 2) RETURNING id::text", &[],
    ).unwrap().get(0);
    database.execute(
        "INSERT INTO catalog_documents(revision_id, original_name, upstream_url, original, sha256) VALUES ($1::text::uuid, 'qa-bdu.json', 'https://example.invalid/', $2, repeat('3', 64))",
        &[&bdu_revision, &b"catalog-bdu".as_slice()],
    ).unwrap();
    for (identifier, cves) in [
        ("BDU:2099-00001", vec!["CVE-2099-0003"]),
        ("BDU:2099-00002", Vec::new()),
    ] {
        database.execute(
            "INSERT INTO catalog_records(revision_id, external_id, kind, normalized, original_name, sha256) VALUES ($1::text::uuid, $2, 'vulnerability', $3, 'qa-bdu.json', repeat('2', 64))",
            &[&bdu_revision, &identifier, &serde_json::json!({
                "title":format!("Проверка {identifier}"), "cve_ids":cves,
                "fields":[
                    {"name":"vulnerable_software", "children":[{"children":[
                        {"name":"name", "text":"ExampleServer"}, {"name":"vendor", "text":"Example Labs"},
                        {"name":"version", "text":"до 2.4.6 включительно"}, {"name":"platform", "text":"Windows"}
                    ]}]},
                    {"name":"description", "text":"Контрольное описание БДУ"},
                    {"name":"solution", "text":"Установите контрольное обновление"},
                    {"name":"severity", "text":"Высокая"},
                    {"name":"identifiers", "children":cves.iter().map(|cve| serde_json::json!({
                        "name":"identifier", "attributes":{"type":"CVE"}, "text":cve
                    })).collect::<Vec<_>>()}
                ]
            })],
        ).unwrap();
    }
    database
        .execute(
            "UPDATE catalog_sources SET active_revision = $1::text::uuid WHERE name = 'bdu'",
            &[&bdu_revision],
        )
        .unwrap();
    let windows_document = serde_json::json!({
        "format":"auditledger-windows-offline/1", "platform":"windows",
        "captured_at":"2026-12-01T08:00:00Z",
        "inventory":{
            "platform":"windows", "os":"Microsoft Windows 10 Pro", "host":"CONTROL-10",
            "release":"10.0.19045", "build":"19045", "revision":4000,
            "architecture":"64-bit", "role":"workstation", "product_type":1,
            "software":[
                {"name":"ExampleServer", "version":"2.4.4", "vendor":"Example Labs", "source":"registry", "reference":"ExampleServer"},
                {"name":"Microsoft OneNote", "version":"16.0.1", "vendor":"Microsoft Corporation", "source":"registry", "reference":"OneNote"}
            ],
            "software_coverage":{"registry":{"status":"complete", "records":1}}
        }, "sections":{}
    });
    let windows_data = serde_json::to_vec(&windows_document).unwrap();
    let windows_facts = root.join("windows-snapshot.json");
    std::fs::write(&windows_facts, &windows_data).unwrap();
    let windows_metadata = serde_json::json!({
        "version":"auditledger-export-v1", "project":project, "source":"qa-windows",
        "asset":"192.0.2.27", "platform":"windows", "format":"windows-snapshot",
        "digest":format!("{:x}", sha2::Sha256::digest(&windows_data)),
        "signed_at":chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
    });
    let windows_signature = signing
        .sign(&crate::canonical::encode(&windows_metadata))
        .to_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    std::fs::write(
        format!("{}.sig.json", windows_facts.to_string_lossy()),
        serde_json::to_vec(&serde_json::json!({
            "metadata":windows_metadata, "signature":windows_signature, "public_key":public_key
        }))
        .unwrap(),
    )
    .unwrap();
    signed_manifest["sources"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "id":"qa-windows", "project_id":project, "name":"Windows QA", "asset":"192.0.2.27",
            "format":"windows-snapshot", "path":windows_facts, "platform":"windows",
            "collector_keys":[{"name":"QA collector", "public_key":public_key}]
        }));
    let folder_facts = root.join("v4-192.0.2.32.windows.windows-snapshot.json");
    std::fs::write(&folder_facts, &windows_data).unwrap();
    let folder_metadata = serde_json::json!({
        "version":"auditledger-export-v1", "project":project, "source":"qa-folder",
        "asset":"192.0.2.32", "platform":"windows", "format":"windows-snapshot",
        "digest":format!("{:x}", sha2::Sha256::digest(&windows_data)),
        "signed_at":chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
    });
    let folder_signature = signing
        .sign(&crate::canonical::encode(&folder_metadata))
        .to_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    std::fs::write(
        format!("{}.sig.json", folder_facts.to_string_lossy()),
        serde_json::to_vec(&serde_json::json!({
            "metadata":folder_metadata, "signature":folder_signature, "public_key":public_key
        }))
        .unwrap(),
    )
    .unwrap();
    signed_manifest["collections"] = serde_json::json!([{
        "id":"qa-folder", "project_id":project, "name":"QA folder", "path":root,
        "collector_keys":[{"name":"QA collector", "public_key":public_key}]
    }]);
    std::fs::write(&sources, serde_json::to_vec(&signed_manifest).unwrap()).unwrap();
    let windows_task: String = database.query_one(
        "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, scope, interval_minutes)
         VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA Windows catalogs', 'pipeline', 'windows', '192.0.2.27', 0)
         RETURNING id::text", &[&project, &account]).unwrap().get(0);
    let windows_operation = crate::server_jobs::enqueue(
        &mut database,
        "task",
        &account,
        Some(&project),
        Some(&windows_task),
        None,
    )
    .unwrap()
    .unwrap();
    assert!(crate::server_jobs::process_next().unwrap());
    let windows_result = database
        .query_one(
            "SELECT status, result, error FROM server_operations WHERE id = $1::text::uuid",
            &[&windows_operation],
        )
        .unwrap();
    assert_eq!(
        windows_result.get::<_, String>(0),
        "completed",
        "{:?}",
        windows_result.get::<_, Option<String>>(2)
    );
    let windows_result = windows_result.get::<_, serde_json::Value>(1);
    assert_eq!(windows_result["stages"]["reports"], 1, "{windows_result}");
    assert_eq!(
        windows_result["catalogs"]["cve"],
        serde_json::json!(revision)
    );
    let stored_snapshot = database.query_one(
        "SELECT report, sha256 FROM managed_inventory_snapshots WHERE operation_id = $1::text::uuid", &[&windows_operation],
    ).unwrap();
    let assessed = crate::snapshot_storage::open(
        &stored_snapshot.get::<_, serde_json::Value>(0),
        &project,
        &windows_operation,
        "192.0.2.27",
        &stored_snapshot.get::<_, String>(1),
    )
    .unwrap();
    assert_eq!(
        assessed["audit"]["catalog_status"], "evaluated",
        "{assessed}"
    );
    assert_eq!(
        assessed["audit"]["catalogs"]["cve"]["id"],
        serde_json::json!(revision)
    );
    assert_eq!(
        assessed["audit"]["vulnerability_matches"][0]["id"], "CVE-2099-0003",
        "{assessed}"
    );
    assert_eq!(
        assessed["audit"]["vulnerability_matches"][0]["applicability"]["status"],
        "confirmed"
    );
    assert_eq!(
        assessed["audit"]["application_assessment"][0]["status"],
        "matched"
    );
    assert_eq!(
        assessed["audit"]["catalogs"]["bdu"]["id"],
        serde_json::json!(bdu_revision)
    );
    assert_eq!(
        assessed["audit"]["vulnerability_matches"][0]["bdu_ids"],
        serde_json::json!(["BDU:2099-00001"]),
        "{assessed}"
    );
    assert_eq!(
        assessed["audit"]["vulnerability_matches"][0]["bdu_basis"]["BDU:2099-00001"],
        "direct"
    );
    assert_eq!(
        assessed["audit"]["vulnerability_matches"][0]["primary_bdu"]["id"],
        "BDU:2099-00001"
    );
    assert_eq!(
        assessed["audit"]["bdu_only"][0]["id"], "BDU:2099-00002",
        "{assessed}"
    );
    assert_eq!(
        assessed["audit"]["bdu_only"][0]["applicability"]["status"],
        "confirmed"
    );
    assert_eq!(
        assessed["audit"]["platform_exclusions"],
        serde_json::json!([{
            "id":"CVE-2025-29822", "product":"microsoft onenote",
            "reason":"Диапазон Microsoft OneNote в записи CVE относится к macOS. Для OneNote 2016 указаны отдельные условия.",
            "source":"https://www.cve.org/CVERecord?id=CVE-2025-29822"
        }]),
        "{assessed}"
    );

    let no_keys_task: String = database.query_one(
        "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, scope, interval_minutes)
         VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA no signed sources', 'signed_exports', 'any', '192.0.2.26', 0)
         RETURNING id::text", &[&project, &account]).unwrap().get(0);
    let no_keys = crate::server_jobs::enqueue(
        &mut database,
        "task",
        &account,
        Some(&project),
        Some(&no_keys_task),
        None,
    )
    .unwrap()
    .unwrap();
    assert!(crate::server_jobs::process_next().unwrap());
    assert_eq!(
        database
            .query_one(
                "SELECT error FROM server_operations WHERE id = $1::text::uuid",
                &[&no_keys]
            )
            .unwrap()
            .get::<_, Option<String>>(0)
            .as_deref(),
        Some("В выбранной области нет настроенных источников с ключами проверки подписи.")
    );
    let snapshots_only_task: String = database.query_one(
        "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, scope, interval_minutes)
         VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA snapshots only', 'signed_exports', 'windows', '192.0.2.27', 0)
         RETURNING id::text", &[&project, &account]).unwrap().get(0);
    let snapshots_only = crate::server_jobs::enqueue(
        &mut database,
        "task",
        &account,
        Some(&project),
        Some(&snapshots_only_task),
        None,
    )
    .unwrap()
    .unwrap();
    assert!(crate::server_jobs::process_next().unwrap());
    assert_eq!(
        database
            .query_one(
                "SELECT error FROM server_operations WHERE id = $1::text::uuid",
                &[&snapshots_only]
            )
            .unwrap()
            .get::<_, Option<String>>(0)
            .as_deref(),
        Some("Для оценки снимков Windows выберите «Оценка подписанных выгрузок».")
    );

    let exports_task: String = database.query_one(
        "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, scope, interval_minutes, parallelism)
         VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA signed exports', 'signed_exports', 'windows', '192.0.2.25', 0, 4)
         RETURNING id::text", &[&project, &account]).unwrap().get(0);
    let exports = crate::server_jobs::enqueue(
        &mut database,
        "task",
        &account,
        Some(&project),
        Some(&exports_task),
        None,
    )
    .unwrap()
    .unwrap();
    assert!(crate::server_jobs::process_next().unwrap());
    let exports_row = database
        .query_one(
            "SELECT status, result, error FROM server_operations WHERE id = $1::text::uuid",
            &[&exports],
        )
        .unwrap();
    assert_eq!(
        exports_row.get::<_, String>(0),
        "completed",
        "{:?}",
        exports_row.get::<_, Option<String>>(2)
    );
    let exports_result = exports_row.get::<_, serde_json::Value>(1);
    assert_eq!(exports_result["received"], 1);
    assert_eq!(exports_result["outcomes"][0]["status"], 200);
    assert!(exports_result.get("stages").is_none());

    let mut partial_manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&sources).unwrap()).unwrap();
    partial_manifest["sources"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "id":"qa-broken", "project_id":project, "name":"Broken QA", "asset":"192.0.2.33",
            "format":"oval-results", "path":root.join("missing.xml"), "platform":"linux",
            "collector_keys":[{"name":"QA collector", "public_key":public_key}]
        }));
    std::fs::write(&sources, serde_json::to_vec(&partial_manifest).unwrap()).unwrap();
    let partial_task: String = database.query_one(
        "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, scope, interval_minutes, parallelism)
         VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA partial exports', 'signed_exports', 'any', '192.0.2.25-192.0.2.33', 0, 4)
         RETURNING id::text", &[&project, &account]).unwrap().get(0);
    let partial = crate::server_jobs::enqueue(
        &mut database,
        "task",
        &account,
        Some(&project),
        Some(&partial_task),
        None,
    )
    .unwrap()
    .unwrap();
    assert!(crate::server_jobs::process_next().unwrap());
    let partial_row = database
        .query_one(
            "SELECT status, result, error FROM server_operations WHERE id = $1::text::uuid",
            &[&partial],
        )
        .unwrap();
    assert_eq!(
        partial_row.get::<_, String>(0),
        "completed",
        "{:?}",
        partial_row.get::<_, Option<String>>(2)
    );
    let partial_result = partial_row.get::<_, serde_json::Value>(1);
    assert_eq!(partial_result["outcomes"].as_array().unwrap().len(), 2);
    assert_eq!(partial_result["received"], 1);
    assert!(
        partial_result["outcomes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|outcome| outcome["status"] == 503)
    );

    let folder_operation = crate::server_jobs::enqueue(
        &mut database,
        "snapshot-folder",
        &account,
        Some(&project),
        None,
        Some(serde_json::json!({"folder":"qa-folder", "source":serde_json::Value::Null})),
    )
    .unwrap()
    .unwrap();
    assert!(crate::server_jobs::process_next().unwrap());
    let folder_row = database
        .query_one(
            "SELECT status, result, error FROM server_operations WHERE id = $1::text::uuid",
            &[&folder_operation],
        )
        .unwrap();
    assert_eq!(
        folder_row.get::<_, String>(0),
        "completed",
        "{:?}",
        folder_row.get::<_, Option<String>>(2)
    );
    let folder_result = folder_row.get::<_, serde_json::Value>(1);
    assert_eq!(folder_result["stages"]["reports"], 1);
    assert_eq!(folder_result["outcomes"][0]["status"], 200);
    assert_eq!(database.query_one("SELECT count(*) FROM managed_inventory_snapshots WHERE operation_id = $1::text::uuid AND asset = '192.0.2.32'",
        &[&folder_operation]).unwrap().get::<_, i64>(0), 1);

    let before_reports = database
        .query_one(
            "SELECT count(*) FROM oval_reports WHERE project_id = $1::text::uuid",
            &[&project],
        )
        .unwrap()
        .get::<_, i64>(0);
    let (late_sources, _) = crate::node_sources::discover(&mut database, &project).unwrap();
    let late_sources: Vec<_> = late_sources
        .into_iter()
        .filter(|source| source.id == "qa-signed")
        .collect();
    let late = crate::reports::collect_operation(
        &mut database,
        &exports,
        &project,
        &account,
        &late_sources,
        4,
        true,
        None,
    );
    assert!(
        matches!(late, Err(crate::auth::AuthError::InvalidInput(message)) if message == "Этот запуск уже завершён.")
    );
    assert_eq!(
        database
            .query_one(
                "SELECT count(*) FROM oval_reports WHERE project_id = $1::text::uuid",
                &[&project]
            )
            .unwrap()
            .get::<_, i64>(0),
        before_reports
    );

    let mut agent_transaction = database.transaction().unwrap();
    let agent_task: String = agent_transaction.query_one(
        "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes, inventory_group)
         VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA agent catalogs', 'managed_inventory', 'windows', 0, 'registered-agents')
         RETURNING id::text", &[&project, &account]).unwrap().get(0);
    let agent_operation = crate::server_jobs::enqueue(
        &mut agent_transaction,
        "task",
        &account,
        Some(&project),
        Some(&agent_task),
        None,
    )
    .unwrap()
    .unwrap();
    agent_transaction.execute("UPDATE server_operations SET status = 'running', result = $2 WHERE id = $1::text::uuid",
        &[&agent_operation, &serde_json::json!({"managed_inventory":{"catalogs":{"cve":revision,"bdu":bdu_revision}}})]).unwrap();
    let agent: String = agent_transaction.query_one(
        "INSERT INTO endpoint_collectors(project_id, asset, hostname, platform, windows_version, credential_sha256, last_seen)
         VALUES ($1::text::uuid, '192.0.2.28', 'CONTROL-10', 'windows', '10', repeat('a', 64), now()) RETURNING id::text",
        &[&project]).unwrap().get(0);
    let mut agent_report = crate::windows_snapshots::parse(
        &windows_data,
        "192.0.2.28",
        Some("CONTROL-10"),
        None,
        None,
    )
    .unwrap();
    agent_report["agent_channel"] = serde_json::json!("tls");
    agent_report["audit"]["topology"] =
        serde_json::json!({"observations":[{"asset":"192.0.2.28","source":"rpc"}]});
    let agent_digest = crate::canonical::digest(&agent_report);
    let agent_stored = crate::snapshot_storage::seal(
        &agent_report,
        &project,
        &agent_operation,
        "192.0.2.28",
        &agent_digest,
    )
    .unwrap();
    agent_transaction.execute(
        "INSERT INTO endpoint_collection_requests(project_id, operation_id, collector_id, expires_at, status, snapshot, snapshot_sha256)
         VALUES ($1::text::uuid, $2::text::uuid, $3::text::uuid, now() + interval '1 hour', 'ready', $4, $5)",
        &[&project, &agent_operation, &agent, &agent_stored, &agent_digest]).unwrap();
    agent_transaction
        .execute(
            "UPDATE catalog_sources SET active_revision = NULL WHERE name IN ('cve', 'bdu')",
            &[],
        )
        .unwrap();
    assert_eq!(
        crate::managed_inventory::consume_ready_agents(&mut agent_transaction).unwrap(),
        1
    );
    let agent_snapshot = agent_transaction.query_one(
        "SELECT report, sha256 FROM managed_inventory_snapshots WHERE operation_id = $1::text::uuid AND transport = 'agent'",
        &[&agent_operation]).unwrap();
    let agent_assessed = crate::snapshot_storage::open(
        &agent_snapshot.get::<_, serde_json::Value>(0),
        &project,
        &agent_operation,
        "192.0.2.28",
        &agent_snapshot.get::<_, String>(1),
    )
    .unwrap();
    assert_eq!(
        agent_assessed["audit"]["catalog_status"], "evaluated",
        "{agent_assessed}"
    );
    assert_eq!(
        agent_assessed["audit"]["vulnerability_matches"][0]["id"], "CVE-2099-0003",
        "{agent_assessed}"
    );
    assert_eq!(
        agent_assessed["audit"]["topology"]["observations"][0]["asset"],
        "192.0.2.28"
    );
    agent_transaction.rollback().unwrap();

    tokio::runtime::Runtime::new().unwrap().block_on(async {
        use axum::{body::{Body, to_bytes}, extract::ConnectInfo, http::{Request, StatusCode, header}};
        use tower::ServiceExt;
        let app = crate::web_auth::routes();
        let address = ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 49152)));
        let boundary = "auditledger-integration-boundary";
        let mut upload = Vec::new();
        for (name, value) in [("csrf", session.csrf.as_str()), ("asset", "192.0.2.44"), ("platform", "linux")] {
            upload.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n").as_bytes());
        }
        upload.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"report\"; filename=\"node.xml\"\r\nContent-Type: application/xml\r\n\r\n").as_bytes());
        upload.extend_from_slice(first_xml);
        upload.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let request = || Request::builder().method("POST")
            .uri(format!("/projects/{project}/network/node-reports"))
            .header(header::COOKIE, format!("audit_session={}", login.token))
            .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
            .extension(address).body(Body::from(upload.clone())).unwrap();
        let response = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = response.headers()[header::LOCATION].to_str().unwrap().to_owned();
        assert!(location.contains("report_id="));
        let repeated = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(repeated.status(), StatusCode::SEE_OTHER);
        assert_eq!(repeated.headers()[header::LOCATION].to_str().unwrap(), location);
        let page = app.clone().oneshot(Request::builder().uri(&location)
            .header(header::COOKIE, format!("audit_session={}", login.token))
            .extension(address).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(page.status(), StatusCode::OK);
        let page = to_bytes(page.into_body(), usize::MAX).await.unwrap();
        assert!(String::from_utf8(page.to_vec()).unwrap().contains("OVAL Results для 192.0.2.44"));

        for format in ["xml", "html", "pdf"] {
            let response = app.clone().oneshot(Request::builder()
                .uri(format!("/projects/{project}/network/node-reports/{pulled}/export?format={format}"))
                .header(header::HOST, "localhost")
                .header(header::COOKIE, format!("audit_session={}", login.token))
                .extension(address).body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "export {format}");
            assert!(response.headers()[header::CONTENT_TYPE].to_str().unwrap().starts_with(match format {
                "xml" => "application/xml", "html" => "text/html", _ => "application/pdf"
            }));
            assert_eq!(response.headers()[header::CONTENT_DISPOSITION].to_str().unwrap(),
                format!("attachment; filename=\"auditledger-oval-{pulled}.{format}\""));
            let data = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            match format {
                "xml" => {
                    let xml = String::from_utf8(data.to_vec()).unwrap();
                    assert!(xml.contains("<auditledger_node_report"));
                    assert!(xml.contains("<asset>192.0.2.25</asset>"));
                    assert!(xml.contains("oval:fixture:def:1"));
                }
                "html" => {
                    let html = String::from_utf8(data.to_vec()).unwrap();
                    assert!(html.contains("Отчёт OVAL"));
                    assert!(html.contains("CVE-2099-0001"));
                    assert!(!html.contains("Инвентаризация пакетов"));
                    assert!(!html.contains("<link rel=\"stylesheet\""));
                }
                _ => assert!(data.starts_with(b"%PDF-")),
            }
        }
        // Синхронный клиент postgres запускает собственную среду выполнения и должен выйти из внешнего контекста async.
        tokio::task::block_in_place(|| {
            database.execute(
                "UPDATE oval_reports SET report = jsonb_set(report, '{packages}', $3::jsonb)
                 WHERE project_id = $1::text::uuid AND id = $2::text::uuid",
                &[&project, &pulled, &serde_json::json!([{
                    "name": "QA <package> & Co",
                    "version": "1.0\"><script>alert(1)</script>",
                    "architecture": "x86_64 & <qa>"
                }])],
            )
        })
        .unwrap();
        let with_packages = app.clone().oneshot(Request::builder()
            .uri(format!("/projects/{project}/network/node-reports/{pulled}/export?format=html"))
            .header(header::HOST, "localhost")
            .header(header::COOKIE, format!("audit_session={}", login.token))
            .extension(address).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(with_packages.status(), StatusCode::OK);
        let with_packages = String::from_utf8(
            to_bytes(with_packages.into_body(), usize::MAX).await.unwrap().to_vec()
        ).unwrap();
        assert!(with_packages.contains("Инвентаризация пакетов · 1"));
        assert!(with_packages.contains("QA &lt;package&gt; &amp; Co"));
        assert!(with_packages.contains("1.0&quot;&gt;"));
        assert!(with_packages.contains("&lt;script&gt;alert(1)"));
        assert!(with_packages.contains("x86_64 &amp; &lt;qa&gt;"));
        assert!(!with_packages.contains("QA <package> & Co"));
        assert!(!with_packages.contains("<script>alert(1)</script>"));
        assert!(!with_packages.contains("x86_64 & <qa>"));
        let invalid = app.clone().oneshot(Request::builder()
            .uri(format!("/projects/{project}/network/node-reports/{pulled}/export?format=csv"))
            .header(header::COOKIE, format!("audit_session={}", login.token))
            .extension(address).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(invalid.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let example = app.clone().oneshot(Request::builder()
            .uri(format!("/projects/{project}/network/applicability/example"))
            .header(header::COOKIE, format!("audit_session={}", login.token))
            .extension(address).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(example.status(), StatusCode::OK);
        assert_eq!(example.headers()[header::CONTENT_DISPOSITION].to_str().unwrap(),
            "attachment; filename=\"inventory-example.json\"");
        let example = serde_json::from_slice::<serde_json::Value>(&to_bytes(example.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(example["asset"], "Учебный узел");

        let mut inventory_upload = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\n{}\r\n", session.csrf).into_bytes();
        inventory_upload.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"report\"; filename=\"inventory.json\"\r\nContent-Type: application/json\r\n\r\n").as_bytes());
        inventory_upload.extend_from_slice(&uploaded_data);
        inventory_upload.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let imported_inventory = app.clone().oneshot(Request::builder().method("POST")
            .uri(format!("/projects/{project}/network/applicability"))
            .header(header::COOKIE, format!("audit_session={}", login.token))
            .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
            .extension(address).body(Body::from(inventory_upload)).unwrap()).await.unwrap();
        assert_eq!(imported_inventory.status(), StatusCode::SEE_OTHER);
        let inventory_location = imported_inventory.headers()[header::LOCATION].to_str().unwrap().to_owned();
        assert!(inventory_location.contains("/network/applicability?report_id="));
        let inventory_page = app.clone().oneshot(Request::builder().uri(&inventory_location)
            .header(header::COOKIE, format!("audit_session={}", login.token))
            .extension(address).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(inventory_page.status(), StatusCode::OK);
        let inventory_html = String::from_utf8(to_bytes(inventory_page.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap();
        assert!(inventory_html.contains("2001:db8::20"));
        assert!(inventory_html.contains("Применима по фактам"));

        let invalid_inventory = app.clone().oneshot(Request::builder().method("POST")
            .uri(format!("/projects/{project}/network/applicability"))
            .header(header::COOKIE, format!("audit_session={}", login.token))
            .header(header::CONTENT_TYPE, format!("multipart/form-data; boundary={boundary}"))
            .extension(address).body(Body::from(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\n{}\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"report\"; filename=\"bad.json\"\r\n\r\n{{\"checks\":[{{}}]}}\r\n--{boundary}--\r\n", session.csrf))).unwrap()).await.unwrap();
        assert_eq!(invalid_inventory.status(), StatusCode::UNPROCESSABLE_ENTITY);

        let targeted = app.oneshot(Request::builder().method("POST")
            .uri(format!("/projects/{project}/network/node-reports/{pulled}/targeted"))
            .header(header::COOKIE, format!("audit_session={}", login.token))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .extension(address).body(Body::from(format!(
                "csrf={}&group_id=missing&definition_id=oval%3Afixture%3Adef%3A2", session.csrf))).unwrap()).await.unwrap();
        assert_eq!(targeted.status(), StatusCode::UNPROCESSABLE_ENTITY);
    });

    unsafe {
        std::env::remove_var("AUDIT_NODE_SOURCES_FILE");
        std::env::remove_var("AUDIT_MANAGED_INVENTORY_FILE");
        std::env::remove_var("AUDIT_UPDATE_ROOT");
    }
    std::fs::remove_dir_all(root).unwrap();
}
