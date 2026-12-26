//! Synthetic local fixtures. Run serially against the isolated test database.
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, Barrier},
    thread,
};

use postgres::Client;
use serde_json::{Value, json};

use super::{Completion, Operation, ProjectWorker, claim_project, enqueue, reserve_successor};
use crate::db::connect_from_environment;

fn connection() -> Client {
    connect_from_environment().unwrap()
}

struct Queue {
    db: Client,
    project: String,
    owner: String,
    tasks: Vec<String>,
}

impl Queue {
    fn new() -> Self {
        let mut db = connection();
        let ids = db
            .query_one(
                "SELECT p.id::text, u.id::text FROM projects p CROSS JOIN users u
             WHERE p.name = 'Контрольный проект' AND u.username = 'qa_owner'",
                &[],
            )
            .unwrap();
        Self {
            db,
            project: ids.get(0),
            owner: ids.get(1),
            tasks: Vec::new(),
        }
    }

    fn task(&mut self) -> String {
        let task = self.db.query_one(
            "INSERT INTO project_tasks(project_id, created_by, scheduled_by, name, mode, platform, interval_minutes)
             VALUES ($1::text::uuid, $2::text::uuid, $2::text::uuid, 'QA handoff ' || gen_random_uuid(),
                     'inventory', 'any', 0) RETURNING id::text",
            &[&self.project, &self.owner],
        ).unwrap().get::<_, String>(0);
        self.tasks.push(task.clone());
        task
    }

    fn add(&mut self, extra: Value) -> String {
        let task = self.task();
        let mut payload = json!({
            "mode": "inventory", "exclusive": false,
            "window_policy": {"timezone": "UTC", "allow": [], "deny": []}
        });
        payload
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        enqueue(
            &mut self.db,
            "task",
            &self.owner,
            Some(&self.project),
            Some(&task),
            Some(payload),
        )
        .unwrap()
        .unwrap()
    }

    fn status(&mut self, id: &str) -> String {
        self.db
            .query_one(
                "SELECT status FROM server_operations WHERE id = $1::text::uuid",
                &[&id],
            )
            .unwrap()
            .get(0)
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        // Only rows created by this fixture. Their operations cascade.
        self.db
            .execute(
                "DELETE FROM project_tasks WHERE id = ANY($1::text[]::uuid[])",
                &[&self.tasks],
            )
            .unwrap();
    }
}

fn completed(operation: &Operation) -> Completion<'_> {
    Completion {
        operation,
        status: "completed",
        result: Some(json!({"received": 1})),
        error: None,
    }
}

fn handoff(client: &mut Client, operation: &Operation) -> Option<Operation> {
    completed(operation)
        .handoff(client, operation.worker_slot.unwrap(), reserve_successor)
        .unwrap()
}

#[test]
#[ignore = "requires the isolated PostgreSQL test database"]
fn parallel_handoffs_do_not_overlap_the_two_idle_intervals() {
    let mut queue = Queue::new();
    for _ in 0..4 {
        queue.add(json!({}));
    }
    let (mut a, mut b) = (connection(), connection());
    let first = claim_project(&mut a).unwrap().unwrap();
    let second = claim_project(&mut b).unwrap().unwrap();
    let barrier = Barrier::new(2);
    let (third, fourth) = thread::scope(|scope| {
        let other = scope.spawn(|| {
            barrier.wait();
            handoff(&mut a, &first).unwrap()
        });
        barrier.wait();
        let next = handoff(&mut b, &second).unwrap();
        (other.join().unwrap(), next)
    });
    assert_ne!(third.id, fourth.id);
    assert_ne!(third.worker_slot, fourth.worker_slot);
    assert_eq!(third.worker_slot, first.worker_slot);
    assert_eq!(fourth.worker_slot, second.worker_slot);
    let covered: bool = queue.db.query_one(
        "SELECT a.finished_at <= c.started_at AND b.finished_at <= d.started_at
            AND LEAST(c.started_at, d.started_at) <= GREATEST(a.finished_at, b.finished_at)
         FROM server_operations a, server_operations b, server_operations c, server_operations d
         WHERE a.id=$1::text::uuid AND b.id=$2::text::uuid AND c.id=$3::text::uuid AND d.id=$4::text::uuid",
        &[&first.id, &second.id, &third.id, &fourth.id],
    ).unwrap().get(0);
    assert!(covered);
    assert!(matches!(
        super::try_claim_project(&mut connection()).unwrap(),
        super::ProjectClaim::Busy
    ));
    assert!(
        queue
            .db
            .query_one(
                "SELECT pg_try_advisory_xact_lock($1)",
                &[&super::PROJECT_CLAIM_LOCK]
            )
            .unwrap()
            .get::<_, bool>(0)
    );
    assert!(handoff(&mut a, &third).is_none());
    assert!(handoff(&mut b, &fourth).is_none());
}

#[test]
#[ignore = "requires the isolated PostgreSQL test database"]
fn successor_sql_error_or_panic_keeps_the_finished_result_and_rolls_back_the_reservation() {
    for panic_after_claim in [false, true] {
        let mut queue = Queue::new();
        let first = queue.add(json!({}));
        let mut worker = connection();
        let job = claim_project(&mut worker).unwrap().unwrap();
        assert_eq!(job.id, first);
        let next = queue.add(json!({}));
        let mut observed = false;
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            completed(&job).handoff(&mut worker, job.worker_slot.unwrap(), |tx, slot| {
                let reserved = reserve_successor(tx, slot)?.unwrap();
                assert_eq!(reserved.id, next);
                // A separate session still sees the entire old state.
                assert_eq!(queue.status(&first), "running");
                assert_eq!(queue.status(&next), "queued");
                observed = true;
                if panic_after_claim {
                    panic!("injected successor panic");
                }
                tx.batch_execute("SELECT 1 / 0")?;
                Ok(Some(reserved))
            })
        }));
        assert!(observed);
        if panic_after_claim {
            assert!(outcome.is_err());
        } else {
            assert!(outcome.unwrap().unwrap().is_none());
        }
        let intact: bool = queue.db.query_one(
            "SELECT a.status='completed' AND a.finished_at IS NOT NULL AND a.worker_slot IS NULL
                AND a.result=$3 AND b.status='queued' AND b.started_at IS NULL AND b.worker_slot IS NULL
             FROM server_operations a, server_operations b WHERE a.id=$1::text::uuid AND b.id=$2::text::uuid",
            &[&first, &next, &json!({"received": 1})],
        ).unwrap().get(0);
        assert!(intact);
    }
}

#[test]
#[ignore = "requires the isolated PostgreSQL test database"]
fn handoff_rechecks_dependencies_windows_and_locked_rows() {
    let mut queue = Queue::new();
    queue.add(json!({}));
    let mut worker = connection();
    let job = claim_project(&mut worker).unwrap().unwrap();
    let closed = queue.add(json!({
        "exclusive": true,
        "window_policy": {"timezone":"UTC", "allow":[], "deny":[[0,10080]]}
    }));
    let pending_id = queue.tasks.last().unwrap().clone();
    let delayed = queue.add(json!({"after_task_id": pending_id}));
    let locked = queue.add(json!({}));
    let ready = queue.add(json!({"after_task_id": job.task_id}));
    let later = queue.add(json!({}));
    let mut blocker = connection();
    let mut guard = blocker.transaction().unwrap();
    guard
        .query_one(
            "SELECT FROM server_operations WHERE id=$1::text::uuid FOR UPDATE",
            &[&locked],
        )
        .unwrap();
    let next = handoff(&mut worker, &job).unwrap();
    assert_eq!(next.id, ready);
    for id in [&locked, &closed, &delayed, &later] {
        assert_eq!(queue.status(id), "queued");
    }
    guard.rollback().unwrap();
    let released = handoff(&mut worker, &next).unwrap();
    assert_eq!(released.id, locked);
    let last = handoff(&mut worker, &released).unwrap();
    assert_eq!(last.id, later);
    assert!(handoff(&mut worker, &last).is_none());
}

#[test]
#[ignore = "requires the isolated PostgreSQL test database"]
fn waiting_exclusive_allows_a_bypass_then_drains_without_starvation() {
    let mut queue = Queue::new();
    queue.add(json!({}));
    let (mut a, mut b) = (connection(), connection());
    let first = claim_project(&mut a).unwrap().unwrap();
    let exclusive = queue.add(json!({"exclusive": true}));
    let bypass = queue.add(json!({}));
    let second = claim_project(&mut b).unwrap().unwrap();
    assert_eq!(second.id, bypass);
    let later = queue.add(json!({}));
    assert!(handoff(&mut a, &first).is_none());
    a.batch_execute("DISCARD ALL").unwrap();
    assert!(claim_project(&mut a).unwrap().is_none());
    a.batch_execute("DISCARD ALL").unwrap();
    let alone = handoff(&mut b, &second).unwrap();
    assert_eq!(alone.id, exclusive);
    assert!(claim_project(&mut a).unwrap().is_none());
    assert_eq!(queue.status(&later), "queued");
    assert_eq!(handoff(&mut b, &alone).unwrap().id, later);
}

#[test]
#[ignore = "requires the isolated PostgreSQL test database"]
fn handoff_yields_to_due_tasks_and_cancelled_predecessor_cannot_claim() {
    let mut queue = Queue::new();
    queue.add(json!({}));
    let mut worker = connection();
    let first = claim_project(&mut worker).unwrap().unwrap();
    let pending = queue.add(json!({}));
    let due = queue.task();
    queue
        .db
        .execute(
            "UPDATE project_tasks SET next_at = clock_timestamp() WHERE id=$1::text::uuid",
            &[&due],
        )
        .unwrap();
    assert!(handoff(&mut worker, &first).is_none());
    worker.batch_execute("DISCARD ALL").unwrap();
    let second = claim_project(&mut worker).unwrap().unwrap();
    assert_eq!(second.id, pending);
    let scheduled: String = queue.db.query_one(
        "SELECT id::text FROM server_operations WHERE task_id=$1::text::uuid AND status='queued'", &[&due],
    ).unwrap().get(0);
    queue.db.execute(
        "UPDATE server_operations SET status='cancelled', worker_slot=NULL, finished_at=clock_timestamp()
         WHERE id=$1::text::uuid", &[&second.id],
    ).unwrap();
    assert!(handoff(&mut worker, &second).is_none());
    assert_eq!(queue.status(&pending), "cancelled");
    assert_eq!(queue.status(&scheduled), "queued");
}

#[test]
#[ignore = "requires the isolated PostgreSQL test database"]
fn blocked_claim_lock_does_not_prevent_completion_or_reserve_a_successor() {
    let mut queue = Queue::new();
    let first = queue.add(json!({}));
    let mut worker = connection();
    let job = claim_project(&mut worker).unwrap().unwrap();
    let next = queue.add(json!({}));
    let mut blocker = connection();
    let mut guard = blocker.transaction().unwrap();
    guard
        .query_one(
            "SELECT pg_advisory_xact_lock($1)",
            &[&super::PROJECT_CLAIM_LOCK],
        )
        .unwrap();
    assert!(handoff(&mut worker, &job).is_none());
    assert_eq!(queue.status(&first), "completed");
    assert_eq!(queue.status(&next), "queued");
    guard.rollback().unwrap();
}

#[test]
#[ignore = "requires the isolated PostgreSQL test database"]
fn worker_stops_between_jobs_and_releases_the_session_after_draining() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mut queue = Queue::new();
    let first = queue.add(json!({}));
    let second = queue.add(json!({}));
    let third = queue.add(json!({}));
    let polls = AtomicUsize::new(0);
    let mut worker =
        ProjectWorker::with_stop(Arc::new(move || polls.fetch_add(1, Ordering::SeqCst) > 0));
    assert!(worker.run_next().unwrap());
    assert_eq!(queue.status(&first), "completed");
    assert_eq!(queue.status(&second), "queued");
    assert_eq!(queue.status(&third), "queued");
    assert!(!worker.run_next().unwrap());
    let mut other = ProjectWorker::default();
    assert!(other.run_next().unwrap());
    for id in [&second, &third] {
        assert_eq!(queue.status(id), "completed");
    }
    for finished in [&mut worker, &mut other] {
        let locks: i64 = finished
            .connection
            .as_mut()
            .unwrap()
            .query_one(
                "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND pid=pg_backend_pid()",
                &[],
            )
            .unwrap()
            .get(0);
        assert_eq!(locks, 0);
    }
}

#[test]
#[ignore = "requires the isolated PostgreSQL test database"]
fn handoff_yields_to_waiters_on_the_gate_or_slot() {
    use std::time::{Duration, Instant};

    for gate in [true, false] {
        let mut queue = Queue::new();
        let first = queue.add(json!({}));
        let mut worker = connection();
        let job = claim_project(&mut worker).unwrap().unwrap();
        let pending = queue.add(json!({}));
        let mut waiter = connection();
        let pid: i32 = waiter
            .query_one("SELECT pg_backend_pid()", &[])
            .unwrap()
            .get(0);
        let slot = i32::from(job.worker_slot.unwrap());
        let requested = thread::spawn(move || {
            if gate {
                waiter
                    .query_one(
                        "SELECT pg_advisory_xact_lock($1)",
                        &[&super::PROJECT_QUEUE_LOCK],
                    )
                    .unwrap();
            } else {
                waiter
                    .query_one(
                        "SELECT pg_advisory_xact_lock($1, $2)",
                        &[&super::WORKER_SLOT_NAMESPACE, &slot],
                    )
                    .unwrap();
            }
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        while !queue.db.query_one(
            "SELECT EXISTS (SELECT FROM pg_locks WHERE pid=$1 AND locktype='advisory' AND NOT granted)",
            &[&pid],
        ).unwrap().get::<_, bool>(0) {
            assert!(Instant::now() < deadline, "advisory waiter absent");
            thread::sleep(Duration::from_millis(5));
        }
        assert!(handoff(&mut worker, &job).is_none());
        worker.batch_execute("DISCARD ALL").unwrap();
        requested.join().unwrap();
        assert_eq!(queue.status(&first), "completed");
        assert_eq!(queue.status(&pending), "queued");
    }
}

#[test]
#[ignore = "requires the isolated PostgreSQL test database"]
fn lost_session_after_handoff_recovers_only_the_interrupted_successor() {
    let mut queue = Queue::new();
    let first = queue.add(json!({}));
    let mut a = connection();
    let job = claim_project(&mut a).unwrap().unwrap();
    let reserved = queue.add(json!({}));
    assert_eq!(handoff(&mut a, &job).unwrap().id, reserved);
    // Synchronously release the locks as a lost session would.
    a.batch_execute("DISCARD ALL").unwrap();
    let last = queue.add(json!({}));
    let mut b = connection();
    assert_eq!(claim_project(&mut b).unwrap().unwrap().id, last);
    assert_eq!(queue.status(&first), "completed");
    assert_eq!(queue.status(&reserved), "failed");
    assert_eq!(queue.status(&last), "running");
}

#[test]
#[ignore = "requires the isolated PostgreSQL test database"]
fn driver_statements_survive_clean_handoffs_and_dirty_sessions_reset_before_reuse() {
    let mut queue = Queue::new();
    queue.add(json!({}));
    let mut worker = connection();
    let first = claim_project(&mut worker).unwrap().unwrap();
    let mut next = queue.add(json!({}));
    let prepared = worker.prepare("SELECT $1::integer + 1").unwrap();
    let before = worker
        .query_one("SELECT current_setting('lock_timeout')", &[])
        .unwrap()
        .get::<_, String>(0);
    let mut current = handoff(&mut worker, &first).unwrap();
    assert_eq!(current.id, next);
    assert_eq!(
        worker
            .query_one(&prepared, &[&41_i32])
            .unwrap()
            .get::<_, i32>(0),
        42
    );
    drop(prepared);
    assert_eq!(
        worker
            .query_one("SELECT current_setting('lock_timeout')", &[])
            .unwrap()
            .get::<_, String>(0),
        before
    );

    for change in [
        "SET application_name = 'qa_dirty_session'",
        "SET search_path = pg_catalog, public",
        "CREATE TEMP TABLE qa_session_marker (id integer)",
        "PREPARE qa_session_marker AS SELECT 1",
        "LISTEN qa_session_marker",
        "SELECT pg_advisory_lock(80477999)",
    ] {
        assert!(super::can_handoff(&mut worker).unwrap(), "{change}");
        worker.batch_execute(change).unwrap();
        next = queue.add(json!({}));
        assert!(!super::can_handoff(&mut worker).unwrap(), "{change}");
        assert!(handoff(&mut worker, &current).is_none(), "{change}");
        assert_eq!(queue.status(&current.id), "completed");
        assert_eq!(queue.status(&next), "queued");
        worker.batch_execute("DISCARD ALL").unwrap();
        let stmt = worker.prepare("SELECT $1::integer").unwrap();
        assert_eq!(
            worker
                .query_one(&stmt, &[&42_i32])
                .unwrap()
                .get::<_, i32>(0),
            42
        );
        current = claim_project(&mut worker).unwrap().unwrap();
        assert_eq!(current.id, next);
    }
    assert!(super::can_handoff(&mut worker).unwrap());
    assert!(handoff(&mut worker, &current).is_none());
}

#[test]
#[ignore = "requires the isolated PostgreSQL test database"]
fn ineligible_exclusives_do_not_drain_until_the_child_is_ready() {
    let mut queue = Queue::new();
    queue.add(json!({}));
    let (mut a, mut b) = (connection(), connection());
    let parent = claim_project(&mut a).unwrap().unwrap();
    let closed = queue.add(json!({
        "exclusive": true,
        "window_policy": {"timezone":"UTC", "allow":[], "deny":[[0,10080]]}
    }));
    let child = queue.add(json!({"exclusive":true, "after_task_id":parent.task_id}));
    queue.add(json!({}));
    let mut active = claim_project(&mut b).unwrap().unwrap();
    // The child has to wait for a successful parent, and the closed window
    // must never prevent subsequent ordinary work reaching either slot.
    for _ in 0..3 {
        let next = queue.add(json!({}));
        active = handoff(&mut b, &active).unwrap();
        assert_eq!(active.id, next);
    }
    let ordinary = queue.add(json!({}));
    let failed = Completion {
        operation: &parent,
        status: "failed",
        result: None,
        error: Some("synthetic".to_owned()),
    };
    let replacement = failed
        .handoff(&mut a, parent.worker_slot.unwrap(), reserve_successor)
        .unwrap()
        .unwrap();
    assert_eq!(replacement.id, ordinary);
    assert_eq!(queue.status(&child), "queued");
    let retry = enqueue(
        &mut queue.db,
        "task",
        &queue.owner,
        Some(&queue.project),
        parent.task_id.as_deref(),
        None,
    )
    .unwrap()
    .unwrap();
    let later = queue.add(json!({}));
    let retry_job = handoff(&mut a, &replacement).unwrap();
    assert_eq!(retry_job.id, retry);
    assert!(handoff(&mut a, &retry_job).is_none());
    a.batch_execute("DISCARD ALL").unwrap();
    let exclusive = handoff(&mut b, &active).unwrap();
    assert_eq!(exclusive.id, child);
    assert_eq!(queue.status(&later), "queued");
    assert_eq!(handoff(&mut b, &exclusive).unwrap().id, later);
    assert_eq!(queue.status(&closed), "queued");
}
