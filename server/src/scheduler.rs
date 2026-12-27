use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
    thread::{self, JoinHandle, sleep},
    time::Duration,
};

use crate::{
    auth::AuthError, db::connect_from_environment, execution::finish, managed_inventory, retention,
    server_jobs,
};

const MAX_ATTEMPTS: i32 = 3;

pub(crate) fn tick() -> Result<usize, AuthError> {
    let mut db = connect_from_environment()?;
    let mut transaction = db.transaction()?;
    let held: bool = transaction
        .query_one("SELECT pg_try_advisory_xact_lock(80477102) AS held", &[])?
        .get(0);
    if !held {
        transaction.commit()?;
        return Ok(0);
    }
    let rows = transaction.query(
        "SELECT r.id::text, r.status, t.attempt FROM runs r JOIN tasks t ON r.id = t.run_id
         WHERE t.lease_until <= now() ORDER BY t.lease_until
         LIMIT 100 FOR UPDATE OF r, t SKIP LOCKED",
        &[],
    )?;
    let recovered = rows.len();
    for row in rows {
        let id: &str = row.get(0);
        let status: &str = row.get(1);
        let attempt: i32 = row.get(2);
        let next = if status == "cancel_requested" {
            "cancelled"
        } else if attempt >= MAX_ATTEMPTS {
            "failed"
        } else {
            "queued"
        };
        finish(&mut transaction, id, Some(attempt), next, "expired", None)?;
    }
    transaction.execute("DELETE FROM sessions WHERE expires_at <= now()", &[])?;
    transaction.execute(
        "DELETE FROM login_limits WHERE window_start < now() - interval '1 hour'",
        &[],
    )?;
    managed_inventory::settle_agent_deadlines(&mut transaction)?;
    managed_inventory::drive_agent_only(&mut transaction)?;
    managed_inventory::consume_ready_agents(&mut transaction)?;
    transaction.commit()?;
    // Release the tick lock before starting a separate cleanup transaction.
    // Reuse the session instead of opening a second backend on every tick.
    retention::run_due(&mut db)?;
    Ok(recovered)
}

#[cfg(test)]
pub(crate) fn process_pending() -> Result<bool, AuthError> {
    let maintenance = server_jobs::process_next_maintenance()?;
    let project = server_jobs::process_next()?;
    Ok(maintenance || project)
}

fn project_retry_delay(busy: bool, retries: &mut usize) -> Duration {
    // Another session can still hold the claim lock after the last rollback.
    // Bound short polls even if another session holds the lock indefinitely.
    const BUSY_DELAYS_MS: [u64; 2] = [25, 100];
    if busy && *retries < BUSY_DELAYS_MS.len() {
        let delay = BUSY_DELAYS_MS[*retries];
        *retries += 1;
        return Duration::from_millis(delay);
    }
    *retries = 0;
    Duration::from_secs(2)
}

fn spawn_project_workers<F, S>(process_next: F, stop: S) -> Vec<JoinHandle<()>>
where
    F: Fn(&mut server_jobs::ProjectWorker) -> Result<bool, AuthError> + Send + Sync + 'static,
    S: Fn() -> bool + Send + Sync + 'static,
{
    let process_next = Arc::new(process_next);
    let stop = Arc::new(stop);
    (0..2)
        .map(|_| {
            let process_next = Arc::clone(&process_next);
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                let mut worker = server_jobs::ProjectWorker::with_stop(stop.clone());
                let mut busy_retries = 0;
                while !stop() {
                    let processed = catch_unwind(AssertUnwindSafe(|| process_next(&mut worker)));
                    if stop() {
                        break;
                    }
                    let busy = match processed {
                        Ok(Ok(true)) => {
                            busy_retries = 0;
                            continue;
                        }
                        Ok(Ok(false)) => worker.claim_busy(),
                        Ok(Err(_)) => {
                            eprintln!("Database operation failed");
                            false
                        }
                        Err(_) => {
                            eprintln!("Project worker operation panicked");
                            false
                        }
                    };
                    sleep(project_retry_delay(busy, &mut busy_retries));
                }
            })
        })
        .collect()
}

pub fn schedule() -> Result<(), String> {
    let _project_workers = spawn_project_workers(server_jobs::ProjectWorker::run_next, || false);
    loop {
        let ticked = tick();
        match ticked {
            Ok(0) => {}
            Ok(recovered) => println!("Recovered {recovered} expired leases"),
            Err(_) => eprintln!("Database operation failed"),
        }
        if ticked.is_ok() {
            match server_jobs::process_next_maintenance() {
                Ok(true) => continue,
                Ok(false) => {}
                Err(_) => eprintln!("Database operation failed"),
            }
        }
        sleep(Duration::from_secs(2));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn project_retry_is_bounded_and_idle_poll_resets_it() {
        use std::time::Duration;

        let mut retries = 0;
        let mut next = |busy| super::project_retry_delay(busy, &mut retries);
        let idle = Duration::from_secs(2);
        assert_eq!(next(false), idle);
        assert_eq!(next(true), Duration::from_millis(25));
        assert_eq!(next(true), Duration::from_millis(100));
        assert_eq!(next(true), idle);
        assert_eq!(next(true), Duration::from_millis(25));
        assert_eq!(next(false), idle);
        assert_eq!(next(true), Duration::from_millis(25));
    }

    #[test]
    fn project_workers_survive_one_process_next_panic() {
        use std::collections::HashSet;
        use std::sync::{
            Arc, Condvar, Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        };
        use std::thread;
        use std::time::Duration;

        let calls = Arc::new(AtomicUsize::new(0));
        let finished = Arc::new(AtomicBool::new(false));
        let successful_workers = Arc::new((Mutex::new(HashSet::new()), Condvar::new()));

        let workers = super::spawn_project_workers(
            {
                let calls = Arc::clone(&calls);
                let finished = Arc::clone(&finished);
                let successful_workers = Arc::clone(&successful_workers);
                move |_| {
                    if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        panic!("controlled process_next panic");
                    }

                    let (lock, wake) = &*successful_workers;
                    let mut entered = lock.lock().unwrap();
                    entered.insert(thread::current().id());
                    if entered.len() == 2 {
                        finished.store(true, Ordering::SeqCst);
                        wake.notify_all();
                    }
                    while entered.len() < 2 {
                        let (guard, timeout) = wake
                            .wait_timeout(entered, Duration::from_secs(5))
                            .unwrap();
                        entered = guard;
                        if timeout.timed_out() && entered.len() < 2 {
                            finished.store(true, Ordering::SeqCst);
                            break;
                        }
                    }
                    Ok(false)
                }
            },
            {
                let finished = Arc::clone(&finished);
                move || finished.load(Ordering::SeqCst)
            },
        );

        let outcomes: Vec<_> = workers.into_iter().map(|worker| worker.join()).collect();
        assert!(
            outcomes.into_iter().all(|result| result.is_ok()),
            "a project worker terminated after process_next panicked"
        );
        assert_eq!(successful_workers.0.lock().unwrap().len(), 2);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn project_workers_enter_two_operations_concurrently() {
        use std::sync::{
            Arc, Condvar, Mutex,
            atomic::{AtomicUsize, Ordering},
        };
        use std::time::Duration;

        let active = Arc::new(AtomicUsize::new(0));
        let maximum_active = Arc::new(AtomicUsize::new(0));
        let calls = Arc::new(AtomicUsize::new(0));
        let finished = Arc::new(AtomicUsize::new(0));
        let rendezvous = Arc::new((Mutex::new(false), Condvar::new()));

        let workers = super::spawn_project_workers(
            {
                let active = Arc::clone(&active);
                let maximum_active = Arc::clone(&maximum_active);
                let calls = Arc::clone(&calls);
                let finished = Arc::clone(&finished);
                let rendezvous = Arc::clone(&rendezvous);
                move |_| {
                    let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                    maximum_active.fetch_max(current, Ordering::SeqCst);
                    calls.fetch_add(1, Ordering::SeqCst);

                    let (lock, wake) = &*rendezvous;
                    let mut both_entered = lock.lock().unwrap();
                    if current == 2 {
                        *both_entered = true;
                        finished.store(1, Ordering::SeqCst);
                        wake.notify_all();
                    }
                    while !*both_entered {
                        let (guard, timeout) = wake
                            .wait_timeout(both_entered, Duration::from_secs(2))
                            .unwrap();
                        both_entered = guard;
                        if timeout.timed_out() && !*both_entered {
                            finished.store(1, Ordering::SeqCst);
                            break;
                        }
                    }
                    drop(both_entered);
                    active.fetch_sub(1, Ordering::SeqCst);
                    Ok(false)
                }
            },
            {
                let finished = Arc::clone(&finished);
                move || finished.load(Ordering::SeqCst) != 0
            },
        );
        for worker in workers {
            worker.join().unwrap();
        }

        assert_eq!(maximum_active.load(Ordering::SeqCst), 2);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn production_queue_cycle_processes_maintenance() {
        crate::db::migrate(false).unwrap();
        let mut database = crate::db::connect_from_environment().unwrap();
        database.execute("INSERT INTO users(username, password_hash, server_admin) VALUES ('qa_owner', 'unused', true) ON CONFLICT (username) DO UPDATE SET server_admin = true", &[]).unwrap();
        let operation: String = database
            .query_one(
                "INSERT INTO server_operations(kind, requested_by, payload)
             SELECT 'software', id, '{}'::jsonb FROM users WHERE username = 'qa_owner'
             RETURNING id::text",
                &[],
            )
            .unwrap()
            .get(0);

        assert!(super::process_pending().unwrap());

        let saved = database
            .query_one(
                "SELECT status, error FROM server_operations WHERE id = $1::text::uuid",
                &[&operation],
            )
            .unwrap();
        assert_eq!(saved.get::<_, String>(0), "failed");
        assert!(saved.get::<_, String>(1).contains("Выберите пакет"));
        database
            .execute(
                "DELETE FROM server_operations WHERE id = $1::text::uuid",
                &[&operation],
            )
            .unwrap();
    }
}
