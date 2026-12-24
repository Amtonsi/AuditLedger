use auditledger_windows_agent::file_walk::{
    collect_pass_with_workers, WalkLimits, WalkOutcome, WalkRoot,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const STAMP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DIRECTORIES_PER_ROOT: usize = 128;
const FILES_PER_DIRECTORY: usize = 4;
const REPETITIONS: usize = 5;

fn create_mount(path: &Path, branch_offset: usize) {
    for branch in 0..16 {
        for leaf in 0..8 {
            let directory = path.join(format!(
                "branch{:02}/leaf{:02}",
                branch + branch_offset,
                leaf
            ));
            fs::create_dir_all(&directory).unwrap();
            let text = b"product.version=7.2\nproduct.build_number=7260\n".repeat(96);
            fs::write(directory.join("product.conf"), text).unwrap();
            fs::write(
                directory.join("unversioned.exe"),
                (0..4096)
                    .map(|index| (index % 251) as u8)
                    .collect::<Vec<_>>(),
            )
            .unwrap();
            fs::write(
                directory.join("notes.txt"),
                (0..8192)
                    .map(|index| (index % 239) as u8)
                    .collect::<Vec<_>>(),
            )
            .unwrap();
            fs::write(
                directory.join("payload.bin"),
                (0..2048)
                    .map(|index| (index % 241) as u8)
                    .collect::<Vec<_>>(),
            )
            .unwrap();
        }
    }
}

fn median(mut values: Vec<Duration>) -> Duration {
    values.sort();
    values[values.len() / 2]
}

fn measured_walk(roots: &[WalkRoot], workers: usize) -> (Duration, WalkOutcome) {
    let started = Instant::now();
    let outcome =
        collect_pass_with_workers(roots, STAMP, None, WalkLimits::seconds(60), workers).unwrap();
    (started.elapsed(), outcome)
}

#[test]
#[ignore = "synthetic benchmark only; never performs a live disk scan"]
fn parallel_walk_on_realistic_synthetic_directories() {
    let base = std::env::temp_dir().join(format!(
        "auditledger-synthetic-walk-benchmark-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let first_mount: PathBuf = base.join("mount-c");
    let second_mount: PathBuf = base.join("mount-d");
    create_mount(&first_mount, 0);
    create_mount(&second_mount, 16);
    let roots = vec![
        WalkRoot::new("C:\\", 0x1234abcd, first_mount),
        WalkRoot::new("D:\\", 0x2345bcde, second_mount),
    ];

    let (_, expected) = measured_walk(&roots, 1);
    assert_eq!(
        expected.files_seen,
        (2 * DIRECTORIES_PER_ROOT * FILES_PER_DIRECTORY) as u64
    );
    assert_eq!(expected.textfilecontent54.len(), 2 * DIRECTORIES_PER_ROOT);
    assert_eq!(
        expected.entry_tasks,
        (2 * (DIRECTORIES_PER_ROOT + 16 + DIRECTORIES_PER_ROOT * FILES_PER_DIRECTORY)) as u64
    );
    assert!(expected.next.is_none());

    let mut sequential = Vec::new();
    let mut parallel_two = Vec::new();
    let mut parallel_four = Vec::new();
    let mut entry_tasks = [0u64; 5];
    for repetition in 0..REPETITIONS {
        let order = match repetition % 3 {
            0 => [1, 2, 4],
            1 => [2, 4, 1],
            _ => [4, 1, 2],
        };
        for workers in order {
            let samples = match workers {
                1 => &mut sequential,
                2 => &mut parallel_two,
                4 => &mut parallel_four,
                _ => unreachable!(),
            };
            let (elapsed, outcome) = measured_walk(&roots, workers);
            assert_eq!(outcome.files_seen, expected.files_seen);
            assert_eq!(outcome.directories_seen, expected.directories_seen);
            assert_eq!(outcome.textfilecontent54, expected.textfilecontent54);
            assert_eq!(outcome.software, expected.software);
            assert_eq!(outcome.failures, expected.failures);
            assert_eq!(outcome.entry_tasks, expected.entry_tasks);
            assert!(outcome.max_in_flight <= workers);
            if workers == 4 {
                assert_eq!(outcome.max_in_flight, 4);
            }
            entry_tasks[workers] = outcome.entry_tasks;
            samples.push(elapsed);
        }
    }

    let sequential = median(sequential);
    let parallel_two = median(parallel_two);
    let parallel_four = median(parallel_four);
    println!(
        "SYNTHETIC_WALK_BENCHMARK {}",
        serde_json::json!({
            "roots": 2,
            "directories": expected.directories_seen,
            "files": expected.files_seen,
            "allowlisted_files": expected.textfilecontent54.len(),
            "repetitions": REPETITIONS,
            "entry_tasks": {
                "workers_1": entry_tasks[1],
                "workers_2": entry_tasks[2],
                "workers_4": entry_tasks[4],
            },
            "median_ms": {
                "workers_1": sequential.as_secs_f64() * 1000.0,
                "workers_2": parallel_two.as_secs_f64() * 1000.0,
                "workers_4": parallel_four.as_secs_f64() * 1000.0,
            },
            "speedup": {
                "workers_2": sequential.as_secs_f64() / parallel_two.as_secs_f64(),
                "workers_4": sequential.as_secs_f64() / parallel_four.as_secs_f64(),
            }
        })
    );
    let _ = fs::remove_dir_all(base);
}
