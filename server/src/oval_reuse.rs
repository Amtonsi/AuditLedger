use crate::{auth::AuthError, canonical};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Mutex, OnceLock},
};

const DEFAULT_MAX_ENTRIES: usize = 64;
const DEFAULT_MAX_BYTES: usize = 16 * 1024 * 1024;

fn invalid(message: &str) -> AuthError {
    AuthError::InvalidInput(message.into())
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct CacheKey {
    pub(crate) operation_scope: String,
    pub(crate) rule_digest: String,
    pub(crate) file_digest: String,
    asset: String,
    platform: String,
    os_build: String,
}

impl CacheKey {
    pub(crate) fn new(
        operation_scope: &str,
        rule_digest: &str,
        report: &Value,
    ) -> Result<Self, AuthError> {
        let operation_scope = operation_scope.trim();
        if operation_scope.is_empty() || operation_scope.len() > 1024 || !valid_digest(rule_digest)
        {
            return Err(invalid("Invalid assessment cache scope or rule digest."));
        }
        let platform = report
            .get("platform")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| invalid("Missing assessment platform."))?
            .to_owned();
        let release = report
            .get("release")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| invalid("Missing assessment OS release."))?;
        let build = report
            .get("build")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| invalid("Missing assessment OS build."))?;
        let revision = report
            .get("revision")
            .map(|value| match value {
                Value::String(value) => Some(value.clone()),
                Value::Number(value) => Some(value.to_string()),
                _ => None,
            })
            .flatten()
            .unwrap_or_default();
        let mut stable = report.clone();
        if let Some(object) = stable.as_object_mut() {
            // Транспорт, время сбора, состояние продолжения и результаты предыдущей оценки
            // не являются входными данными OVAL. Всё остальное, включая все файловые доказательства, остаётся в хеше.
            for field in [
                "facts_captured_at",
                "facts_time_source",
                "registry_facts_at",
                "agent_channel",
                "agent_deadline",
                "collection",
                "fact_reuse",
                "file_walk",
                "windows_oval",
                "linux_oval",
                "linux_cpe",
                "warnings",
            ] {
                object.remove(field);
            }
        }
        Ok(Self {
            operation_scope: operation_scope.to_owned(),
            rule_digest: rule_digest.to_owned(),
            file_digest: canonical::digest(&stable),
            asset: String::new(),
            platform,
            os_build: format!("{release}/{build}/{revision}"),
        })
    }

    pub(crate) fn for_asset(
        operation_scope: &str,
        asset: &str,
        rule_digest: &str,
        report: &Value,
    ) -> Result<Self, AuthError> {
        let asset = asset.trim();
        if asset.is_empty() || asset.len() > 256 {
            return Err(invalid("Invalid assessment asset."));
        }
        let mut key = Self::new(operation_scope, rule_digest, report)?;
        key.asset = asset.to_owned();
        Ok(key)
    }

    fn bytes(&self) -> usize {
        self.operation_scope.len()
            + self.rule_digest.len()
            + self.file_digest.len()
            + self.asset.len()
            + self.platform.len()
            + self.os_build.len()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct CachedAssessment {
    pub(crate) report: Value,
    pub(crate) complete: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SnapshotReference {
    pub(crate) snapshot_id: String,
    pub(crate) sha256: String,
}

#[derive(Clone, Debug)]
pub(crate) struct CacheHit {
    pub(crate) assessment: CachedAssessment,
    pub(crate) source: Option<SnapshotReference>,
}

impl std::ops::Deref for CacheHit {
    type Target = CachedAssessment;

    fn deref(&self) -> &Self::Target {
        &self.assessment
    }
}

#[derive(Clone, Debug)]
struct Entry {
    assessment: CachedAssessment,
    source: Option<SnapshotReference>,
    bytes: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct CacheStats {
    pub(crate) hits: u64,
    pub(crate) misses: u64,
}

pub(crate) struct AssessmentCache {
    max_entries: usize,
    max_bytes: usize,
    bytes: usize,
    entries: HashMap<CacheKey, Entry>,
    lru: VecDeque<CacheKey>,
    stats: CacheStats,
}

impl AssessmentCache {
    pub(crate) fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            max_entries,
            max_bytes,
            bytes: 0,
            entries: HashMap::new(),
            lru: VecDeque::new(),
            stats: CacheStats::default(),
        }
    }

    fn remove(&mut self, key: &CacheKey) {
        if let Some(entry) = self.entries.remove(key) {
            self.bytes = self.bytes.saturating_sub(entry.bytes);
        }
        self.lru.retain(|candidate| candidate != key);
    }

    fn evict(&mut self) {
        while self.entries.len() > self.max_entries || self.bytes > self.max_bytes {
            let Some(oldest) = self.lru.pop_front() else {
                break;
            };
            if let Some(entry) = self.entries.remove(&oldest) {
                self.bytes = self.bytes.saturating_sub(entry.bytes);
            }
        }
    }

    pub(crate) fn get(&mut self, key: &CacheKey) -> Option<CacheHit> {
        let Some(entry) = self.entries.get(key).cloned() else {
            self.stats.misses = self.stats.misses.saturating_add(1);
            return None;
        };
        self.stats.hits = self.stats.hits.saturating_add(1);
        self.lru.retain(|candidate| candidate != key);
        self.lru.push_back(key.clone());
        Some(CacheHit {
            assessment: entry.assessment,
            source: entry.source,
        })
    }

    pub(crate) fn insert(
        &mut self,
        key: CacheKey,
        assessment: CachedAssessment,
        source: Option<SnapshotReference>,
    ) {
        self.remove(&key);
        let bytes = key.bytes()
            + serde_json::to_vec(&assessment.report).map_or(0, |value| value.len())
            + source
                .as_ref()
                .map_or(0, |source| source.snapshot_id.len() + source.sha256.len())
            + 128;
        if bytes > self.max_bytes || self.max_entries == 0 {
            return;
        }
        self.bytes = self.bytes.saturating_add(bytes);
        self.entries.insert(
            key.clone(),
            Entry {
                assessment,
                source,
                bytes,
            },
        );
        self.lru.push_back(key);
        self.evict();
    }

    pub(crate) fn set_source(&mut self, key: &CacheKey, source: SnapshotReference) {
        let mut changed = false;
        if let Some(entry) = self.entries.get_mut(key) {
            let old = entry
                .source
                .as_ref()
                .map_or(0, |source| source.snapshot_id.len() + source.sha256.len());
            let new = source.snapshot_id.len() + source.sha256.len();
            entry.source = Some(source);
            entry.bytes = entry.bytes.saturating_sub(old).saturating_add(new);
            self.bytes = self.bytes.saturating_sub(old).saturating_add(new);
            changed = true;
        }
        if changed {
            self.evict();
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    #[cfg(test)]
    pub(crate) fn stats(&self) -> CacheStats {
        self.stats
    }
}

fn global() -> &'static Mutex<AssessmentCache> {
    static CACHE: OnceLock<Mutex<AssessmentCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(AssessmentCache::new(DEFAULT_MAX_ENTRIES, DEFAULT_MAX_BYTES)))
}

pub(crate) fn operation_scope(payload: &Value, operation: &str) -> String {
    canonical::digest(&json!({
        "mode": payload.get("mode"),
        "scope": payload.get("scope").and_then(Value::as_str).unwrap_or(operation),
        "platform": payload.get("platform"),
        "inventory_group": payload.get("inventory_group"),
        "inventory_group_sha256": payload.get("inventory_group_sha256"),
    }))
}

pub(crate) fn rule_digest(root: &std::path::Path) -> Option<String> {
    let active = crate::oval_fstec::active(root)?;
    let parts = active.get("parts")?.as_array()?;
    if parts.is_empty()
        || parts.iter().any(|part| {
            part.get("profile")
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
                || part
                    .get("sha256")
                    .and_then(Value::as_str)
                    .is_none_or(|value| !valid_digest(value))
        })
    {
        return None;
    }
    Some(canonical::digest(&Value::Array(parts.clone())))
}

pub(crate) fn assess_active(
    report: &Value,
    root: &std::path::Path,
    scope: &str,
    asset: &str,
) -> Result<Option<crate::oval_windows_facts::ActiveAssessment>, AuthError> {
    let Some(rules) = rule_digest(root) else {
        return crate::oval_windows_facts::assess_active(report, root);
    };
    let key = CacheKey::for_asset(scope, asset, &rules, report)?;
    if let Some(hit) = global().lock().ok().and_then(|mut cache| cache.get(&key)) {
        let mut assessment = hit.assessment.report;
        assessment["evaluation"]["facts_at"] =
            json!(crate::oval_windows_facts::collection_timestamp(report));
        if let Some(source) = hit.source {
            assessment["evaluation"]["reused_from_snapshot"] = json!({
                "snapshot_id": source.snapshot_id,
                "sha256": source.sha256,
            });
        }
        return Ok(Some(crate::oval_windows_facts::ActiveAssessment {
            report: assessment,
            complete: hit.assessment.complete,
        }));
    }
    let Some(assessment) = crate::oval_windows_facts::assess_active(report, root)? else {
        return Ok(None);
    };
    let cached = CachedAssessment {
        report: assessment.report.clone(),
        complete: assessment.complete,
    };
    if let Ok(mut cache) = global().lock() {
        cache.insert(key, cached, None);
    }
    Ok(Some(assessment))
}

pub(crate) fn remember_source(
    report: &Value,
    root: &std::path::Path,
    scope: &str,
    asset: &str,
    source: SnapshotReference,
) {
    let Some(rules) = rule_digest(root) else {
        return;
    };
    let Ok(key) = CacheKey::for_asset(scope, asset, &rules, report) else {
        return;
    };
    if let Ok(mut cache) = global().lock() {
        cache.set_source(&key, source);
    }
}

// Тесты ограниченного по размеру кеша оценки дайджестов правил и файлов.

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    fn report() -> Value {
        json!({
            "platform": "windows",
            "release": "10.0.19045",
            "build": "19045",
            "revision": 4000,
            "host": "NODE",
            "facts_captured_at": "2026-12-01T00:00:00Z",
            "agent_channel": "https",
            "warnings": [],
            "audit": {"sections": {"system_files": {"status": "collected", "value": {"files": [{
                "path": r"C:\Apps\a.exe", "size": 42, "modified": "2026-12-01T00:00:00Z",
                "sha256": "a".repeat(64), "version": "1.2.3.4"
            }]}}}},
            "file_walk": {"scope": "operation-id", "cursor": null}
        })
    }

    fn assessment(marker: &str) -> super::CachedAssessment {
        super::CachedAssessment {
            report: json!({"results": [{"id": "oval:fixture:def:1", "result": marker}], "evidence": [{"path": r"C:\Apps\a.exe"}]}),
            complete: true,
        }
    }

    #[test]
    fn unchanged_rule_and_file_digest_reuses_complete_assessment() {
        let mut cache = super::AssessmentCache::new(4, 64 * 1024);
        let report = report();
        let key = super::CacheKey::new("scope-a", &"1".repeat(64), &report).unwrap();
        assert!(cache.get(&key).is_none());
        cache.insert(key.clone(), assessment("true"), None);
        let mut later = report.clone();
        later["facts_captured_at"] = json!("2026-12-02T00:00:00Z");
        later["agent_channel"] = json!("tls");
        later["file_walk"]["cursor"] = json!({"next": "continuation"});
        let later_key = super::CacheKey::new("scope-a", &"1".repeat(64), &later).unwrap();
        assert_eq!(key, later_key);
        let cached = cache.get(&later_key).unwrap();
        assert_eq!(cached.report["results"][0]["result"], "true");
        assert_eq!(cached.report["evidence"].as_array().unwrap().len(), 1);
        assert_eq!(cache.stats().hits, 1);
        assert_eq!(cache.stats().misses, 1);
    }

    #[test]
    fn changed_file_content_or_rule_digest_invalidates_entry() {
        let mut cache = super::AssessmentCache::new(4, 64 * 1024);
        let report = report();
        let key = super::CacheKey::new("scope-a", &"1".repeat(64), &report).unwrap();
        cache.insert(key, assessment("true"), None);

        let mut changed = report.clone();
        changed["audit"]["sections"]["system_files"]["value"]["files"][0]["sha256"] =
            json!("b".repeat(64));
        let changed_key = super::CacheKey::new("scope-a", &"1".repeat(64), &changed).unwrap();
        assert!(cache.get(&changed_key).is_none());
        let rule_key = super::CacheKey::new("scope-a", &"2".repeat(64), &report).unwrap();
        assert!(cache.get(&rule_key).is_none());
    }

    #[test]
    fn operation_scope_platform_and_os_build_have_separate_entries() {
        let mut cache = super::AssessmentCache::new(8, 128 * 1024);
        let report = report();
        let key = super::CacheKey::new("scope-a", &"1".repeat(64), &report).unwrap();
        cache.insert(key, assessment("true"), None);
        assert!(
            cache
                .get(&super::CacheKey::new("scope-b", &"1".repeat(64), &report).unwrap())
                .is_none()
        );

        let mut other_build = report.clone();
        other_build["build"] = json!("22631");
        assert!(
            cache
                .get(&super::CacheKey::new("scope-a", &"1".repeat(64), &other_build).unwrap())
                .is_none()
        );
        let mut other_revision = report.clone();
        other_revision["revision"] = json!(4001);
        assert!(
            cache
                .get(&super::CacheKey::new("scope-a", &"1".repeat(64), &other_revision).unwrap())
                .is_none()
        );
        let mut other_platform = report;
        other_platform["platform"] = json!("linux");
        assert!(
            cache
                .get(&super::CacheKey::new("scope-a", &"1".repeat(64), &other_platform).unwrap())
                .is_none()
        );
    }

    #[test]
    fn digest_is_deterministic_and_rejects_invalid_rule_digests() {
        let report = report();
        let first = super::CacheKey::new("scope-a", &"1".repeat(64), &report).unwrap();
        let second = super::CacheKey::new("scope-a", &"1".repeat(64), &report).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.file_digest.len(), 64);
        assert!(super::CacheKey::new("scope-a", "not-a-digest", &report).is_err());
        assert!(super::CacheKey::new("", &"1".repeat(64), &report).is_err());
    }

    #[test]
    fn cache_enforces_entry_and_byte_bounds_with_lru_eviction() {
        let mut cache = super::AssessmentCache::new(2, 1024);
        let report = report();
        let first = super::CacheKey::new("scope-a", &"1".repeat(64), &report).unwrap();
        let second = super::CacheKey::new("scope-b", &"1".repeat(64), &report).unwrap();
        let third = super::CacheKey::new("scope-c", &"1".repeat(64), &report).unwrap();
        cache.insert(first.clone(), assessment("one"), None);
        cache.insert(second.clone(), assessment("two"), None);
        assert!(cache.get(&first).is_some());
        cache.insert(third.clone(), assessment("three"), None);
        assert!(
            cache.get(&second).is_none(),
            "least recently used entry must be evicted"
        );
        assert_eq!(cache.len(), 2);
        assert!(cache.bytes() <= 1024);

        let mut tiny = super::AssessmentCache::new(2, 1);
        tiny.insert(first, assessment("too large"), None);
        assert_eq!(tiny.len(), 0);
        assert_eq!(tiny.bytes(), 0);
    }

    #[test]
    fn cached_assessment_preserves_collection_time_independently_of_evaluation() {
        let root = tempfile::tempdir().unwrap();
        crate::oval_windows_facts::fixture::install(root.path());
        let mut report = crate::oval_windows_facts::fixture::snapshot();
        report["platform"] = json!("windows");
        report["facts_captured_at"] = json!("2025-03-11T00:01:02+03:00");
        let scope = format!("time-provenance-{}", std::process::id());
        let assess = |input: &serde_json::Value| {
            super::assess_active(input, root.path(), &scope, "192.0.2.18")
                .unwrap().unwrap().report["evaluation"].clone()
        };
        let initial = assess(&report);
        assert_eq!(initial["facts_at"], report["facts_captured_at"]);
        assert!(initial["evaluated_at"].is_string());
        assert_ne!(initial["evaluated_at"], initial["facts_at"]);
        super::remember_source(&report, root.path(), &scope, "192.0.2.18", super::SnapshotReference {
            snapshot_id: "previous-snapshot".into(), sha256: "c".repeat(64),
        });
        report["facts_captured_at"] = json!("2025-03-16T04:05:06Z");
        let later = assess(&report);
        assert_eq!(later["reused_from_snapshot"]["snapshot_id"], "previous-snapshot");
        assert_eq!(later["evaluated_at"], initial["evaluated_at"]);
        assert_eq!(later["facts_at"], report["facts_captured_at"]);
        report.as_object_mut().unwrap().remove("facts_captured_at");
        assert!(assess(&report)["facts_at"].is_null());
        report["facts_captured_at"] = json!("not a timestamp");
        assert!(assess(&report)["facts_at"].is_null());
        report["facts_captured_at"] = json!("2025-03-16T04:05:06Z");
        report["facts_time_source"] = json!("received");
        assert!(assess(&report)["facts_at"].is_null());
    }

    #[test]
    fn two_assets_with_identical_facts_do_not_share_snapshot_provenance() {
        let root = std::env::temp_dir().join(format!(
            "auditledger-oval-asset-provenance-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        crate::oval_windows_facts::fixture::install(&root);
        let mut report = crate::oval_windows_facts::fixture::snapshot();
        report["platform"] = json!("windows");
        let scope = format!("asset-provenance-{}", std::process::id());
        let first_asset = "192.0.2.81";
        let second_asset = "192.0.2.82";
        super::assess_active(&report, &root, &scope, first_asset).unwrap();
        let first_source = super::SnapshotReference {
            snapshot_id: "snapshot-first-asset".into(),
            sha256: "a".repeat(64),
        };
        super::remember_source(&report, &root, &scope, first_asset, first_source.clone());

        let second = super::assess_active(&report, &root, &scope, second_asset)
            .unwrap()
            .unwrap();
        assert!(
            second.report["evaluation"]
                .get("reused_from_snapshot")
                .is_none(),
            "another asset must not inherit snapshot provenance"
        );

        let first = super::assess_active(&report, &root, &scope, first_asset)
            .unwrap()
            .unwrap();
        assert_eq!(
            first.report["evaluation"]["reused_from_snapshot"]["snapshot_id"],
            "snapshot-first-asset"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn reused_assessment_can_reference_verified_snapshot() {
        let mut cache = super::AssessmentCache::new(2, 64 * 1024);
        let report = report();
        let key = super::CacheKey::new("scope-a", &"1".repeat(64), &report).unwrap();
        let snapshot = super::SnapshotReference {
            snapshot_id: "snapshot-1".into(),
            sha256: "d".repeat(64),
        };
        cache.insert(key.clone(), assessment("true"), Some(snapshot.clone()));
        assert_eq!(cache.get(&key).unwrap().source, Some(snapshot));
    }
}
