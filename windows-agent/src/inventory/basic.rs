use serde::{ser::SerializeStruct, Deserialize, Serialize};
use std::collections::BTreeMap;

pub const NAME_LIMIT: usize = 320;
pub const VERSION_LIMIT: usize = 160;
pub const VENDOR_LIMIT: usize = 320;
pub const REFERENCE_LIMIT: usize = 384;
pub const SCOPE_LIMIT: usize = 192;
pub const REGISTRY_RECORD_LIMIT: usize = 1500;
pub const SOFTWARE_RECORD_LIMIT: usize = 6000;
pub const SOFTWARE_BYTE_LIMIT: usize = 5 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OsFacts {
    pub host: String,
    pub os: String,
    pub release: String,
    pub build: String,
    pub architecture: String,
    pub os_source: String,
    pub role: String,
    pub product_type: u32,
    pub service_pack: Option<u32>,
    pub installation_type: Option<String>,
    pub revision: Option<u32>,
    pub display_version: Option<String>,
    pub manager: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct WmiOsRecord {
    #[serde(rename = "CSName")]
    pub host: Option<String>,
    #[serde(rename = "Caption")]
    pub caption: Option<String>,
    #[serde(rename = "Version")]
    pub version: Option<String>,
    #[serde(rename = "BuildNumber")]
    pub build: Option<String>,
    #[serde(rename = "OSArchitecture")]
    pub architecture: Option<String>,
    #[serde(rename = "ProductType")]
    pub product_type: Option<u32>,
    #[serde(rename = "ServicePackMajorVersion")]
    pub service_pack: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct RegistryOsRecord {
    pub product_name: Option<String>,
    pub current_version: Option<String>,
    pub current_major_version: Option<u32>,
    pub current_minor_version: Option<u32>,
    pub current_build_number: Option<String>,
    pub product_type: Option<String>,
    pub installation_type: Option<String>,
    pub revision: Option<u32>,
    pub display_version: Option<String>,
}

fn required(value: Option<String>) -> Result<String, String> {
    value
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "operating-system facts are unavailable".to_string())
}

fn role(product_type: u32) -> String {
    match product_type {
        1 => "workstation",
        2 | 3 => "server",
        _ => "unknown",
    }
    .to_string()
}

fn validate_release(release: &str) -> Result<(), String> {
    let mut parts = release.split('.');
    let major = parts
        .next()
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or_else(|| "invalid Windows release".to_string())?;
    let minor = parts
        .next()
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or_else(|| "invalid Windows release".to_string())?;
    if (major, minor) < (6, 1) {
        return Err("Windows 7 or newer is required".to_string());
    }
    Ok(())
}

fn registry_product_type(value: Option<&str>) -> u32 {
    match value {
        Some(value) if value.eq_ignore_ascii_case("WinNT") => 1,
        Some(value) if value.eq_ignore_ascii_case("LanmanNT") => 2,
        Some(value) if value.eq_ignore_ascii_case("ServerNT") => 3,
        _ => 0,
    }
}

pub fn os_from_wmi(record: WmiOsRecord, registry: RegistryOsRecord) -> Result<OsFacts, String> {
    let release = required(record.version)?;
    validate_release(&release)?;
    let product_type = record.product_type.unwrap_or(0);
    Ok(OsFacts {
        host: required(record.host)?,
        os: required(record.caption)?,
        release,
        build: required(record.build)?,
        architecture: required(record.architecture)?,
        os_source: "wmi".to_string(),
        role: role(product_type),
        product_type,
        service_pack: record.service_pack,
        installation_type: registry.installation_type,
        revision: registry.revision,
        display_version: registry.display_version,
        manager: "registry".to_string(),
    })
}

pub fn os_from_registry(
    record: RegistryOsRecord,
    hostname: String,
    architecture: String,
) -> Result<OsFacts, String> {
    let build = required(record.current_build_number.clone())?;
    let release = match record.current_major_version {
        Some(major) => format!(
            "{}.{}.{}",
            major,
            record
                .current_minor_version
                .ok_or_else(|| "operating-system facts are unavailable".to_string())?,
            build
        ),
        None => required(record.current_version.clone())?,
    };
    validate_release(&release)?;
    let product_type = registry_product_type(record.product_type.as_deref());
    Ok(OsFacts {
        host: required(Some(hostname))?,
        os: required(record.product_name)?,
        release,
        build,
        architecture: required(Some(architecture))?,
        os_source: "registry".to_string(),
        role: role(product_type),
        product_type,
        service_pack: None,
        installation_type: record.installation_type,
        revision: record.revision,
        display_version: record.display_version,
        manager: "registry".to_string(),
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SoftwareRecord {
    pub name: String,
    pub version: String,
    pub vendor: String,
    pub reference: String,
    pub scope: String,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_home: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_location: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UninstallRecord {
    pub name: String,
    pub version: String,
    pub vendor: String,
    pub reference: String,
    pub scope: String,
    pub install_home: Option<String>,
    pub install_location: Option<String>,
    pub value: Option<String>,
}

pub const MAX_MSI_FAILURES: usize = 32;
const MSI_FAILURE_PREFIX: &str = "msi-failure-v1:";
const MSI_FAILURES_DROPPED_PREFIX: &str = "msi-failures-dropped-v1:";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum MsiProperty {
    InstallState,
    InstalledProductName,
    VersionString,
    Publisher,
}

impl MsiProperty {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InstallState => "InstallState",
            Self::InstalledProductName => "InstalledProductName",
            Self::VersionString => "VersionString",
            Self::Publisher => "Publisher",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "InstallState" => Some(Self::InstallState),
            "InstalledProductName" => Some(Self::InstalledProductName),
            "VersionString" => Some(Self::VersionString),
            "Publisher" => Some(Self::Publisher),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MsiFailure {
    pub property: MsiProperty,
    pub native_status: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coverage {
    pub records: usize,
    pub errors: usize,
    pub limited: bool,
    pub status: String,
    pub profiles: Option<usize>,
    pub profiles_unloaded: Option<usize>,
    pub profiles_offline_read: Option<usize>,
    pub native_status: Option<u32>,
    pub capabilities: Option<Vec<String>>,
    pub msi_local_fallback: bool,
}

impl Coverage {
    fn set_msi_diagnostics(&mut self, failures: Vec<MsiFailure>, failures_dropped: u32) {
        let overflow = failures.len().saturating_sub(MAX_MSI_FAILURES) as u32;
        let failures_dropped = failures_dropped.saturating_add(overflow);
        let mut encoded = failures
            .into_iter()
            .take(MAX_MSI_FAILURES)
            .map(|failure| {
                format!(
                    "{}{}:{}",
                    MSI_FAILURE_PREFIX,
                    failure.property.as_str(),
                    failure.native_status
                )
            })
            .collect::<Vec<_>>();
        encoded.push(format!(
            "{}{}",
            MSI_FAILURES_DROPPED_PREFIX, failures_dropped
        ));
        self.capabilities = Some(encoded);
    }

    fn msi_diagnostics(&self) -> Option<(Vec<MsiFailure>, u32)> {
        let capabilities = self.capabilities.as_ref()?;
        let dropped = capabilities.iter().find_map(|value| {
            value
                .strip_prefix(MSI_FAILURES_DROPPED_PREFIX)?
                .parse::<u32>()
                .ok()
        })?;
        let failures = capabilities
            .iter()
            .filter_map(|value| value.strip_prefix(MSI_FAILURE_PREFIX))
            .filter_map(|value| {
                let (property, native_status) = value.rsplit_once(':')?;
                Some(MsiFailure {
                    property: MsiProperty::parse(property)?,
                    native_status: native_status.parse().ok()?,
                })
            })
            .collect();
        Some((failures, dropped))
    }
}

impl Serialize for Coverage {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let msi_diagnostics = self.msi_diagnostics();
        let mut state = serializer.serialize_struct("Coverage", 13)?;
        state.serialize_field("records", &self.records)?;
        state.serialize_field("errors", &self.errors)?;
        state.serialize_field("limited", &self.limited)?;
        state.serialize_field("status", &self.status)?;
        if let Some(profiles) = self.profiles {
            state.serialize_field("profiles", &profiles)?;
        }
        if let Some(profiles_unloaded) = self.profiles_unloaded {
            state.serialize_field("profiles_unloaded", &profiles_unloaded)?;
        }
        if let Some(profiles_offline_read) = self.profiles_offline_read {
            state.serialize_field("profiles_offline_read", &profiles_offline_read)?;
        }
        if let Some(native_status) = self.native_status {
            state.serialize_field("native_status", &native_status)?;
        }
        if self.msi_local_fallback {
            state.serialize_field("failed_operation", "MsiEnumProductsExW")?;
            state.serialize_field("fallback", "MsiEnumProductsExW")?;
            state.serialize_field("scope", "machine/current-user")?;
        }
        if msi_diagnostics.is_none() {
            if let Some(capabilities) = &self.capabilities {
                state.serialize_field("capabilities", capabilities)?;
            }
        }
        if let Some((failures, failures_dropped)) = msi_diagnostics {
            state.serialize_field("failures", &failures)?;
            state.serialize_field("failures_dropped", &failures_dropped)?;
        }
        state.end()
    }
}

#[derive(Debug)]
pub enum RegistryView {
    Records(Vec<Result<UninstallRecord, String>>),
    Missing,
    Error,
}

#[derive(Debug)]
pub struct RegistryCollection {
    pub records: Vec<SoftwareRecord>,
    pub coverage: Coverage,
}

pub const MAX_MSI_VALUE_UNITS: usize = 32768;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MsiProductRecord {
    pub name: String,
    pub version: String,
    pub vendor: String,
    pub reference: String,
    pub install_state: u32,
}

pub fn decode_msi_utf16(units: &[u16]) -> Result<String, String> {
    String::from_utf16(units).map_err(|_| "invalid MSI UTF-16 value".to_string())
}

pub fn msi_value_buffer(required_units: usize) -> Result<Vec<u16>, String> {
    if required_units > MAX_MSI_VALUE_UNITS {
        return Err("MSI value exceeds the size limit".to_string());
    }
    Ok(vec![0u16; required_units + 1])
}

#[derive(Debug)]
pub struct MsiProducts {
    pub local_fallback: bool,
    pub products: Vec<Result<MsiProductRecord, String>>,
    pub native_status: Option<u32>,
    pub failures: Vec<MsiFailure>,
    pub failures_dropped: u32,
}

pub fn append_msi_products_with_status(
    input: MsiProducts,
    records: &mut Vec<SoftwareRecord>,
    budget: &mut SoftwareBudget,
) -> Coverage {
    let MsiProducts {
        local_fallback,
        products,
        native_status,
        failures,
        failures_dropped,
    } = input;
    let mut coverage = append_msi_products(products, records, budget);
    if native_status.is_some() {
        coverage.errors = coverage.errors.max(1);
        coverage.status = if coverage.records == 0 {
            "unavailable".to_string()
        } else {
            "partial".to_string()
        };
    }
    coverage.native_status = native_status;
    coverage.msi_local_fallback = local_fallback;
    coverage.set_msi_diagnostics(failures, failures_dropped);
    coverage
}

pub fn append_msi_products(
    products: Vec<Result<MsiProductRecord, String>>,
    records: &mut Vec<SoftwareRecord>,
    budget: &mut SoftwareBudget,
) -> Coverage {
    let rows = products
        .into_iter()
        .filter_map(|product| match product {
            Ok(product) if product.install_state == 5 => Some(Ok(UninstallRecord {
                name: product.name,
                version: product.version,
                vendor: product.vendor,
                reference: product.reference,
                scope: String::new(),
                install_home: None,
                install_location: None,
                value: None,
            })),
            Ok(_) => None,
            Err(error) => Some(Err(error)),
        })
        .collect();
    let mut state = SourceState::default();
    append_with_state(
        "msi",
        vec![RegistryView::Records(rows)],
        records,
        budget,
        &mut state,
        None,
        false,
    );
    source_coverage(state)
}

#[derive(Debug, Default)]
pub struct SoftwareBudget {
    estimated_bytes: usize,
}

impl SoftwareBudget {
    pub fn estimated_bytes(&self) -> usize {
        self.estimated_bytes
    }

    pub fn charge(&mut self, record: &SoftwareRecord) -> bool {
        let size = 220
            + 6 * (utf16_len(&record.name)
                + utf16_len(&record.version)
                + utf16_len(&record.vendor)
                + utf16_len(&record.reference)
                + utf16_len(&record.scope))
            + record
                .install_home
                .as_deref()
                .map_or(0, |value| 24 + 6 * utf16_len(value))
            + record
                .install_location
                .as_deref()
                .map_or(0, |value| 24 + 6 * utf16_len(value))
            + record
                .product_version
                .as_deref()
                .map_or(0, |value| 24 + 6 * utf16_len(value))
            + record
                .file_version
                .as_deref()
                .map_or(0, |value| 24 + 6 * utf16_len(value))
            + record
                .value
                .as_deref()
                .map_or(0, |value| 24 + 6 * utf16_len(value));
        if self.estimated_bytes.saturating_add(size) > SOFTWARE_BYTE_LIMIT {
            return false;
        }
        self.estimated_bytes += size;
        true
    }
}

#[derive(Debug)]
pub struct UserProfileFixture {
    pub sid: String,
    pub local_path: Option<String>,
    pub special: bool,
    pub loaded: bool,
    pub views: Vec<RegistryView>,
}

#[derive(Debug)]
pub enum OfflineRead {
    UnsafePath,
    Error,
    Views(Vec<RegistryView>),
}

#[derive(Debug)]
pub struct UserRegistryCollection {
    pub records: Vec<SoftwareRecord>,
    pub coverage: Coverage,
}

pub fn collect_user_registry<F>(
    profiles: Vec<UserProfileFixture>,
    deep_local_inventory: bool,
    offline_read: F,
) -> UserRegistryCollection
where
    F: FnMut(&UserProfileFixture) -> OfflineRead,
{
    let mut records = Vec::new();
    let mut budget = SoftwareBudget::default();
    let coverage = append_user_registry(
        profiles,
        deep_local_inventory,
        offline_read,
        &mut records,
        &mut budget,
    );
    UserRegistryCollection { records, coverage }
}

pub fn requires_offreg_fallback(error: u32) -> bool {
    matches!(error, 5 | 1009 | 1017)
}

pub fn uninstall_paths(is_64_bit: bool) -> Vec<&'static str> {
    let mut paths = vec!["SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"];
    if is_64_bit {
        paths.push("SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall");
    }
    paths
}

fn limited_text(value: &str, limit: usize) -> String {
    let mut units = 0usize;
    value
        .chars()
        .take_while(|character| {
            let next = units + character.len_utf16();
            if next <= limit {
                units = next;
                true
            } else {
                false
            }
        })
        .collect()
}

fn utf16_len(value: &str) -> usize {
    value.encode_utf16().count()
}

#[derive(Default)]
struct SourceState {
    records: usize,
    errors: usize,
    limited: bool,
}

fn append_with_state(
    source: &str,
    views: Vec<RegistryView>,
    records: &mut Vec<SoftwareRecord>,
    budget: &mut SoftwareBudget,
    state: &mut SourceState,
    per_source_limit: Option<usize>,
    skip_empty_names: bool,
) {
    for view in views {
        match view {
            RegistryView::Missing => {}
            RegistryView::Error => state.errors += 1,
            RegistryView::Records(rows) => {
                for row in rows {
                    let row = match row {
                        Ok(row) => row,
                        Err(_) => {
                            state.errors += 1;
                            continue;
                        }
                    };
                    if skip_empty_names && row.name.is_empty() {
                        continue;
                    }
                    let record = SoftwareRecord {
                        name: limited_text(&row.name, NAME_LIMIT),
                        version: limited_text(&row.version, VERSION_LIMIT),
                        vendor: limited_text(&row.vendor, VENDOR_LIMIT),
                        reference: limited_text(&row.reference, REFERENCE_LIMIT),
                        scope: limited_text(&row.scope, SCOPE_LIMIT),
                        source: source.to_string(),
                        architecture: None,
                        install_home: row.install_home,
                        install_location: row.install_location,
                        product_version: None,
                        file_version: None,
                        value: row.value.map(|value| limited_text(&value, REFERENCE_LIMIT)),
                    };
                    if per_source_limit.map_or(true, |limit| state.records < limit)
                        && records.len() < SOFTWARE_RECORD_LIMIT
                        && budget.charge(&record)
                    {
                        records.push(record);
                        state.records += 1;
                    } else {
                        state.limited = true;
                    }
                }
            }
        }
    }
}

fn status(errors: usize, records: usize, limited: bool, profiles_unloaded: usize) -> String {
    if limited || profiles_unloaded > 0 {
        "partial"
    } else if errors == 0 {
        "complete"
    } else if records == 0 {
        "unavailable"
    } else {
        "partial"
    }
    .to_string()
}

fn source_coverage(state: SourceState) -> Coverage {
    Coverage {
        records: state.records,
        errors: state.errors,
        limited: state.limited,
        status: status(state.errors, state.records, state.limited, 0),
        profiles: None,
        profiles_unloaded: None,
        profiles_offline_read: None,
        native_status: None,
        msi_local_fallback: false,
        capabilities: None,
    }
}

fn append_named_views(
    source: &str,
    views: Vec<RegistryView>,
    records: &mut Vec<SoftwareRecord>,
    budget: &mut SoftwareBudget,
) -> Coverage {
    let mut state = SourceState::default();
    append_with_state(
        source,
        views,
        records,
        budget,
        &mut state,
        Some(REGISTRY_RECORD_LIMIT),
        true,
    );
    source_coverage(state)
}

pub fn append_registry_views(
    views: Vec<RegistryView>,
    records: &mut Vec<SoftwareRecord>,
    budget: &mut SoftwareBudget,
) -> Coverage {
    let mut coverage = append_named_views("registry", views, records, budget);
    coverage.capabilities = Some(vec!["install_location".to_string()]);
    coverage
}

pub fn append_inventory_source(
    source: &str,
    views: Vec<RegistryView>,
    records: &mut Vec<SoftwareRecord>,
    budget: &mut SoftwareBudget,
) -> Coverage {
    append_named_views(source, views, records, budget)
}

pub fn collect_registry_views(views: Vec<RegistryView>) -> RegistryCollection {
    let mut records = Vec::new();
    let mut budget = SoftwareBudget::default();
    let coverage = append_registry_views(views, &mut records, &mut budget);
    RegistryCollection { records, coverage }
}

pub fn append_user_registry<F>(
    profiles: Vec<UserProfileFixture>,
    deep_local_inventory: bool,
    mut offline_read: F,
    records: &mut Vec<SoftwareRecord>,
    budget: &mut SoftwareBudget,
) -> Coverage
where
    F: FnMut(&UserProfileFixture) -> OfflineRead,
{
    let mut state = SourceState::default();
    let mut profile_count = 0usize;
    let mut unloaded = 0usize;
    let mut offline_read_count = 0usize;
    for mut profile in profiles {
        if profile.special {
            continue;
        }
        profile_count += 1;
        if profile.loaded {
            for view in &mut profile.views {
                set_view_scope(view, &profile.sid);
            }
            append_with_state(
                "user_registry",
                profile.views,
                records,
                budget,
                &mut state,
                Some(REGISTRY_RECORD_LIMIT),
                true,
            );
            continue;
        }
        if !deep_local_inventory {
            unloaded += 1;
            continue;
        }
        match offline_read(&profile) {
            OfflineRead::UnsafePath => unloaded += 1,
            OfflineRead::Error => {
                unloaded += 1;
                state.errors += 1;
            }
            OfflineRead::Views(mut views) => {
                let errors_before = state.errors;
                for view in &mut views {
                    set_view_scope(view, &profile.sid);
                }
                append_with_state(
                    "user_registry",
                    views,
                    records,
                    budget,
                    &mut state,
                    Some(REGISTRY_RECORD_LIMIT),
                    true,
                );
                if state.errors == errors_before {
                    offline_read_count += 1;
                } else {
                    unloaded += 1;
                }
            }
        }
    }
    let coverage_status = status(state.errors, state.records, state.limited, unloaded);
    Coverage {
        records: state.records,
        errors: state.errors,
        limited: state.limited,
        status: coverage_status,
        profiles: Some(profile_count),
        profiles_unloaded: Some(unloaded),
        profiles_offline_read: Some(offline_read_count),
        native_status: None,
        msi_local_fallback: false,
        capabilities: None,
    }
}

fn set_view_scope(view: &mut RegistryView, sid: &str) {
    if let RegistryView::Records(rows) = view {
        for row in rows {
            if let Ok(record) = row {
                record.scope = sid.to_string();
            }
        }
    }
}

pub fn normalize_updates(values: Vec<String>) -> Vec<String> {
    values
        .into_iter()
        .filter(|value| !value.is_empty())
        .collect()
}

pub fn java_home_fact() -> Option<String> {
    #[cfg(windows)]
    {
        native::java_home()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

pub fn thunderbird_home_fact() -> Option<String> {
    #[cfg(windows)]
    {
        native::thunderbird_home()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

pub fn firefox_home_fact() -> serde_json::Value {
    #[cfg(windows)]
    {
        native::firefox_home()
    }
    #[cfg(not(windows))]
    {
        serde_json::json!({"status":"unavailable", "native":null, "wow64":null, "users":null})
    }
}

pub fn program_files_facts() -> serde_json::Value {
    let fact = |name| {
        std::env::var_os(name)
            .and_then(|value| value.into_string().ok())
            .filter(|value| !value.is_empty())
            .map(serde_json::Value::String)
            .unwrap_or(serde_json::Value::Null)
    };
    serde_json::json!({
        "directory":fact("ProgramFiles"),
        "directory_x86":fact("ProgramFiles(x86)"),
    })
}

pub fn registry_facts() -> serde_json::Value {
    #[cfg(windows)]
    {
        native::registry_facts()
    }
    #[cfg(not(windows))]
    {
        serde_json::json!({})
    }
}

#[derive(Debug, Serialize)]
pub struct BasicInventory {
    pub partial: bool,
    pub implemented: [&'static str; 5],
    pub platform: String,
    #[serde(flatten)]
    pub os: OsFacts,
    pub software: Vec<SoftwareRecord>,
    pub software_coverage: BTreeMap<String, Coverage>,
    pub updates: Vec<String>,
    pub warnings: Vec<String>,
}

pub fn assemble_full_inventory(
    os: OsFacts,
    software: Vec<SoftwareRecord>,
    software_coverage: BTreeMap<String, Coverage>,
    updates: Result<Vec<String>, String>,
) -> BasicInventory {
    let (updates, mut warnings) = match updates {
        Ok(values) => (normalize_updates(values), Vec::new()),
        Err(_) => (Vec::new(), vec!["updates_unavailable".to_string()]),
    };
    if software_coverage
        .get("msi")
        .and_then(|coverage| coverage.native_status)
        .is_some()
    {
        warnings.push("msi_ex_unavailable".to_string());
    }
    BasicInventory {
        partial: true,
        implemented: ["os", "registry", "user_registry", "msi", "updates"],
        platform: "windows".to_string(),
        os,
        software,
        software_coverage,
        updates,
        warnings,
    }
}

pub fn assemble_inventory(
    os: OsFacts,
    registry: RegistryCollection,
    updates: Result<Vec<String>, String>,
) -> BasicInventory {
    let mut software_coverage = BTreeMap::new();
    software_coverage.insert("registry".to_string(), registry.coverage);
    software_coverage.insert(
        "user_registry".to_string(),
        Coverage {
            records: 0,
            errors: 0,
            limited: false,
            status: "complete".to_string(),
            profiles: Some(0),
            profiles_unloaded: Some(0),
            profiles_offline_read: Some(0),
            native_status: None,
            msi_local_fallback: false,
            capabilities: None,
        },
    );
    software_coverage.insert(
        "msi".to_string(),
        Coverage {
            records: 0,
            errors: 0,
            limited: false,
            status: "complete".to_string(),
            profiles: None,
            profiles_unloaded: None,
            profiles_offline_read: None,
            native_status: None,
            msi_local_fallback: false,
            capabilities: None,
        },
    );
    assemble_full_inventory(os, registry.records, software_coverage, updates)
}

pub mod nodejs;

#[cfg(windows)]
pub mod native;

#[cfg(windows)]
pub fn collect_once(deep_local_inventory: bool) -> Result<BasicInventory, String> {
    native::collect_once(deep_local_inventory)
}

#[cfg(not(windows))]
pub fn collect_once(_deep_local_inventory: bool) -> Result<BasicInventory, String> {
    Err("basic inventory requires Windows".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry_os() -> RegistryOsRecord {
        RegistryOsRecord {
            product_name: Some("Microsoft Windows 7 Professional".to_string()),
            current_version: Some("6.1".to_string()),
            current_major_version: Some(6),
            current_minor_version: Some(1),
            current_build_number: Some("7601".to_string()),
            product_type: Some("WinNT".to_string()),
            installation_type: Some("Client".to_string()),
            revision: Some(17514),
            display_version: None,
        }
    }

    #[test]
    fn wmi_os_facts_preserve_hostname_case_and_normalize_windows_7() {
        let facts = os_from_wmi(
            WmiOsRecord {
                host: Some("Amtonsi".to_string()),
                caption: Some("Microsoft Windows 7 Professional".to_string()),
                version: Some("6.1.7601".to_string()),
                build: Some("7601".to_string()),
                architecture: Some("64-bit".to_string()),
                product_type: Some(1),
                service_pack: Some(1),
            },
            registry_os(),
        )
        .unwrap();
        assert_eq!(facts.host, "Amtonsi");
        assert_eq!(facts.os_source, "wmi");
        assert_eq!(facts.role, "workstation");
        assert_eq!(facts.product_type, 1);
        assert_eq!(facts.service_pack, Some(1));
        assert_eq!(facts.revision, Some(17514));
        assert_eq!(facts.installation_type.as_deref(), Some("Client"));
        assert_eq!(facts.manager, "registry");
    }

    #[test]
    fn registry_os_fallback_uses_product_options_and_native_hostname() {
        let facts =
            os_from_registry(registry_os(), "AMTONSI".to_string(), "64-bit".to_string()).unwrap();
        assert_eq!(facts.host, "AMTONSI");
        assert_eq!(facts.release, "6.1.7601");
        assert_eq!(facts.build, "7601");
        assert_eq!(facts.architecture, "64-bit");
        assert_eq!(facts.os_source, "registry");
        assert_eq!(facts.role, "workstation");
        assert_eq!(facts.service_pack, None);
        assert_eq!(facts.manager, "registry");

        let mut server = registry_os();
        server.product_type = Some("LanmanNT".to_string());
        assert_eq!(
            os_from_registry(server, "Server".to_string(), "32-bit".to_string())
                .unwrap()
                .role,
            "server"
        );
    }

    #[test]
    fn windows_versions_before_7_are_rejected() {
        let mut record = registry_os();
        record.current_major_version = Some(6);
        record.current_minor_version = Some(0);
        record.current_build_number = Some("6002".to_string());
        assert!(os_from_registry(record, "HOST".to_string(), "32-bit".to_string()).is_err());
    }

    #[test]
    fn uninstall_views_match_native_architecture() {
        assert_eq!(
            uninstall_paths(true),
            vec![
                "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
                "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall"
            ]
        );
        assert_eq!(
            uninstall_paths(false),
            vec!["SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"]
        );
    }

    fn uninstall(name: String) -> UninstallRecord {
        UninstallRecord {
            name,
            version: "1.2.3".to_string(),
            vendor: "Vendor".to_string(),
            reference: "SOFTWARE\\Uninstall\\Fixture".to_string(),
            scope: "machine".to_string(),
            install_home: None,
            install_location: None,
            value: None,
        }
    }

    #[test]
    fn raw_registry_systemroot_preserves_scalar_value() {
        let mut row = uninstall("SystemRoot".to_string());
        row.version = String::new();
        row.vendor = String::new();
        row.reference = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion".to_string();
        row.value = Some(r"C:\Windows".to_string());
        let collection = collect_registry_views(vec![RegistryView::Records(vec![Ok(row)])]);
        assert_eq!(collection.records.len(), 1);
        assert_eq!(collection.records[0].value.as_deref(), Some(r"C:\Windows"));
        assert_eq!(
            serde_json::to_value(&collection.records[0]).unwrap()["value"],
            r"C:\Windows"
        );
    }

    #[test]
    fn registry_install_location_is_independent_budgeted_and_capability_marked() {
        let mut row = uninstall("ADAudit Plus".to_string());
        row.install_home = Some(r"D:\InstallHome".to_string());
        row.install_location = Some(r"C:\ADAudit".to_string());
        let collection = collect_registry_views(vec![RegistryView::Records(vec![Ok(row)])]);
        assert_eq!(collection.records.len(), 1);
        assert_eq!(
            collection.records[0].install_home.as_deref(),
            Some(r"D:\InstallHome")
        );
        assert_eq!(
            collection.records[0].install_location.as_deref(),
            Some(r"C:\ADAudit")
        );
        assert_eq!(
            collection.coverage.capabilities.as_deref(),
            Some(&["install_location".to_string()][..])
        );

        let plain = uninstall("Plain".to_string());
        let mut with_locations = plain.clone();
        with_locations.install_home = Some(r"D:\InstallHome".to_string());
        with_locations.install_location = Some(r"C:\ADAudit".to_string());
        let record = |row: UninstallRecord| SoftwareRecord {
            name: row.name,
            version: row.version,
            vendor: row.vendor,
            reference: row.reference,
            scope: row.scope,
            source: "registry".to_string(),
            architecture: None,
            install_home: row.install_home,
            install_location: row.install_location,
            product_version: None,
            file_version: None,
            value: row.value,
        };
        let mut plain_budget = SoftwareBudget::default();
        let mut location_budget = SoftwareBudget::default();
        assert!(plain_budget.charge(&record(plain)));
        assert!(location_budget.charge(&record(with_locations)));
        assert!(location_budget.estimated_bytes() > plain_budget.estimated_bytes());
    }

    #[test]
    fn uninstall_normalization_applies_reference_limits_and_skips_empty_names() {
        let mut long = uninstall("n".repeat(NAME_LIMIT + 1));
        long.version = "v".repeat(VERSION_LIMIT + 1);
        long.vendor = "p".repeat(VENDOR_LIMIT + 1);
        long.reference = "r".repeat(REFERENCE_LIMIT + 1);
        long.scope = "s".repeat(SCOPE_LIMIT + 1);
        let collection = collect_registry_views(vec![RegistryView::Records(vec![
            Ok(long),
            Ok(uninstall(String::new())),
        ])]);
        assert_eq!(collection.records.len(), 1);
        let record = &collection.records[0];
        assert_eq!(record.name.chars().count(), NAME_LIMIT);
        assert_eq!(record.version.chars().count(), VERSION_LIMIT);
        assert_eq!(record.vendor.chars().count(), VENDOR_LIMIT);
        assert_eq!(record.reference.chars().count(), REFERENCE_LIMIT);
        assert_eq!(record.scope.chars().count(), SCOPE_LIMIT);
        assert_eq!(record.source, "registry");
        assert_eq!(collection.coverage.status, "complete");
        assert_eq!(collection.coverage.records, 1);
    }

    #[test]
    fn registry_errors_missing_branches_and_limits_affect_coverage() {
        let partial = collect_registry_views(vec![
            RegistryView::Records(vec![
                Ok(uninstall("One".to_string())),
                Err("synthetic".to_string()),
            ]),
            RegistryView::Missing,
        ]);
        assert_eq!(partial.coverage.status, "partial");
        assert_eq!(partial.coverage.records, 1);
        assert_eq!(partial.coverage.errors, 1);

        let unavailable = collect_registry_views(vec![RegistryView::Missing, RegistryView::Error]);
        assert_eq!(unavailable.coverage.status, "unavailable");
        assert_eq!(unavailable.coverage.errors, 1);

        let limited = collect_registry_views(vec![RegistryView::Records(
            (0..=REGISTRY_RECORD_LIMIT)
                .map(|index| Ok(uninstall(format!("Product {}", index))))
                .collect(),
        )]);
        assert_eq!(limited.records.len(), REGISTRY_RECORD_LIMIT);
        assert_eq!(limited.coverage.records, REGISTRY_RECORD_LIMIT);
        assert!(limited.coverage.limited);
        assert_eq!(limited.coverage.status, "partial");
    }

    #[test]
    fn updates_preserve_wmi_order_duplicates_and_failures_are_explicit() {
        let os = os_from_registry(registry_os(), "HOST".to_string(), "64-bit".to_string()).unwrap();
        let registry = collect_registry_views(vec![RegistryView::Records(Vec::new())]);
        let report = assemble_inventory(
            os.clone(),
            registry,
            Ok(vec![
                "KB5000001".to_string(),
                String::new(),
                "KB5000001".to_string(),
                "KB5000002".to_string(),
            ]),
        );
        assert_eq!(report.updates, vec!["KB5000001", "KB5000001", "KB5000002"]);
        assert_eq!(
            report.implemented.as_slice(),
            ["os", "registry", "user_registry", "msi", "updates"]
        );
        assert!(report.partial);
        assert_eq!(report.os.manager, "registry");
        assert_eq!(report.software_coverage["registry"].status, "complete");

        let report = assemble_inventory(
            os,
            collect_registry_views(vec![RegistryView::Missing]),
            Err("synthetic update secret".to_string()),
        );
        assert!(report.updates.is_empty());
        assert_eq!(report.warnings, vec!["updates_unavailable"]);
        assert!(!serde_json::to_string(&report)
            .unwrap()
            .contains("synthetic update secret"));
    }

    #[test]
    fn utf16_limits_never_split_astral_pairs_and_drive_estimated_bytes() {
        let mut record = uninstall(format!("{}😀tail", "a".repeat(NAME_LIMIT - 1)));
        record.version = "v".to_string();
        record.vendor = "p".to_string();
        record.reference = "r".to_string();
        record.scope = "s".to_string();
        let expected_units = record.name.encode_utf16().count()
            + record.version.encode_utf16().count()
            + record.vendor.encode_utf16().count()
            + record.reference.encode_utf16().count()
            + record.scope.encode_utf16().count();
        let mut records = Vec::new();
        let mut budget = SoftwareBudget::default();
        append_registry_views(
            vec![RegistryView::Records(vec![Ok(record)])],
            &mut records,
            &mut budget,
        );
        assert_eq!(records[0].name, "a".repeat(NAME_LIMIT - 1));
        assert!(records[0].name.encode_utf16().count() <= NAME_LIMIT);
        assert!(std::str::from_utf8(records[0].name.as_bytes()).is_ok());
        assert_eq!(budget.estimated_bytes(), 220 + 6 * (NAME_LIMIT - 1 + 4));
        assert!(expected_units > NAME_LIMIT + 4);
    }

    #[test]
    fn software_budget_is_shared_without_losing_prior_source_records() {
        let mut records = Vec::new();
        let mut budget = SoftwareBudget::default();
        for source_index in 0..4 {
            let coverage = append_named_views(
                &format!("source{}", source_index),
                vec![RegistryView::Records(
                    (0..REGISTRY_RECORD_LIMIT)
                        .map(|index| Ok(uninstall(format!("{}-{}", source_index, index))))
                        .collect(),
                )],
                &mut records,
                &mut budget,
            );
            assert_eq!(coverage.records, REGISTRY_RECORD_LIMIT);
        }
        assert_eq!(records.len(), SOFTWARE_RECORD_LIMIT);
        assert_eq!(records[0].name, "0-0");
        let limited = append_named_views(
            "later_source",
            vec![RegistryView::Records(vec![Ok(uninstall(
                "later".to_string(),
            ))])],
            &mut records,
            &mut budget,
        );
        assert!(limited.limited);
        assert_eq!(limited.status, "partial");
        assert_eq!(records.len(), SOFTWARE_RECORD_LIMIT);
    }

    fn user_profile(sid: &str, loaded: bool) -> UserProfileFixture {
        UserProfileFixture {
            sid: sid.to_string(),
            local_path: Some("C:\\Users\\Synthetic".to_string()),
            special: false,
            loaded,
            views: Vec::new(),
        }
    }

    #[test]
    fn user_registry_filters_special_and_counts_unloaded_without_offline_access() {
        let mut special = user_profile("S-1-5-18", true);
        special.special = true;
        special.views = vec![RegistryView::Records(vec![Ok(uninstall(
            "Special".to_string(),
        ))])];
        let mut loaded = user_profile("S-1-5-21-LOADED", true);
        loaded.views = vec![
            RegistryView::Records(vec![Ok(uninstall("Native".to_string()))]),
            RegistryView::Records(vec![Ok(uninstall("Wow".to_string()))]),
        ];
        let unloaded = user_profile("S-1-5-21-UNLOADED", false);
        let collection = collect_user_registry(vec![special, loaded, unloaded], false, |_| {
            panic!("default mode attempted to read an unloaded hive")
        });
        assert_eq!(collection.records.len(), 2);
        assert_eq!(collection.coverage.profiles, Some(2));
        assert_eq!(collection.coverage.profiles_unloaded, Some(1));
        assert_eq!(collection.coverage.profiles_offline_read, Some(0));
        assert_eq!(collection.coverage.status, "partial");
        assert!(collection.records.iter().all(|record| {
            record.source == "user_registry"
                && record.scope == "S-1-5-21-LOADED"
                && !record.reference.contains("S-1-5-21-LOADED")
        }));
    }

    #[test]
    fn deep_user_registry_distinguishes_offline_success_unsafe_paths_and_errors() {
        let unloaded = user_profile("S-1-5-21-OFFLINE", false);
        let calls = std::cell::Cell::new(0);
        let success = collect_user_registry(vec![unloaded], true, |_| {
            calls.set(calls.get() + 1);
            OfflineRead::Views(vec![RegistryView::Records(vec![Ok(uninstall(
                "Offline".to_string(),
            ))])])
        });
        assert_eq!(calls.get(), 1);
        assert_eq!(success.records.len(), 1);
        assert_eq!(success.coverage.profiles_unloaded, Some(0));
        assert_eq!(success.coverage.profiles_offline_read, Some(1));
        assert_eq!(success.coverage.status, "complete");

        let unsafe_path =
            collect_user_registry(vec![user_profile("S-1-5-21-UNSAFE", false)], true, |_| {
                OfflineRead::UnsafePath
            });
        assert_eq!(unsafe_path.coverage.profiles_unloaded, Some(1));
        assert_eq!(unsafe_path.coverage.errors, 0);
        assert_eq!(unsafe_path.coverage.status, "partial");

        for outcome in [
            OfflineRead::Error,
            OfflineRead::Views(vec![RegistryView::Error]),
            OfflineRead::Views(vec![RegistryView::Records(vec![Err(
                "synthetic read failure".to_string(),
            )])]),
        ] {
            let mut outcome = Some(outcome);
            let failed = collect_user_registry(
                vec![user_profile("S-1-5-21-FAILED", false)],
                true,
                move |_| outcome.take().unwrap(),
            );
            assert_eq!(failed.coverage.profiles_unloaded, Some(1));
            assert_eq!(failed.coverage.errors, 1);
            assert_eq!(failed.coverage.profiles_offline_read, Some(0));
            assert_eq!(failed.coverage.status, "partial");
        }
    }

    #[test]
    fn offreg_fallback_covers_hive_file_errors_and_access_denied() {
        assert!(requires_offreg_fallback(1009));
        assert!(requires_offreg_fallback(1017));
        assert!(requires_offreg_fallback(5));
        assert!(!requires_offreg_fallback(2));
    }

    fn msi(name: &str, install_state: u32) -> MsiProductRecord {
        MsiProductRecord {
            name: name.to_string(),
            version: "1.2.3".to_string(),
            vendor: "Vendor".to_string(),
            reference: "{12345678-1234-1234-1234-123456789ABC}".to_string(),
            install_state,
        }
    }

    #[test]
    fn msi_values_are_bounded_and_reject_invalid_utf16() {
        assert_eq!(decode_msi_utf16(&[]).unwrap(), "");
        assert_eq!(decode_msi_utf16(&[0x0041, 0xD83D, 0xDE00]).unwrap(), "A😀");
        assert!(decode_msi_utf16(&[0xD800]).is_err());
        assert_eq!(msi_value_buffer(2).unwrap().len(), 3);
        assert!(msi_value_buffer(MAX_MSI_VALUE_UNITS + 1).is_err());
    }

    #[test]
    fn msi_adapter_preserves_order_fields_and_shared_budget_without_registry_cap() {
        let mut records = Vec::new();
        let mut budget = SoftwareBudget::default();
        let registry_coverage = append_registry_views(
            vec![RegistryView::Records(
                (0..REGISTRY_RECORD_LIMIT)
                    .map(|index| Ok(uninstall(format!("Registry {}", index))))
                    .collect(),
            )],
            &mut records,
            &mut budget,
        );
        assert_eq!(registry_coverage.records, REGISTRY_RECORD_LIMIT);
        let products = (0..=REGISTRY_RECORD_LIMIT)
            .map(|index| Ok(msi(&format!("MSI {}", index), 5)))
            .collect::<Vec<_>>();
        let coverage = append_msi_products(products, &mut records, &mut budget);
        assert_eq!(coverage.records, REGISTRY_RECORD_LIMIT + 1);
        assert_eq!(coverage.status, "complete");
        assert_eq!(records.len(), 2 * REGISTRY_RECORD_LIMIT + 1);
        assert_eq!(records[0].name, "Registry 0");
        let first = &records[REGISTRY_RECORD_LIMIT];
        assert_eq!(first.name, "MSI 0");
        assert_eq!(first.version, "1.2.3");
        assert_eq!(first.vendor, "Vendor");
        assert_eq!(first.reference, "{12345678-1234-1234-1234-123456789ABC}");
        assert_eq!(first.scope, "");
        assert_eq!(first.source, "msi");
        assert_eq!(
            records.last().unwrap().name,
            format!("MSI {}", REGISTRY_RECORD_LIMIT)
        );
    }

    #[test]
    fn msi_raw_status_is_preserved_and_not_confused_with_real_inventory() {
        let mut records = Vec::new();
        let mut budget = SoftwareBudget::default();
        let coverage = append_msi_products_with_status(
            MsiProducts {
                local_fallback: false,
                products: vec![Err("MSI enumeration failed".to_string())],
                native_status: Some(87),
                failures: Vec::new(),
                failures_dropped: 0,
            },
            &mut records,
            &mut budget,
        );
        assert_eq!(coverage.native_status, Some(87));
        assert_eq!(coverage.records, 0);
        assert_eq!(coverage.status, "unavailable");

        let mut records = Vec::new();
        let mut budget = SoftwareBudget::default();
        let coverage = append_msi_products_with_status(
            MsiProducts {
                local_fallback: false,
                products: vec![Ok(msi("Real product", 5))],
                native_status: None,
                failures: Vec::new(),
                failures_dropped: 0,
            },
            &mut records,
            &mut budget,
        );
        assert_eq!(coverage.records, 1);
        assert_eq!(coverage.status, "complete");
        assert_eq!(records[0].name, "Real product");
    }

    #[test]
    fn msi_errors_are_explicit_and_never_become_empty_complete() {
        let mut records = Vec::new();
        let mut budget = SoftwareBudget::default();
        let coverage = append_msi_products(
            vec![
                Ok(msi("Not installed", 4)),
                Err("synthetic property error".to_string()),
                Ok(msi("Installed", 5)),
            ],
            &mut records,
            &mut budget,
        );
        assert_eq!(coverage.records, 1);
        assert_eq!(coverage.errors, 1);
        assert_eq!(coverage.status, "partial");

        let mut records = Vec::new();
        let mut budget = SoftwareBudget::default();
        let coverage = append_msi_products(
            vec![Err("synthetic enumeration error".to_string())],
            &mut records,
            &mut budget,
        );
        assert_eq!(coverage.records, 0);
        assert_eq!(coverage.errors, 1);
        assert_eq!(coverage.status, "unavailable");
    }

    #[test]
    fn msi_failure_schema_is_capped_sanitized_and_old_coverage_is_unchanged() {
        let properties = [
            MsiProperty::InstallState,
            MsiProperty::InstalledProductName,
            MsiProperty::VersionString,
            MsiProperty::Publisher,
        ];
        let failures = (0..35)
            .map(|index| MsiFailure {
                property: properties[index % properties.len()],
                native_status: 87,
            })
            .collect::<Vec<_>>();
        let mut records = Vec::new();
        let mut budget = SoftwareBudget::default();
        let coverage = append_msi_products_with_status(
            MsiProducts {
                local_fallback: false,
                products: (0..35)
                    .map(|_| Err("synthetic property error".to_string()))
                    .collect(),
                native_status: None,
                failures,
                failures_dropped: 2,
            },
            &mut records,
            &mut budget,
        );
        assert_eq!(coverage.errors, 35);
        assert_eq!(coverage.records, 0);
        assert_eq!(coverage.status, "unavailable");
        let value = serde_json::to_value(&coverage).unwrap();
        let serialized = value["failures"].as_array().unwrap();
        assert_eq!(serialized.len(), 32);
        assert_eq!(
            serialized[0],
            serde_json::json!({"property":"InstallState", "native_status":87})
        );
        assert!(serialized.iter().all(|failure| {
            failure.as_object().unwrap().len() == 2
                && failure.get("property").is_some()
                && failure.get("native_status").is_some()
        }));
        assert_eq!(value["failures_dropped"], 5);
        assert!(value.get("capabilities").is_none());
        assert!(!value.to_string().contains("synthetic property error"));

        let old = append_msi_products(Vec::new(), &mut records, &mut budget);
        let old = serde_json::to_value(old).unwrap();
        assert!(old.get("failures").is_none());
        assert!(old.get("failures_dropped").is_none());
    }
}
