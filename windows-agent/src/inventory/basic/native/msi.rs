use super::super::{
    decode_msi_utf16, msi_value_buffer, MsiFailure, MsiProductRecord, MsiProducts, MsiProperty,
    MAX_MSI_FAILURES,
};
use super::wide;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS,
};
use windows::Win32::System::ApplicationInstallationAndServicing::{
    MsiEnumProductsExW, MsiGetProductInfoExW, MSIINSTALLCONTEXT, MSIINSTALLCONTEXT_ALL,
    MSIINSTALLCONTEXT_MACHINE,
};

trait MsiProvider {
    fn enum_products(
        &self,
        user_sid: Option<&str>,
        index: u32,
        installed_code: &mut [u16; 39],
        context: &mut MSIINSTALLCONTEXT,
        installed_sid: &mut [u16; 256],
        sid_length: &mut u32,
    ) -> u32;

    fn product_info(
        &self,
        product_code: &str,
        user_sid: Option<&str>,
        context: MSIINSTALLCONTEXT,
        property: &str,
        buffer: Option<&mut [u16]>,
        length: &mut u32,
    ) -> u32;
}

struct WindowsMsiProvider;

impl MsiProvider for WindowsMsiProvider {
    fn enum_products(
        &self,
        user_sid: Option<&str>,
        index: u32,
        installed_code: &mut [u16; 39],
        context: &mut MSIINSTALLCONTEXT,
        installed_sid: &mut [u16; 256],
        sid_length: &mut u32,
    ) -> u32 {
        let user_sid = user_sid.map(wide);
        unsafe {
            MsiEnumProductsExW(
                PCWSTR::null(),
                user_sid.as_ref().map_or(PCWSTR::null(), |sid| PCWSTR(sid.as_ptr())),
                MSIINSTALLCONTEXT_ALL.0 as u32,
                index,
                Some(installed_code),
                Some(context),
                PWSTR(installed_sid.as_mut_ptr()),
                Some(sid_length),
            )
        }
    }

    fn product_info(
        &self,
        product_code: &str,
        user_sid: Option<&str>,
        context: MSIINSTALLCONTEXT,
        property: &str,
        buffer: Option<&mut [u16]>,
        length: &mut u32,
    ) -> u32 {
        let product_code = wide(product_code);
        let user_sid = user_sid.map(wide);
        let user_sid = user_sid
            .as_ref()
            .map_or(PCWSTR::null(), |value| PCWSTR(value.as_ptr()));
        let property = wide(property);
        let buffer = buffer.map_or(PWSTR::null(), |value| PWSTR(value.as_mut_ptr()));
        unsafe {
            MsiGetProductInfoExW(
                PCWSTR(product_code.as_ptr()),
                user_sid,
                context,
                PCWSTR(property.as_ptr()),
                buffer,
                Some(length),
            )
        }
    }
}

const INITIAL_MSI_VALUE_CAPACITY: usize = 256;

#[derive(Debug)]
struct MsiReadError {
    message: String,
    failure: Option<MsiFailure>,
}

impl MsiReadError {
    fn without_native_status(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            failure: None,
        }
    }
}

fn product_string(
    provider: &impl MsiProvider,
    product_code: &str,
    user_sid: Option<&str>,
    context: MSIINSTALLCONTEXT,
    property: MsiProperty,
) -> Result<String, MsiReadError> {
    let mut value = msi_value_buffer(INITIAL_MSI_VALUE_CAPACITY - 1)
        .map_err(MsiReadError::without_native_status)?;
    let native_property = match property {
        MsiProperty::InstallState => "State",
        _ => property.as_str(),
    };
    let mut query_user_sid = user_sid;
    loop {
        let mut length = value.len() as u32;
        let status = provider.product_info(
            product_code,
            query_user_sid,
            context,
            native_property,
            Some(value.as_mut_slice()),
            &mut length,
        );
        if status == ERROR_INVALID_PARAMETER.0
            && context == MSIINSTALLCONTEXT_MACHINE
            && query_user_sid.is_some()
        {
            query_user_sid = None;
            continue;
        }
        if status == ERROR_MORE_DATA.0 {
            let doubled = value.len().saturating_mul(2).saturating_sub(1);
            value = msi_value_buffer((length as usize).max(doubled))
                .map_err(MsiReadError::without_native_status)?;
            continue;
        }
        if status != 0 {
            return Err(MsiReadError {
                message: format!(
                    "MSI property {} failed with native status {}",
                    property.as_str(),
                    status
                ),
                failure: Some(MsiFailure {
                    property,
                    native_status: status,
                }),
            });
        }
        if length as usize >= value.len() {
            return Err(MsiReadError::without_native_status(format!(
                "MSI property {} returned an invalid buffer length",
                property.as_str()
            )));
        }
        value.truncate(length as usize);
        return decode_msi_utf16(&value).map_err(MsiReadError::without_native_status);
    }
}

pub fn collect_products() -> MsiProducts {
    collect_products_with(&WindowsMsiProvider)
}

fn collect_products_with(provider: &impl MsiProvider) -> MsiProducts {
    collect_in_scope(provider, Some("S-1-1-0"))
}

fn collect_in_scope(provider: &impl MsiProvider, scope: Option<&str>) -> MsiProducts {
    let mut products = Vec::new();
    let mut failures = Vec::new();
    let mut failures_dropped = 0u32;
    for index in 0u32.. {
        let mut installed_code = [0u16; 39];
        let mut context = MSIINSTALLCONTEXT::default();
        let mut installed_sid = [0u16; 256];
        let mut sid_length = installed_sid.len() as u32;
        let status = provider.enum_products(
            scope,
            index,
            &mut installed_code,
            &mut context,
            &mut installed_sid,
            &mut sid_length,
        );
        // Without elevation, the all-users query can fail even when MSI
        // can list machine products and those of the signed-in user. Only
        // restart before the first product. Never combine two partial lists.
        if index == 0 && scope.is_some() && status == ERROR_ACCESS_DENIED.0 {
            let mut local = collect_in_scope(provider, None);
            if local.native_status.is_none() || local.products.iter().any(Result::is_ok) {
                local.local_fallback = true;
                local.products.push(Err("MSI all-users inventory denied".to_owned()));
            }
            local.native_status = Some(status);
            return local;
        }
        if status == ERROR_NO_MORE_ITEMS.0 {
            return MsiProducts {
                local_fallback: false,
                products,
                native_status: None,
                failures,
                failures_dropped,
            };
        }
        if status != 0 {
            products.push(Err("MSI enumeration failed".to_string()));
            return MsiProducts {
                local_fallback: false,
                products,
                native_status: Some(status),
                failures,
                failures_dropped,
            };
        }
        let length = installed_code
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(installed_code.len());
        let product_code = match String::from_utf16(&installed_code[..length]) {
            Ok(value) => value,
            Err(_) => {
                products.push(Err("invalid MSI product code".to_string()));
                continue;
            }
        };
        let user_sid = if context == MSIINSTALLCONTEXT_MACHINE {
            None
        } else {
            let length = sid_length as usize;
            if length >= installed_sid.len() {
                products.push(Err("invalid MSI user SID".to_string()));
                continue;
            }
            match String::from_utf16(&installed_sid[..length]) {
                Ok(value) if !value.is_empty() => Some(value),
                _ => {
                    products.push(Err("invalid MSI user SID".to_string()));
                    continue;
                }
            }
        };
        let product = (|| -> Result<Option<MsiProductRecord>, MsiReadError> {
            let install_state = product_string(
                provider,
                &product_code,
                user_sid.as_deref(),
                context,
                MsiProperty::InstallState,
            )?
            .parse::<u32>()
            .unwrap_or(0);
            if install_state != 5 {
                return Ok(None);
            }
            Ok(Some(MsiProductRecord {
                name: product_string(
                    provider,
                    &product_code,
                    user_sid.as_deref(),
                    context,
                    MsiProperty::InstalledProductName,
                )?,
                version: product_string(
                    provider,
                    &product_code,
                    user_sid.as_deref(),
                    context,
                    MsiProperty::VersionString,
                )?,
                vendor: product_string(
                    provider,
                    &product_code,
                    user_sid.as_deref(),
                    context,
                    MsiProperty::Publisher,
                )?,
                reference: product_code.clone(),
                install_state,
            }))
        })();
        match product {
            Ok(Some(product)) => products.push(Ok(product)),
            Ok(None) => {}
            Err(error) => {
                if let Some(failure) = error.failure {
                    if failures.len() < MAX_MSI_FAILURES {
                        failures.push(failure);
                    } else {
                        failures_dropped = failures_dropped.saturating_add(1);
                    }
                }
                products.push(Err(error.message));
            }
        }
    }
    MsiProducts {
        local_fallback: false,
        products,
        native_status: None,
        failures,
        failures_dropped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::basic::{
        append_msi_products_with_status, SoftwareBudget, MAX_MSI_VALUE_UNITS,
    };
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;

    struct FakeProvider {
        product_codes: Vec<String>,
        values: HashMap<(String, String), Vec<u16>>,
        native_errors: HashMap<(String, String), u32>,
        enumeration_error: Option<(u32, u32)>,
        allow_current_user: bool,
        enumerations: RefCell<Vec<(u32, bool)>>,
        context: MSIINSTALLCONTEXT,
        enumerated_sid: String,
        null_probe_calls: Cell<usize>,
        invalid_machine_sid_calls: Cell<usize>,
        seen_user_sids: RefCell<Vec<Option<String>>>,
    }

    impl Default for FakeProvider {
        fn default() -> Self {
            Self {
                product_codes: Vec::new(),
                values: HashMap::new(),
                native_errors: HashMap::new(),
                enumeration_error: None,
                allow_current_user: false,
                enumerations: RefCell::new(Vec::new()),
                context: MSIINSTALLCONTEXT_MACHINE,
                enumerated_sid: "S-1-5-21-42".to_string(),
                null_probe_calls: Cell::new(0),
                invalid_machine_sid_calls: Cell::new(0),
                seen_user_sids: RefCell::new(Vec::new()),
            }
        }
    }

    impl FakeProvider {
        fn new(product_codes: Vec<String>) -> Self {
            Self {
                product_codes,
                ..Self::default()
            }
        }

        fn set_value(&mut self, product_code: &str, property: &str, value: Vec<u16>) {
            self.values
                .insert((product_code.to_string(), property.to_string()), value);
        }

        fn value(&self, product_code: &str, property: &str) -> Vec<u16> {
            self.values
                .get(&(product_code.to_string(), property.to_string()))
                .cloned()
                .unwrap_or_else(|| {
                    let value = match property {
                        "InstallState" | "State" => "5".to_string(),
                        "InstalledProductName" => format!("Product {product_code}"),
                        "VersionString" => "1.2.3".to_string(),
                        "Publisher" => "Vendor".to_string(),
                        _ => property.to_string(),
                    };
                    value.encode_utf16().collect()
                })
        }
    }

    impl MsiProvider for FakeProvider {
        fn enum_products(
            &self,
            user_sid: Option<&str>,
            index: u32,
            installed_code: &mut [u16; 39],
            context: &mut MSIINSTALLCONTEXT,
            installed_sid: &mut [u16; 256],
            sid_length: &mut u32,
        ) -> u32 {
            assert!(matches!(user_sid, Some("S-1-1-0") | None));
            let all_users = user_sid.is_some();
            self.enumerations.borrow_mut().push((index, all_users));
            if (all_users || !self.allow_current_user)
                && self.enumeration_error.map(|(at, _)| at) == Some(index)
            {
                return self.enumeration_error.unwrap().1;
            }
            let Some(product_code) = self.product_codes.get(index as usize) else {
                return ERROR_NO_MORE_ITEMS.0;
            };
            let units = product_code
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect::<Vec<_>>();
            installed_code[..units.len()].copy_from_slice(&units);
            *context = self.context;
            let sid = if self.context == MSIINSTALLCONTEXT_MACHINE {
                ""
            } else {
                self.enumerated_sid.as_str()
            };
            let sid_units = sid.encode_utf16().collect::<Vec<_>>();
            installed_sid[..sid_units.len()].copy_from_slice(&sid_units);
            installed_sid[sid_units.len()] = 0;
            *sid_length = sid_units.len() as u32;
            0
        }

        fn product_info(
            &self,
            product_code: &str,
            user_sid: Option<&str>,
            context: MSIINSTALLCONTEXT,
            property: &str,
            buffer: Option<&mut [u16]>,
            length: &mut u32,
        ) -> u32 {
            self.seen_user_sids
                .borrow_mut()
                .push(user_sid.map(str::to_string));
            if context == MSIINSTALLCONTEXT_MACHINE && user_sid.is_some() {
                self.invalid_machine_sid_calls
                    .set(self.invalid_machine_sid_calls.get() + 1);
                return 87;
            }
            let Some(buffer) = buffer else {
                self.null_probe_calls.set(self.null_probe_calls.get() + 1);
                *length = 0;
                return 87;
            };
            if let Some(status) = self
                .native_errors
                .get(&(product_code.to_string(), property.to_string()))
            {
                return *status;
            }
            let value = self.value(product_code, property);
            if value.len() >= buffer.len() {
                *length = value.len() as u32;
                return ERROR_MORE_DATA.0;
            }
            buffer[..value.len()].copy_from_slice(&value);
            buffer[value.len()] = 0;
            *length = value.len() as u32;
            0
        }
    }

    fn product_code(index: usize) -> String {
        format!("{{00000000-0000-0000-0000-{index:012}}}")
    }

    fn msi_coverage(products: MsiProducts) -> crate::inventory::basic::Coverage {
        let mut records = Vec::new();
        let mut budget = SoftwareBudget::default();
        append_msi_products_with_status(products, &mut records, &mut budget)
    }

    #[test]
    fn failed_null_sizing_probe_does_not_lose_six_direct_buffer_products() {
        let provider = FakeProvider::new((0..6).map(product_code).collect());
        let products = collect_products_with(&provider);

        assert_eq!(provider.null_probe_calls.get(), 0);
        assert_eq!(provider.invalid_machine_sid_calls.get(), 0);
        assert!(provider.seen_user_sids.borrow().iter().all(Option::is_none));
        assert_eq!(products.native_status, None);
        assert_eq!(products.products.len(), 6);
        assert!(products.products.iter().all(Result::is_ok));
        let coverage = msi_coverage(products);
        assert_eq!(coverage.records, 6);
        assert_eq!(coverage.errors, 0);
        assert_eq!(coverage.status, "complete");
        assert_eq!(coverage.native_status, None);
        let coverage = serde_json::to_value(coverage).unwrap();
        assert_eq!(coverage["failures"], serde_json::json!([]));
        assert_eq!(coverage["failures_dropped"], 0);
    }

    #[test]
    fn native_product_state_property_reads_six_machine_products_with_null_sids() {
        let mut provider = FakeProvider::new((0..6).map(product_code).collect());
        for index in 0..6 {
            provider.native_errors.insert(
                (product_code(index), "InstallState".to_string()),
                1608,
            );
        }
        let products = collect_products_with(&provider);

        assert_eq!(provider.invalid_machine_sid_calls.get(), 0);
        assert!(provider.seen_user_sids.borrow().iter().all(Option::is_none));
        assert_eq!(products.native_status, None);
        assert!(products.failures.is_empty());
        assert_eq!(products.failures_dropped, 0);
        assert_eq!(products.products.len(), 6);
        assert!(products.products.iter().all(Result::is_ok));
        let coverage = msi_coverage(products);
        assert_eq!(coverage.records, 6);
        assert_eq!(coverage.errors, 0);
        assert_eq!(coverage.status, "complete");
        assert_eq!(coverage.native_status, None);
    }

    #[test]
    fn legacy_machine_sid_status87_retry_yields_six_complete_records() {
        let provider = FakeProvider::default();
        let products = (0..6)
            .map(|index| {
                let product_code = product_code(index);
                let read = |property| {
                    product_string(
                        &provider,
                        &product_code,
                        Some("S-1-1-0"),
                        MSIINSTALLCONTEXT_MACHINE,
                        property,
                    )
                    .unwrap()
                };
                let install_state = read(MsiProperty::InstallState).parse::<u32>().unwrap();
                Ok(MsiProductRecord {
                    name: read(MsiProperty::InstalledProductName),
                    version: read(MsiProperty::VersionString),
                    vendor: read(MsiProperty::Publisher),
                    reference: product_code,
                    install_state,
                })
            })
            .collect::<Vec<_>>();

        assert_eq!(provider.invalid_machine_sid_calls.get(), 24);
        let seen_user_sids = provider.seen_user_sids.borrow();
        assert_eq!(seen_user_sids.len(), 48);
        assert!(seen_user_sids
            .chunks_exact(2)
            .all(|calls| { calls[0].as_deref() == Some("S-1-1-0") && calls[1].is_none() }));
        drop(seen_user_sids);
        let coverage = msi_coverage(MsiProducts {
            local_fallback: false,
            products,
            native_status: None,
            failures: Vec::new(),
            failures_dropped: 0,
        });
        assert_eq!(coverage.records, 6);
        assert_eq!(coverage.errors, 0);
        assert_eq!(coverage.status, "complete");
    }

    #[test]
    fn user_context_queries_use_the_sid_returned_by_enumeration() {
        let mut provider = FakeProvider::new(vec![product_code(0)]);
        provider.context =
            windows::Win32::System::ApplicationInstallationAndServicing::MSIINSTALLCONTEXT_USERUNMANAGED;
        provider.enumerated_sid = "S-1-5-21-4242".to_string();
        let products = collect_products_with(&provider);

        assert_eq!(products.products.len(), 1);
        assert!(products.products[0].is_ok());
        assert!(provider
            .seen_user_sids
            .borrow()
            .iter()
            .all(|sid| sid.as_deref() == Some("S-1-5-21-4242")));
    }

    #[test]
    fn direct_buffer_reads_grow_on_more_data_without_a_sizing_probe() {
        let mut provider = FakeProvider::default();
        let expected = "n".repeat(300);
        provider.set_value(
            "product",
            "InstalledProductName",
            expected.encode_utf16().collect(),
        );

        let value = product_string(
            &provider,
            "product",
            Some("S-1-1-0"),
            MSIINSTALLCONTEXT::default(),
            MsiProperty::InstalledProductName,
        )
        .unwrap();
        assert_eq!(value, expected);
        assert_eq!(provider.null_probe_calls.get(), 0);
    }

    #[test]
    fn property_status_is_numeric_and_product_failure_does_not_stop_enumeration() {
        let mut provider = FakeProvider::new(vec![product_code(0), product_code(1)]);
        provider
            .native_errors
            .insert((product_code(0), "State".to_string()), 87);
        let products = collect_products_with(&provider);

        assert_eq!(products.native_status, None);
        assert_eq!(products.products.len(), 2);
        assert_eq!(provider.invalid_machine_sid_calls.get(), 0);
        assert_eq!(provider.seen_user_sids.borrow().len(), 5);
        assert!(provider.seen_user_sids.borrow().iter().all(Option::is_none));
        assert_eq!(
            products.failures,
            vec![MsiFailure {
                property: MsiProperty::InstallState,
                native_status: 87,
            }]
        );
        assert_eq!(products.failures_dropped, 0);
        assert_eq!(
            products.products[0].as_ref().unwrap_err(),
            "MSI property InstallState failed with native status 87"
        );
        assert!(products.products[1].is_ok());
        let coverage = msi_coverage(products);
        assert_eq!(coverage.records, 1);
        assert_eq!(coverage.errors, 1);
        assert_eq!(coverage.status, "partial");
    }

    #[test]
    fn native_failure_diagnostics_are_capped_without_reducing_authoritative_errors() {
        let mut provider = FakeProvider::new((0..40).map(product_code).collect());
        for index in 0..40 {
            provider.native_errors.insert(
                (product_code(index), "State".to_string()),
                1000 + index as u32,
            );
        }
        let products = collect_products_with(&provider);
        assert_eq!(products.products.len(), 40);
        assert_eq!(products.failures.len(), 32);
        assert_eq!(products.failures_dropped, 8);
        assert_eq!(products.native_status, None);
        let coverage = msi_coverage(products);
        assert_eq!(coverage.errors, 40);
        assert_eq!(coverage.records, 0);
        assert_eq!(coverage.status, "unavailable");
        let coverage = serde_json::to_value(coverage).unwrap();
        assert_eq!(coverage["failures"].as_array().unwrap().len(), 32);
        assert_eq!(coverage["failures_dropped"], 8);
    }

    #[test]
    fn invalid_utf16_and_oversize_growth_are_rejected() {
        let mut provider = FakeProvider::default();
        provider.set_value("invalid", "InstalledProductName", vec![0xD800]);
        provider.set_value(
            "oversize",
            "InstalledProductName",
            vec![0x0041; MAX_MSI_VALUE_UNITS + 1],
        );

        let invalid = product_string(
            &provider,
            "invalid",
            Some("S-1-1-0"),
            MSIINSTALLCONTEXT::default(),
            MsiProperty::InstalledProductName,
        )
        .unwrap_err();
        let oversize = product_string(
            &provider,
            "oversize",
            Some("S-1-1-0"),
            MSIINSTALLCONTEXT::default(),
            MsiProperty::InstalledProductName,
        )
        .unwrap_err();
        assert_eq!(invalid.message, "invalid MSI UTF-16 value");
        assert_eq!(oversize.message, "MSI value exceeds the size limit");
        assert!(invalid.failure.is_none());
        assert!(oversize.failure.is_none());
        assert_eq!(provider.null_probe_calls.get(), 0);
    }

    #[test]
    fn first_all_users_denial_keeps_local_products_and_the_permission_error() {
        let mut provider = FakeProvider::new(vec![product_code(0), product_code(1)]);
        provider.enumeration_error = Some((0, 5));
        provider.allow_current_user = true;
        let products = collect_products_with(&provider);
        assert_eq!(*provider.enumerations.borrow(), [(0, true), (0, false), (1, false), (2, false)]);
        let coverage = msi_coverage(products);
        assert_eq!(coverage.status, "partial");
        assert_eq!(coverage.records, 2);
        assert_eq!(coverage.errors, 1);
        assert_eq!(coverage.native_status, Some(5));
        let raw = serde_json::to_value(coverage).unwrap();
        assert_eq!(raw["scope"], "machine/current-user");
        assert_eq!(raw["fallback"], "MsiEnumProductsExW");
    }

    #[test]
    fn an_empty_local_view_does_not_prove_a_complete_machine_inventory() {
        let mut provider = FakeProvider::default();
        provider.enumeration_error = Some((0, 5));
        provider.allow_current_user = true;
        let coverage = msi_coverage(collect_products_with(&provider));
        assert_eq!(*provider.enumerations.borrow(), [(0, true), (0, false)]);
        assert_eq!(coverage.status, "unavailable");
        assert_eq!(coverage.native_status, Some(5));
        assert_eq!(coverage.errors, 1);
    }

    #[test]
    fn no_restart_after_a_partial_enumeration_or_non_permission_error() {
        for (at, code) in [(1, 5), (0, 87)] {
            let mut provider = FakeProvider::new(vec![product_code(0), product_code(1)]);
            provider.enumeration_error = Some((at, code));
            provider.allow_current_user = true;
            let coverage = msi_coverage(collect_products_with(&provider));
            assert_eq!(coverage.records, at as usize);
            assert_eq!(coverage.native_status, Some(code));
            assert!(provider.enumerations.borrow().iter().all(|(_, all)| *all));
            let raw = serde_json::to_value(coverage).unwrap();
            assert!(raw.get("scope").is_none());
            assert!(raw.get("fallback").is_none());
        }
    }

    #[test]
    fn enumeration_status_is_distinct_and_zero_record_errors_are_unavailable() {
        let mut provider = FakeProvider::new(vec![product_code(0), product_code(1)]);
        provider.enumeration_error = Some((1, 5));
        let products = collect_products_with(&provider);
        assert_eq!(products.native_status, Some(5));
        assert!(products.failures.is_empty());
        assert_eq!(products.failures_dropped, 0);
        assert_eq!(products.products.len(), 2);
        assert!(products.products[0].is_ok());
        assert!(products.products[1].is_err());
        let coverage = msi_coverage(products);
        assert_eq!(coverage.records, 1);
        assert_eq!(coverage.errors, 1);
        assert_eq!(coverage.status, "partial");
        assert_eq!(coverage.native_status, Some(5));

        let mut provider = FakeProvider::default();
        provider.enumeration_error = Some((0, 5));
        let coverage = msi_coverage(collect_products_with(&provider));
        assert_eq!(coverage.records, 0);
        assert_eq!(coverage.errors, 1);
        assert_eq!(coverage.status, "unavailable");
        assert_eq!(coverage.native_status, Some(5));
    }
}
