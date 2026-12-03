//! Allocation-free discovery constructor validates declared storage and never writes it.
use openiec61850_mms::{runner::*, services::*, variable_access::type_description::TypeLimits};
#[test]
fn fresh_scope_class_and_storage_limits_are_explicit() {
    for case in 0..5 {
        let mut names = [CallerNameListSlot::EMPTY; 2];
        let mut bytes = [0x55; 8];
        let mut schema_bytes = [[0x66; 64]; 2];
        let mut schemas = schema_bytes
            .each_mut()
            .map(|bytes| CallerMmsSchemaSlot::new(bytes));
        let scan = CallerNameListScan::new(
            if case == 0 {
                ObjectClass::Domain
            } else {
                ObjectClass::NamedVariable
            },
            ObjectScope::VmdSpecific,
            CallerNameListScanLimits {
                max_identifiers: 2,
                max_name_bytes: 8,
                ..CallerNameListScanLimits::default()
            },
            50,
            &mut names,
            &mut bytes,
        )
        .unwrap();
        let mut limits = CallerMmsDiscoveryLimits {
            max_attribute_bytes: 64,
            max_total_attribute_bytes: 128,
            ..CallerMmsDiscoveryLimits::default()
        };
        match case {
            2 => limits.max_attribute_bytes = 65,
            3 => limits.max_attribute_bytes = 0,
            4 => {
                limits.types = TypeLimits {
                    max_depth: 0,
                    ..TypeLimits::default()
                }
            }
            _ => {}
        }
        assert!(
            CallerMmsDiscoveryPlan::new(
                scan,
                if case == 1 {
                    &mut schemas[..1]
                } else {
                    &mut schemas
                },
                limits
            )
            .is_err()
        );
        assert_eq!(bytes, [0x55; 8]);
        assert_eq!(names, [CallerNameListSlot::EMPTY; 2]);
        assert_eq!(schema_bytes, [[0x66; 64]; 2]);
    }
}

#[test]
fn batch_constructor_checks_scopes_deadlines_and_aggregate_policy_without_writes() {
    for case in 0..10 {
        let mut name_slots = [[CallerNameListSlot::EMPTY; 1]; 2];
        let mut name_bytes = [[0x55; 8]; 2];
        let mut schema_bytes = [[0x66; 64]; 2];
        let [bytes0, bytes1] = &mut schema_bytes;
        let mut schemas0 = [CallerMmsSchemaSlot::new(bytes0)];
        let mut schemas1 = [CallerMmsSchemaSlot::new(bytes1)];
        let [slots0, slots1] = &mut name_slots;
        let [names0, names1] = &mut name_bytes;
        let mut plans = [
            CallerMmsDiscoveryPlan::new(
                CallerNameListScan::new(
                    ObjectClass::NamedVariable,
                    ObjectScope::DomainSpecific(b"LD0"),
                    CallerNameListScanLimits {
                        max_identifiers: 1,
                        max_name_bytes: 8,
                        ..CallerNameListScanLimits::default()
                    },
                    50,
                    slots0,
                    names0,
                )
                .unwrap(),
                &mut schemas0,
                CallerMmsDiscoveryLimits {
                    max_attribute_bytes: 64,
                    ..CallerMmsDiscoveryLimits::default()
                },
            )
            .unwrap(),
            CallerMmsDiscoveryPlan::new(
                CallerNameListScan::new(
                    ObjectClass::NamedVariable,
                    ObjectScope::DomainSpecific(if case == 0 { b"LD0" } else { b"LD1" }),
                    CallerNameListScanLimits {
                        max_identifiers: 1,
                        max_name_bytes: 8,
                        ..CallerNameListScanLimits::default()
                    },
                    if case == 1 { 51 } else { 50 },
                    slots1,
                    names1,
                )
                .unwrap(),
                &mut schemas1,
                CallerMmsDiscoveryLimits {
                    max_attribute_bytes: 64,
                    ..CallerMmsDiscoveryLimits::default()
                },
            )
            .unwrap(),
        ];
        let mut limits = CallerMmsDiscoveryBatchLimits::default();
        match case {
            3 => limits.max_scopes = 1,
            4 => limits.max_pages = 0,
            5 => limits.max_identifiers = 0,
            6 => limits.max_name_bytes = 0,
            7 => limits.max_attribute_bytes = 0,
            8 => limits.max_name_comparisons = 0,
            _ => {}
        }
        let batch = CallerMmsDiscoveryBatch::new(
            if case == 2 {
                &mut plans[..0]
            } else {
                &mut plans
            },
            50,
            limits,
        );
        if case == 9 {
            let batch = batch.unwrap();
            assert_eq!(batch.scope_count(), 2);
            assert_eq!(batch.deadline_ms(), 50);
            assert_eq!(batch.usage(), CallerMmsDiscoveryBatchUsage::default());
            assert!(batch.variable(0, 0).is_err());
        } else {
            assert!(batch.is_err());
        }
        assert_eq!(name_slots, [[CallerNameListSlot::EMPTY; 1]; 2]);
        assert_eq!(name_bytes, [[0x55; 8]; 2]);
        assert_eq!(schema_bytes, [[0x66; 64]; 2]);
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "declared automatic-domain storage and query policy validation must leave every caller arena intact"
)]
fn automatic_domain_constructor_validates_declared_identity_storage_and_catalog() {
    for case in 0..9 {
        let mut name_slots = [[CallerNameListSlot::EMPTY; 1]; 2];
        let mut name_bytes = [[0x55; 8]; 2];
        let mut schema_bytes = [[0x66; 64]; 2];
        let [bytes0, bytes1] = &mut schema_bytes;
        let mut schemas0 = [CallerMmsSchemaSlot::new(bytes0)];
        let mut schemas1 = [CallerMmsSchemaSlot::new(bytes1)];
        let [slots0, slots1] = &mut name_slots;
        let [names0, names1] = &mut name_bytes;
        let mut domain_bytes = [[0x77; 8]; 2];
        let [domain0, domain1] = &mut domain_bytes;
        let scan0 = CallerNameListScan::new(
            ObjectClass::NamedVariable,
            ObjectScope::VmdSpecific,
            CallerNameListScanLimits {
                max_identifiers: 1,
                max_name_bytes: 8,
                ..CallerNameListScanLimits::default()
            },
            if case == 5 { 51 } else { 50 },
            slots0,
            names0,
        )
        .unwrap();
        let scan1 = CallerNameListScan::new(
            ObjectClass::NamedVariable,
            ObjectScope::VmdSpecific,
            CallerNameListScanLimits {
                max_identifiers: 1,
                max_name_bytes: 8,
                ..CallerNameListScanLimits::default()
            },
            50,
            slots1,
            names1,
        )
        .unwrap();
        let policy = CallerMmsDiscoveryLimits {
            max_attribute_bytes: 64,
            ..CallerMmsDiscoveryLimits::default()
        };
        let mut plans = [
            CallerMmsDiscoveryPlan::new_domain(scan0, &mut schemas0, domain0, policy).unwrap(),
            if case == 6 {
                CallerMmsDiscoveryPlan::new(scan1, &mut schemas1, policy)
            } else {
                CallerMmsDiscoveryPlan::new_domain(scan1, &mut schemas1, domain1, policy)
            }
            .unwrap(),
        ];
        let mut catalog_slots = [CallerNameListSlot::EMPTY; 3];
        let mut catalog_bytes = [0x88; 24];
        let mut catalog = CallerNameListScan::new(
            if case == 0 {
                ObjectClass::NamedVariable
            } else {
                ObjectClass::Domain
            },
            if case == 1 {
                ObjectScope::AssociationSpecific
            } else {
                ObjectScope::VmdSpecific
            },
            CallerNameListScanLimits {
                max_identifiers: if case == 3 { 3 } else { 2 },
                max_name_bytes: 24,
                page: NameListLimits {
                    max_identifiers: 2,
                    max_identifier_length: if case == 4 { 9 } else { 8 },
                },
                ..CallerNameListScanLimits::default()
            },
            50,
            &mut catalog_slots,
            &mut catalog_bytes,
        )
        .unwrap();
        if case == 2 {
            let mut response = [0; 64];
            let len =
                encode_get_name_list_response_into(1, &[b"LD0"], true, &mut response).unwrap();
            catalog.accept_response(1, 1, &response[..len]).unwrap();
        }
        if case == 8 {
            assert!(
                CallerMmsDiscoveryBatch::new(
                    &mut plans,
                    50,
                    CallerMmsDiscoveryBatchLimits::default()
                )
                .is_err()
            );
        }
        let batch = CallerMmsDiscoveryBatch::discover_domains(
            catalog,
            &mut plans,
            CallerMmsDiscoveryBatchLimits {
                max_scopes: if case == 7 { 1 } else { 2 },
                ..CallerMmsDiscoveryBatchLimits::default()
            },
        );
        if case == 8 {
            let batch = batch.unwrap();
            assert!(batch.discovering_domains());
            assert_eq!(batch.scope_count(), 0);
            assert_eq!(batch.scope(0), None);
            assert_eq!(batch.variable_count(0), None);
        } else {
            assert!(batch.is_err());
        }
        assert_eq!(domain_bytes, [[0x77; 8]; 2]);
        assert_eq!(name_slots, [[CallerNameListSlot::EMPTY; 1]; 2]);
        assert_eq!(name_bytes, [[0x55; 8]; 2]);
        assert_eq!(schema_bytes, [[0x66; 64]; 2]);
    }
}
