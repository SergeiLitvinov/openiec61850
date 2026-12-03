//! Count the Rust offline-plan bridge with the existing integration allocator; no new C API.
#[path = "named_lcb_transaction.rs"]
mod transaction;
use super::no_alloc;
use openiec61850_mms::{
    data::DataLimits,
    server::*,
    variable_access::{ObjectName, type_description::*},
};
use openiec61850_scl::{
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
use openiec61850_server::{
    fixed_model::{CallerDataSetPlanError, CallerDataSetPlanLimits},
    scl_model::*,
};

#[test]
fn scl_plan_inspection_schema_refusal_and_original_registration_allocate_nothing() {
    let input = include_bytes!("../../../openiec61850-scl/tests/fixtures/v1/ed2_0.icd");
    let plan = caller_data_set_plan_from_document(
        input,
        SclCallerDataSetPlanRequest {
            kind: DocumentKind::Icd,
            policy: CompatibilityPolicy::Exact(SclEdition::Edition2_0),
            selection: SclServerSelection {
                ied_name: "TestIED",
                access_point_name: "AP1",
            },
            reference: "TestIEDLD0/LLN0$events",
            vendor: b"v",
            model: b"m",
            revision: b"r",
            build_limits: SclBuildLimits::default(),
            plan_limits: CallerDataSetPlanLimits::default(),
        },
    )
    .unwrap();
    let definition = no_alloc(|| plan.definition()).unwrap();
    let boolean = BorrowedTypeDescription::Boolean;
    let mut bytes = [0; 256];
    let mut slots = [CallerNamedListSlot::new(&mut bytes)];
    let mut registry =
        CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
    registry.enable_bindings(1201).unwrap();
    for typed in [false, true] {
        let mut bytes = [0x83, 1, 0xff];
        let value = CallerMmsValue::attach(
            &mut bytes,
            3,
            typed.then(|| BorrowedType::from_node(&boolean)),
            DataLimits::default(),
            TypeLimits::default(),
        )
        .unwrap();
        let name = ObjectName::DomainSpecific {
            domain_id: b"TestIEDLD0",
            item_id: b"LLN0$ST$Mod$stVal",
        };
        let mut rows = [CallerMmsVariable::new(name, value, true)];
        let model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
        let result =
            no_alloc(|| plan.install(&model, &mut registry, CallerMmsReadLimits::default()));
        if typed {
            let identity = result.unwrap();
            assert_eq!(
                (identity.namespace, identity.slot, identity.generation),
                (1201, 0, 1)
            );
            let bound = no_alloc(|| registry.bind(identity, 9)).unwrap();
            assert_eq!(bound.list().definition, definition);
            assert!(!bound.list().deletable);
        } else {
            assert_eq!(
                result,
                Err(CallerDataSetPlanError::TargetSchema { index: 0 })
            );
            assert!(registry.is_empty());
        }
        assert_eq!(model.get(name).unwrap().encoded(), [0x83, 1, 0xff]);
    }
}
