//! Original SCL declarations through shared target verification and actual enhanced CO admission.
#![allow(
    clippy::too_many_lines,
    reason = "One scenario keeps complete source-to-target command admission together"
)]
use super::*;
use crate::scl_model::{
    SclBuildLimits, SclCallerControlPlanRequest, SclServerSelection,
    caller_control_plan_from_document, fixed_model_from_document,
};
use alloc::{string::String, vec::Vec};
use openiec61850_mms::{
    data::{
        BorrowedData, BorrowedDataValues, DataLimits, decode_data_borrowed_with_limits,
        encode_data_into_with_limits,
    },
    runner::BorrowedMmsRequest,
    server::control::*,
    server::control_service::*,
    server::*,
    variable_access::{type_description::*, *},
};
use openiec61850_scl::{
    generator::GeneratorLimits,
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
struct Permit;
impl ControlServicePolicy for Permit {
    fn authorize(&mut self, _: ControlAccessRequest<'_>) -> bool {
        true
    }
}

const SOURCE: &[u8] =
    include_bytes!("../../../../openiec61850-scl/tests/fixtures/server/caller_control.icd");
fn request() -> SclCallerControlPlanRequest<'static> {
    SclCallerControlPlanRequest {
        kind: DocumentKind::Icd,
        policy: CompatibilityPolicy::Exact(SclEdition::Edition2_0),
        selection: SclServerSelection {
            ied_name: "I",
            access_point_name: "A",
        },
        reference: "GRID/PCSWI1$CO$Pos$Oper",
        vendor: b"v",
        model: b"m",
        revision: b"r",
        build_limits: SclBuildLimits::default(),
        plan_limits: CallerControlPlanLimits::default(),
    }
}
fn source(bytes: &[u8]) -> FixedMmsModel {
    let r = request();
    fixed_model_from_document(
        bytes,
        r.kind,
        r.policy,
        r.selection,
        r.vendor,
        r.model,
        r.revision,
        r.build_limits,
    )
    .unwrap()
}
fn target(
    plan: &CallerControlPlan,
    source: &FixedMmsModel,
    mutation: u8,
    test: impl FnOnce(&mut CallerMmsModel<'_, '_, '_, '_>),
) {
    let declarations = plan.attributes().collect::<Vec<_>>();
    let mut values = Vec::new();
    let mut lengths = Vec::new();
    for row in &declarations {
        let AccessResult::Success(value) = source.read_local(&VariableSpecification {
            name: row.name,
            alternate_access: None,
        }) else {
            panic!("source row")
        };
        let mut bytes = Vec::new();
        openiec61850_mms::data::encode_data(&value, &mut bytes).unwrap();
        lengths.push(bytes.len());
        bytes.resize(512, 0);
        values.push(bytes);
    }
    let altered = encode_schema(&TypeDescription::Integer(16));
    let mut rows = declarations
        .iter()
        .zip(&mut values)
        .zip(lengths)
        .map(|((row, bytes), length)| {
            let schema = if mutation == 1 && row.role == ControlBindingRole::Model {
                altered.as_slice()
            } else {
                row.encoded_type
            };
            CallerMmsVariable::new(
                row.name,
                CallerMmsValue::attach(
                    bytes,
                    length,
                    Some(decode_type_borrowed(schema, TypeLimits::default()).unwrap()),
                    DataLimits::default(),
                    TypeLimits::default(),
                )
                .unwrap(),
                mutation == 2 && row.role == ControlBindingRole::Operate,
            )
        })
        .collect::<Vec<_>>();
    let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    test(&mut model);
}
fn encode_schema(schema: &TypeDescription) -> Vec<u8> {
    let mut result = Vec::new();
    encode_type(schema, TypeLimits::default(), &mut result).unwrap();
    result
}
#[test]
fn scl_instance_mode_and_original_schemas_produce_real_caller_control() {
    for number in 1..=4 {
        let input = String::from_utf8(SOURCE.to_vec())
            .unwrap()
            .replace("<Val>4</Val>", &alloc::format!("<Val>{number}</Val>"));
        let source = source(input.as_bytes());
        let plan = caller_control_plan_from_document(input.as_bytes(), request()).unwrap();
        assert_eq!(plan.reference(), request().reference);
        assert_eq!(
            plan.attributes().len(),
            if number == 1 || number == 3 { 3 } else { 4 }
        );
        target(&plan, &source, 0, |model| {
            let mut references = [0; 256];
            let binding = plan.bind(model, &mut references).unwrap();
            assert_eq!(binding.oper_reference, request().reference);
            assert_eq!(
                binding.oper,
                ObjectName::DomainSpecific {
                    domain_id: b"GRID",
                    item_id: b"PCSWI1$CO$Pos$Oper"
                }
            );
            let mut value = [0; 64];
            let mut origin = [0; 64];
            let mut selection = [0; 512];
            let mut accepted = [0; 512];
            let mut information = [0; 1024];
            let mut endpoint = CallerMmsControlService::new(
                binding,
                model,
                CallerControlObject::new(
                    ControlPolicy {
                        model: plan.mode(),
                        ..ControlPolicy::default()
                    },
                    &mut value,
                    &mut origin,
                ),
                ControlServiceBuffers {
                    selection: &mut selection,
                    accepted: &mut accepted,
                    information: &mut information,
                },
                plan.limits().service,
                ControlFailureProfile { error: 1 },
            )
            .unwrap();
            let initial = model.get(binding.oper).unwrap().value().unwrap();
            let BorrowedData::Structure(fields) = initial else {
                panic!("command")
            };
            let mut command = fields.iter().collect::<Vec<_>>();
            command[0] = BorrowedData::Boolean(true);
            let mut bytes = [0; 512];
            let length = encode_data_into_with_limits(
                BorrowedData::Structure(BorrowedDataValues::from_slice(&command)),
                DataLimits::default(),
                &mut bytes,
            )
            .unwrap();
            let command =
                decode_data_borrowed_with_limits(&bytes[..length], DataLimits::default()).unwrap();
            let mut policy = Permit;
            let mut calls = 0;
            let mut actuator = |op: CallerControlOperation<'_>| {
                assert_eq!(op.value, BorrowedData::Boolean(true));
                calls += 1;
                Ok::<(), u16>(())
            };
            let owner = CallerMmsReportAssociation {
                id: 7,
                generation: 1,
            };
            let mut scratch = [0; 512];
            let mut candidate = [0; 512];
            let mut candidates = [CallerMmsWriteBuffer::new(&mut candidate)];
            let mut reply = [0; 1024];
            let mut dispatch = ControlDispatch {
                association: owner,
                now: 0,
                max_response_bytes: 1024,
                policy: &mut policy,
                handler: &mut actuator,
                value: &mut scratch,
                candidates: &mut candidates,
            };
            if let Some(sbo) = binding.sbo {
                endpoint
                    .handle(
                        model,
                        1,
                        BorrowedMmsRequest::Read(BorrowedReadRequest {
                            specification_with_result: false,
                            variables: BorrowedVariableAccess::ListOfVariables(
                                BorrowedVariables::from_names(&[sbo]),
                            ),
                        }),
                        &mut dispatch,
                        &mut reply,
                    )
                    .unwrap();
            }
            if let Some(sbow) = binding.sbow {
                endpoint
                    .handle(
                        model,
                        2,
                        BorrowedMmsRequest::Write(BorrowedWriteRequest {
                            variables: BorrowedVariableAccess::ListOfVariables(
                                BorrowedVariables::from_names(&[sbow]),
                            ),
                            values: BorrowedDataValues::from_slice(&[command]),
                        }),
                        &mut dispatch,
                        &mut reply,
                    )
                    .unwrap();
            }
            endpoint
                .handle(
                    model,
                    3,
                    BorrowedMmsRequest::Write(BorrowedWriteRequest {
                        variables: BorrowedVariableAccess::ListOfVariables(
                            BorrowedVariables::from_names(&[binding.oper]),
                        ),
                        values: BorrowedDataValues::from_slice(&[command]),
                    }),
                    &mut dispatch,
                    &mut reply,
                )
                .unwrap();
            assert_eq!(calls, 1);
            if number >= 3 {
                endpoint
                    .complete(
                        model,
                        owner,
                        0,
                        CommandTermination::Success,
                        BorrowedVariables::from_names(&[]),
                        BorrowedDataValues::from_slice(&[]),
                        &mut [],
                    )
                    .unwrap();
                assert!(endpoint.information(owner).is_some());
            }
        });
    }
}
#[test]
fn target_shape_rights_and_configuration_refuse_before_binding_and_generation_is_bounded() {
    let source = source(SOURCE);
    let plan = caller_control_plan_from_document(SOURCE, request()).unwrap();
    for mutation in [1, 2] {
        target(&plan, &source, mutation, |model| {
            let mut references = [0xa5; 256];
            assert!(plan.bind(model, &mut references).is_err());
            assert_eq!(references, [0xa5; 256]);
        });
    }
    target(&plan, &source, 0, |model| {
        model
            .update_process_atomic(&[CallerMmsWrite {
                name: ObjectName::DomainSpecific {
                    domain_id: b"GRID",
                    item_id: b"PCSWI1$CF$Pos$ctlModel",
                },
                value: BorrowedData::Integer(3),
            }])
            .unwrap();
        let mut references = [0xa5; 256];
        assert!(plan.bind(model, &mut references).is_err());
        assert_eq!(references, [0xa5; 256]);
    });
    let generated = plan
        .generate_rust_source(GeneratorLimits::default())
        .unwrap();
    assert!(generated.contains("ControlBindingRole::SelectWithValue"));
    assert!(!generated.contains("openiec61850_server"));
    assert!(
        plan.generate_rust_source(GeneratorLimits {
            max_output_size: generated.len() - 1,
        })
        .is_err()
    );
    assert_eq!(
        plan.generate_rust_source(GeneratorLimits {
            max_output_size: generated.len(),
        })
        .unwrap(),
        generated
    );
    let mut req = request();
    req.plan_limits.maximum_source_bytes = 1;
    assert!(caller_control_plan_from_document(SOURCE, req).is_err());
    let mut req = request();
    req.selection.access_point_name = "missing";
    assert!(caller_control_plan_from_document(SOURCE, req).is_err());
    let mut req = request();
    req.reference = "GRID/PCSWI2$CO$Pos$Oper";
    assert!(caller_control_plan_from_document(SOURCE, req).is_err());
    let broken = String::from_utf8(SOURCE.to_vec())
        .unwrap()
        .replace("type=\"O\"", "type=\"unknown\"");
    assert!(caller_control_plan_from_document(broken.as_bytes(), request()).is_err());
}
