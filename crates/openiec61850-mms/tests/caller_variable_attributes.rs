//! Exact retained node/wire schemas, whole-response preflight and separate metadata permission.
use openiec61850_mms::{
    data::*,
    server::*,
    variable_access::{
        ObjectName, VariableAccessError,
        type_description::{self, *},
    },
};
const NAME: ObjectName<'static> = ObjectName::DomainSpecific {
    domain_id: b"LD0",
    item_id: b"x",
};
#[derive(Default)]
struct Policy {
    calls: usize,
    permit: bool,
}
impl CallerMmsModelDirectoryPolicy for Policy {
    fn authorize_variable_attributes(
        &mut self,
        access: CallerMmsVariableAttributesAccess<'_>,
    ) -> bool {
        assert_eq!(access.request.name, NAME);
        assert_eq!(access.request.association, 7);
        assert_eq!(access.model_index, 0);
        assert!(!access.attributes.deletable);
        assert!(access.encoded_size > 0);
        self.calls += 1;
        self.permit
    }
}
fn request() -> CallerMmsVariableAttributesRequest<'static> {
    CallerMmsVariableAttributesRequest {
        invoke_id: 129,
        name: NAME,
        association: 7,
    }
}
fn fixture(
    schema: Option<BorrowedType<'_>>,
    value: BorrowedData<'_>,
    test: impl FnOnce(&CallerMmsModel<'_, '_, '_, '_>),
) {
    let mut bytes = [0x55; 128];
    let length = encode_data_into(value, &mut bytes).unwrap();
    let mut rows = [CallerMmsVariable::new(
        NAME,
        CallerMmsValue::attach(
            &mut bytes,
            length,
            schema,
            DataLimits::default(),
            TypeLimits::default(),
        )
        .unwrap(),
        true,
    )];
    let model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
    test(&model);
}
#[test]
fn complete_response_preflight_preserves_output_for_node_and_wire_schemas() {
    let integer = BorrowedTypeDescription::Integer(16);
    let boolean = BorrowedTypeDescription::Boolean;
    let array = BorrowedTypeDescription::Array {
        count: 2,
        element: BorrowedType::from_node(&boolean),
    };
    let components = [
        BorrowedTypeComponent {
            name: Some(b"count"),
            description: BorrowedType::from_node(&integer),
        },
        BorrowedTypeComponent {
            name: Some(b"flags"),
            description: BorrowedType::from_node(&array),
        },
    ];
    let structure =
        BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&components));
    let schema = BorrowedType::from_node(&structure);
    let flags = [BorrowedData::Boolean(true), BorrowedData::Boolean(false)];
    let fields = [
        BorrowedData::Integer(5),
        BorrowedData::Array(BorrowedDataValues::from_slice(&flags)),
    ];
    let value = BorrowedData::Structure(BorrowedDataValues::from_slice(&fields));
    let mut encoded_type = [0; 128];
    let n = encode_type_into(schema, TypeLimits::default(), &mut encoded_type).unwrap();
    let wire_schema = decode_type_borrowed(&encoded_type[..n], TypeLimits::default()).unwrap();
    for schema in [schema, wire_schema] {
        fixture(Some(schema), value, |model| {
            let expected = BorrowedVariableAttributes {
                deletable: false,
                description: schema,
            };
            let mut encoded = [0; 128];
            let required = type_description::encode_response_into(
                129,
                expected,
                TypeLimits::default(),
                &mut encoded,
            )
            .unwrap();
            let limits = CallerMmsVariableAttributesLimits::default();
            let mut policy = Policy::default();
            for capacity in 0..required {
                let mut output = [0x66; 128];
                assert!(
                    model
                        .encode_variable_attributes_authorized_into(
                            request(),
                            limits,
                            &mut policy,
                            &mut output[..capacity]
                        )
                        .is_err()
                );
                assert_eq!(output, [0x66; 128]);
                assert_eq!(policy.calls, 0);
            }
            let mut output = [0x66; 128];
            assert_eq!(
                model.encode_variable_attributes_authorized_into(
                    request(),
                    limits,
                    &mut policy,
                    &mut output
                ),
                Err(CallerMmsVariableAttributesError::AccessDenied)
            );
            assert_eq!(output, [0x66; 128]);
            assert_eq!(policy.calls, 1);
            policy.permit = true;
            let actual = model
                .encode_variable_attributes_authorized_into(
                    request(),
                    limits,
                    &mut policy,
                    &mut output,
                )
                .unwrap();
            assert_eq!(actual, required);
            assert_eq!(&output[..actual], &encoded[..required]);
            assert!(output[actual..].iter().all(|byte| *byte == 0x66));
            let (id, attrs) = type_description::decode_response_borrowed(
                &output[..actual],
                TypeLimits::default(),
            )
            .unwrap();
            assert_eq!(id, 129);
            assert_eq!(attrs, expected);
            assert_eq!(policy.calls, 2);
        });
    }
}
#[test]
fn missing_schema_is_not_inferred_and_name_permission_never_grants_metadata() {
    struct NamesOnly;
    impl CallerMmsModelDirectoryPolicy for NamesOnly {
        fn authorize_model_directory(&mut self, _: CallerMmsModelDirectoryRequest<'_>) -> bool {
            true
        }
        fn authorize_model_directory_candidate(
            &mut self,
            _: CallerMmsModelDirectoryCandidate<'_>,
        ) -> bool {
            true
        }
    }
    fixture(None, BorrowedData::Integer(1), |model| {
        let mut policy = Policy {
            permit: true,
            ..Policy::default()
        };
        let mut output = [0x66; 128];
        let mut missing = request();
        missing.name = ObjectName::VmdSpecific(b"absent");
        assert_eq!(
            model.encode_variable_attributes_authorized_into(
                missing,
                CallerMmsVariableAttributesLimits::default(),
                &mut policy,
                &mut output
            ),
            Err(CallerMmsVariableAttributesError::NotFound)
        );
        assert_eq!(
            model.encode_variable_attributes_authorized_into(
                request(),
                CallerMmsVariableAttributesLimits::default(),
                &mut policy,
                &mut output
            ),
            Err(CallerMmsVariableAttributesError::MissingSchema)
        );
        assert_eq!(policy.calls, 0);
        assert_eq!(output, [0x66; 128]);
    });
    let schema = BorrowedTypeDescription::Integer(32);
    fixture(
        Some(BorrowedType::from_node(&schema)),
        BorrowedData::Integer(1),
        |model| {
            let mut output = [0x66; 128];
            assert_eq!(
                model.encode_variable_attributes_authorized_into(
                    request(),
                    CallerMmsVariableAttributesLimits::default(),
                    &mut NamesOnly,
                    &mut output
                ),
                Err(CallerMmsVariableAttributesError::AccessDenied)
            );
            assert_eq!(output, [0x66; 128]);
        },
    );
}
#[test]
fn codec_and_explicit_byte_quotas_fail_before_policy_and_preserve_schema() {
    let integer = BorrowedTypeDescription::Integer(32);
    let components = [BorrowedTypeComponent {
        name: Some(b"value"),
        description: BorrowedType::from_node(&integer),
    }];
    let structure =
        BorrowedTypeDescription::Structure(BorrowedTypeComponents::from_slice(&components));
    let schema = BorrowedType::from_node(&structure);
    let fields = [BorrowedData::Integer(1)];
    fixture(
        Some(schema),
        BorrowedData::Structure(BorrowedDataValues::from_slice(&fields)),
        |model| {
            let mut policy = Policy {
                permit: true,
                ..Policy::default()
            };
            let mut output = [0x66; 128];
            for types in [
                TypeLimits {
                    max_depth: 1,
                    ..TypeLimits::default()
                },
                TypeLimits {
                    max_nodes: 1,
                    ..TypeLimits::default()
                },
                TypeLimits {
                    max_identifier_length: 1,
                    ..TypeLimits::default()
                },
                TypeLimits {
                    max_pdu_size: 1,
                    ..TypeLimits::default()
                },
            ] {
                assert!(
                    model
                        .encode_variable_attributes_authorized_into(
                            request(),
                            CallerMmsVariableAttributesLimits {
                                types,
                                ..CallerMmsVariableAttributesLimits::default()
                            },
                            &mut policy,
                            &mut output
                        )
                        .is_err()
                );
                assert_eq!(output, [0x66; 128]);
                assert_eq!(policy.calls, 0);
            }
            assert!(matches!(
                model.encode_variable_attributes_authorized_into(
                    request(),
                    CallerMmsVariableAttributesLimits {
                        max_response_bytes: 1,
                        ..CallerMmsVariableAttributesLimits::default()
                    },
                    &mut policy,
                    &mut output
                ),
                Err(CallerMmsVariableAttributesError::Codec(
                    VariableAccessError::ResourceLimitExceeded {
                        resource: "caller variable attributes response bytes",
                        limit: 1
                    }
                ))
            ));
            assert_eq!(policy.calls, 0);
            assert_eq!(output, [0x66; 128]);
            assert_eq!(model.get(NAME).unwrap().schema(), Some(schema));
        },
    );
}
