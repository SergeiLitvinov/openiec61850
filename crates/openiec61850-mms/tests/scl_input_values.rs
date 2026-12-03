//! Original fixtures for source-constrained schema projection; no normative catalog claim.
#![cfg(feature = "scl")]
use openiec61850_mms::{
    data::BorrowedData,
    ied::scl_values::{InputProjectionLimits, InputValueProjection},
    runner::OwnedData,
    variable_access::type_description::{TypeComponent, TypeDescription as T},
};
use openiec61850_scl::{
    engineering::{
        EngineeringDocument, EngineeringLimits, InputArraySelection, PublisherBinding,
        PublisherBindingLimits, PublisherInput,
    },
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
fn xml() -> String {
    include_str!("../../openiec61850-scl/tests/fixtures/v1/ed2_1.cid").replace("<DataSet name=", r#"<Inputs><ExtRef iedName="TestIED" ldInst="LD0" lnClass="LLN0" doName="Mod" daName="stVal" serviceType="MMS" srcCBName="report"/></Inputs><DataSet name="#)
}
fn binding(xml: &str, selections: &[InputArraySelection]) -> PublisherBinding {
    let graph = EngineeringDocument::parse(
        xml.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap();
    let PublisherInput::Publisher(value) = graph
        .resolve_publisher_bindings_selected(PublisherBindingLimits::default(), selections)
        .unwrap()
        .remove(0)
    else {
        panic!("bound publisher");
    };
    value
}
fn component(name: &str, description: T) -> TypeComponent {
    TypeComponent {
        name: Some(name.as_bytes().to_vec()),
        description,
    }
}
#[test]
fn detailed_projection_refusal_preserves_native_input_member_and_named_step() {
    use openiec61850_mms::ied::scl_values::{ProjectionReason as R, ProjectionStage as S};
    let first = binding(&xml(), &[]);
    let mut second = first.clone();
    second.member = 1;
    second.projection = vec!["wanted".into()];
    let diagnostic = InputValueProjection::new_detailed(
        &[first.clone(), second.clone()],
        &[
            T::Boolean,
            T::Structure(vec![component("other", T::Boolean)]),
        ],
        InputProjectionLimits::default(),
    )
    .err()
    .unwrap();
    assert_eq!(
        (diagnostic.stage, diagnostic.reason),
        (S::Compile, R::ComponentMissing)
    );
    assert_eq!(
        (
            diagnostic.detail.input,
            diagnostic.detail.member,
            diagnostic.detail.selection
        ),
        (Some(1), Some(1), Some(0))
    );
    assert_eq!(diagnostic.detail.expected_name, b"wanted");
    assert_eq!(diagnostic.detail.observed_name, [] as [u8; 0]);
    let invalid_schema = InputValueProjection::new_detailed(
        &[first, second],
        &[
            T::Boolean,
            T::Structure(vec![
                component("wanted", T::Boolean),
                component("wanted", T::Boolean),
            ]),
        ],
        InputProjectionLimits::default(),
    )
    .err()
    .unwrap();
    assert_eq!(invalid_schema.reason, R::ComponentAmbiguous);
    assert_eq!(invalid_schema.detail.member, Some(1));
    assert!(invalid_schema.detail.input.is_none() && invalid_schema.detail.selection.is_none());
}
#[test]
fn detailed_projection_distinguishes_unsupported_type_shape_array_and_resource_refusals() {
    use openiec61850_mms::ied::scl_values::ProjectionReason as R;
    let mut input = binding(&xml(), &[]);
    let mismatch = InputValueProjection::new_detailed(
        &[input.clone()],
        &[T::Integer(8)],
        InputProjectionLimits::default(),
    )
    .err()
    .unwrap();
    assert_eq!(mismatch.reason, R::SchemaMismatch);
    assert_eq!(
        (
            mismatch.detail.input,
            mismatch.detail.member,
            mismatch.detail.selection
        ),
        (Some(0), Some(0), None)
    );
    input.input.basic_type = Some("VendorUnknown".into());
    let unsupported = InputValueProjection::new_detailed(
        &[input.clone()],
        &[T::Boolean],
        InputProjectionLimits::default(),
    )
    .err()
    .unwrap();
    assert_eq!(unsupported.reason, R::Unsupported);
    input.input.basic_type = Some("BOOLEAN".into());
    input.input.array_count = 2;
    let array = InputValueProjection::new_detailed(
        &[input.clone()],
        &[T::Array {
            count: 3,
            element: Box::new(T::Boolean),
        }],
        InputProjectionLimits::default(),
    )
    .err()
    .unwrap();
    assert_eq!(array.reason, R::ArrayCardinality);
    assert_eq!(
        (array.detail.expected_count, array.detail.observed_count),
        (Some(2), Some(3))
    );
    let limit = InputProjectionLimits {
        max_schema_octets: 1,
        ..InputProjectionLimits::default()
    };
    let quota = InputValueProjection::new_detailed(&[input], &[T::Boolean], limit)
        .err()
        .unwrap();
    assert_eq!(quota.reason, R::Quota);
    assert_eq!((quota.detail.input, quota.detail.member), (None, Some(0)));
}
#[test]
fn typed_projection_diagnostics_preserve_remote_codes_and_distinguish_stop_transport_protocol() {
    use openiec61850_mms::{
        client::MmsClientError as C,
        connection::MmsConnectionError,
        error_pdu::{ErrorClass, RejectReason},
        ied::{
            IedError,
            scl_values::{ProjectionDiagnostic as D, ProjectionReason as R, ProjectionStage as S},
        },
        runner::NegativeResponse,
    };
    use openiec61850_osi::TpktStreamError;
    use openiec61850_platform::OperationStop;
    let errors: [(IedError<()>, R); 6] = [
        (IedError::Access(7), R::PeerAccess),
        (C::Stopped(OperationStop::Cancelled).into(), R::Cancelled),
        (
            C::Stopped(OperationStop::DeadlineElapsed).into(),
            R::Deadline,
        ),
        (C::RequestTimeout(3).into(), R::Deadline),
        (
            C::Connection(MmsConnectionError::Framing(TpktStreamError::Transport(()))).into(),
            R::Transport,
        ),
        (
            C::ResultCount {
                expected: 1,
                actual: 2,
            }
            .into(),
            R::Protocol,
        ),
    ];
    for (error, reason) in errors {
        let diagnostic = D::from_error(S::MemberType, &error);
        assert_eq!(diagnostic.reason, reason);
        assert!(diagnostic.detail.input.is_none() && diagnostic.detail.member.is_none());
    }
    for (negative, reason, category, code) in [
        (
            NegativeResponse::Rejected(RejectReason {
                pdu_type: 1,
                value: 4,
            }),
            R::PeerReject,
            1,
            4,
        ),
        (
            NegativeResponse::Service {
                modifier_position: None,
                error_class: ErrorClass { class: 7, value: 2 },
                additional_code: None,
                additional_description: None,
                service_specific_information: None,
            },
            R::PeerService,
            7,
            2,
        ),
    ] {
        let diagnostic = D::from_error(S::MembersBefore, &IedError::<()>::Negative(negative));
        assert_eq!(diagnostic.reason, reason);
        assert_eq!(
            (diagnostic.detail.peer_category, diagnostic.detail.peer_code),
            (Some(category), Some(code))
        );
    }
}
#[test]
fn type_codec_reports_real_quotas_separately_from_invalid_and_packed_representations() {
    use openiec61850_mms::{
        client::MmsClientError,
        ied::IedError,
        ied::scl_values::{ProjectionDiagnostic as D, ProjectionReason as R, ProjectionStage as S},
        runner::MmsRunnerError,
        variable_access::{
            VariableAccessError as V,
            type_description::{TypeLimits, decode_type_borrowed, encode_type},
        },
    };
    let input = binding(&xml(), &[]);
    let tree = T::Structure(vec![component("wanted", T::Boolean)]);
    for limits in [
        TypeLimits {
            max_depth: 1,
            ..TypeLimits::default()
        },
        TypeLimits {
            max_nodes: 1,
            ..TypeLimits::default()
        },
        TypeLimits {
            max_identifier_length: 2,
            ..TypeLimits::default()
        },
        TypeLimits {
            max_pdu_size: 1,
            ..TypeLimits::default()
        },
    ] {
        let error = encode_type(&tree, limits, &mut Vec::new()).unwrap_err();
        assert!(matches!(error, V::ResourceLimitExceeded { .. }));
        let error: IedError<()> =
            MmsClientError::Protocol(MmsRunnerError::VariableAccess(error)).into();
        assert_eq!(D::from_error(S::MemberType, &error).reason, R::Quota);
    }
    let malformed = InputValueProjection::new_detailed(
        &[input],
        &[T::Integer(0)],
        InputProjectionLimits::default(),
    )
    .err()
    .unwrap();
    assert_eq!(malformed.reason, R::SchemaMismatch);
    assert!(malformed.detail.input.is_none());
    let mut packed = Vec::new();
    encode_type(
        &T::Array {
            count: 2,
            element: Box::new(T::Boolean),
        },
        TypeLimits::default(),
        &mut packed,
    )
    .unwrap();
    packed[1] += 3;
    drop(packed.splice(2..2, [0x80, 1, 0xff]));
    let error = decode_type_borrowed(&packed, TypeLimits::default())
        .err()
        .unwrap();
    assert!(matches!(error, V::UnsupportedRepresentation(_)));
    let error: IedError<()> =
        MmsClientError::Protocol(MmsRunnerError::VariableAccess(error)).into();
    assert_eq!(D::from_error(S::MemberType, &error).reason, R::Unsupported);
}
#[test]
fn exported_schemas_preserve_complete_order_and_never_create_live_authority() {
    use openiec61850_mms::variable_access::type_description::{TypeLimits, encode_type};
    let source = binding(&xml(), &[]);
    let schemas = [
        T::Boolean,
        T::Structure(vec![component(
            "unselected",
            T::Array {
                count: 3,
                element: Box::new(T::Integer(16)),
            },
        )]),
    ];
    let projection =
        InputValueProjection::new(&[source], &schemas, InputProjectionLimits::default()).unwrap();
    assert_eq!(projection.inputs(), 1);
    assert_eq!(projection.members(), 2);
    assert!(projection.admission().is_none());
    for (member, schema) in schemas.iter().enumerate() {
        let mut expected = Vec::new();
        encode_type(schema, TypeLimits::default(), &mut expected).unwrap();
        assert_eq!(projection.schema(member), Some(expected.as_slice()));
    }
    assert!(projection.schema(2).is_none());
    assert!(projection.schema(usize::MAX).is_none());
}
#[test]
fn projection_checks_complete_payload_and_selected_source_basic_type() {
    let source = binding(&xml(), &[]);
    assert_eq!(source.input.basic_type.as_deref(), Some("BOOLEAN"));
    assert!(
        InputValueProjection::new(
            std::slice::from_ref(&source),
            &[T::Integer(8)],
            InputProjectionLimits::default()
        )
        .is_err()
    );
    let projection = InputValueProjection::new(
        &[source],
        &[T::Boolean, T::Integer(8)],
        InputProjectionLimits::default(),
    )
    .unwrap();
    assert_eq!(
        projection
            .project_owned(&[OwnedData::Boolean(true), OwnedData::Integer(7)])
            .unwrap(),
        [BorrowedData::Boolean(true)]
    );
    assert!(
        projection
            .project_owned(&[OwnedData::Boolean(true), OwnedData::Integer(128)])
            .is_err()
    );
    assert!(
        projection
            .project_owned(&[OwnedData::Boolean(true)])
            .is_err()
    );
    assert_eq!(
        projection
            .project_goose(&[0x83, 1, 1, 0x85, 1, 7], 2)
            .unwrap(),
        [BorrowedData::Boolean(true)]
    );
    assert!(
        projection
            .project_goose(&[0x83, 1, 1, 0x85, 1, 7, 0x83, 1, 0], 2)
            .is_err()
    );
    assert!(projection.project_goose(&[0x83, 1], 2).is_err());
}
#[test]
fn named_projection_uses_admitted_schema_order_and_rejects_missing_or_ambiguous_names() {
    let xml = xml()
        .replace("daName=\"stVal\" fc=\"ST\"", "fc=\"ST\"")
        .replace(
            "<DA name=\"stVal\"",
            "<DA name=\"aux\" bType=\"INT16\" fc=\"ST\"/><DA name=\"stVal\"",
        );
    let source = binding(&xml, &[]);
    assert_eq!(source.projection, ["stVal"]);
    let schema = T::Structure(vec![
        component("stVal", T::Boolean),
        component("aux", T::Integer(16)),
    ]);
    let projection = InputValueProjection::new(
        std::slice::from_ref(&source),
        &[schema],
        InputProjectionLimits::default(),
    )
    .unwrap();
    let values = [OwnedData::Structure(vec![
        OwnedData::Boolean(true),
        OwnedData::Integer(3),
    ])];
    assert_eq!(
        projection.project_owned(&values).unwrap(),
        [BorrowedData::Boolean(true)]
    );
    let missing = T::Structure(vec![component("unknown", T::Boolean)]);
    assert!(
        InputValueProjection::new(
            std::slice::from_ref(&source),
            &[missing],
            InputProjectionLimits::default()
        )
        .is_err()
    );
    let duplicate = T::Structure(vec![
        component("stVal", T::Boolean),
        component("stVal", T::Boolean),
    ]);
    assert!(
        InputValueProjection::new(&[source], &[duplicate], InputProjectionLimits::default())
            .is_err()
    );
}
#[test]
fn whole_array_and_indexed_fcda_project_without_double_indexing() {
    let xml = xml().replace("<DA name=\"stVal\"", "<DA count=\"2\" name=\"stVal\"");
    let choice = InputArraySelection { input: 0, index: 1 };
    let array = T::Array {
        count: 2,
        element: Box::new(T::Boolean),
    };
    let selected = binding(&xml, &[choice]);
    let projection = InputValueProjection::new(
        std::slice::from_ref(&selected),
        std::slice::from_ref(&array),
        InputProjectionLimits::default(),
    )
    .unwrap();
    let values = [OwnedData::Array(vec![
        OwnedData::Boolean(false),
        OwnedData::Boolean(true),
    ])];
    assert_eq!(
        projection.project_owned(&values).unwrap(),
        [BorrowedData::Boolean(true)]
    );
    assert!(
        InputValueProjection::new(
            &[selected],
            &[T::Array {
                count: 3,
                element: Box::new(T::Boolean)
            }],
            InputProjectionLimits::default()
        )
        .is_err()
    );
    let projection = InputValueProjection::new(
        &[binding(&xml, &[])],
        &[array],
        InputProjectionLimits::default(),
    )
    .unwrap();
    let BorrowedData::Array(view) = projection.project_owned(&values).unwrap()[0] else {
        panic!("whole array");
    };
    assert_eq!(view.len(), 2);
    let indexed = xml.replace("fc=\"ST\"/>", "fc=\"ST\" ix=\"1\"/>");
    let source = binding(&indexed, &[choice]);
    assert_eq!(source.payload_array_index, None);
    let projection =
        InputValueProjection::new(&[source], &[T::Boolean], InputProjectionLimits::default())
            .unwrap();
    assert_eq!(
        projection
            .project_owned(&[OwnedData::Boolean(true)])
            .unwrap(),
        [BorrowedData::Boolean(true)]
    );
}
#[test]
fn declared_enum_ordinals_and_precision_are_checked_before_output() {
    let xml=xml().replace("<Val>false</Val>", "").replace("bType=\"BOOLEAN\"", "bType=\"Enum\" type=\"choices\"")
        .replace("</DataTypeTemplates>", "<EnumType id=\"choices\"><EnumVal ord=\"-1\">off</EnumVal><EnumVal ord=\"200\">on</EnumVal></EnumType></DataTypeTemplates>");
    let source = binding(&xml, &[]);
    assert_eq!(source.input.enum_values, Some(vec![-1, 200]));
    let mut edited = source.clone();
    edited.input.enum_values = Some(vec![200, -1, 200]);
    assert!(
        InputValueProjection::new(
            std::slice::from_ref(&edited),
            &[T::Integer(16)],
            Default::default()
        )
        .is_err()
    );
    edited.input.basic_type = Some("INT16".into());
    edited.input.enum_values = Some(vec![200]);
    assert!(InputValueProjection::new(&[edited], &[T::Integer(16)], Default::default()).is_err());
    let mut source = source;
    source.input.enum_values.as_mut().unwrap().reverse();
    assert!(
        InputValueProjection::new(
            std::slice::from_ref(&source),
            &[T::Integer(8)],
            InputProjectionLimits::default()
        )
        .is_err()
    );
    let projection = InputValueProjection::new(
        &[source],
        &[T::Integer(16)],
        InputProjectionLimits::default(),
    )
    .unwrap();
    assert_eq!(
        projection
            .project_owned(&[OwnedData::Integer(200)])
            .unwrap(),
        [BorrowedData::Integer(200)]
    );
    assert!(projection.project_owned(&[OwnedData::Integer(0)]).is_err());
    assert_eq!(
        projection.project_owned(&[OwnedData::Integer(-1)]).unwrap(),
        [BorrowedData::Integer(-1)]
    );
}
#[test]
fn borrowed_owned_views_preserve_storage_and_bound_deep_or_aggregate_input() {
    let bytes = OwnedData::OctetString(vec![1, 2, 3]);
    let OwnedData::OctetString(original) = &bytes else {
        unreachable!();
    };
    let BorrowedData::OctetString(view) = bytes.borrow_data() else {
        panic!("octets");
    };
    assert_eq!(view.as_ptr(), original.as_ptr());
    let projection = InputValueProjection::new(
        &[binding(&xml(), &[])],
        &[T::Boolean],
        InputProjectionLimits::default(),
    )
    .unwrap();
    let mut deep = OwnedData::Boolean(false);
    for _ in 0..100 {
        deep = OwnedData::Structure(vec![deep]);
    }
    assert!(projection.project_owned(&[deep]).is_err());
    let limits = InputProjectionLimits {
        max_schema_octets: 1,
        ..InputProjectionLimits::default()
    };
    assert!(InputValueProjection::new(&[binding(&xml(), &[])], &[T::Boolean], limits).is_err());
    let mut limits = InputProjectionLimits::default();
    limits.data.max_values = 1;
    let projection =
        InputValueProjection::new(&[binding(&xml(), &[])], &[T::Boolean, T::Boolean], limits)
            .unwrap();
    assert!(
        projection
            .project_owned(&[OwnedData::Boolean(false), OwnedData::Boolean(true)])
            .is_err()
    );
}

#[test]
fn full_report_projection_refuses_partial_and_reordered_member_batches() {
    use openiec61850_mms::{
        ied::report_data::{IedReport, ReportClass},
        variable_access::information_report::{InformationReportLimits, OwnedInformationReport},
    };
    // Same original fixed four-column envelope used by the report codec/assembler tests.
    let wire=b"\xa3\x29\xa0\x27\xa1\x05\x80\x03RPT\xa0\x1e\x8a\x07Events2\x84\x03\x06\x00\x00\x84\x02\x04\xf0\x83\x01\x00\x83\x01\x00\x83\x01\x00\x83\x01\x00";
    let owned = OwnedInformationReport::decode(wire, InformationReportLimits::default()).unwrap();
    let report = IedReport::decode(&owned, ReportClass::Unbuffered, 4).unwrap();
    let projection = InputValueProjection::new(
        &[binding(&xml(), &[])],
        &vec![T::Boolean; 4],
        InputProjectionLimits::default(),
    )
    .unwrap();
    assert_eq!(
        projection.project_report(&report).unwrap(),
        [BorrowedData::Boolean(false)]
    );
    let mut partial = report.clone();
    partial.members.pop();
    assert!(projection.project_report(&partial).is_err());
    let mut wrong_order = report;
    wrong_order.members[0].index = 1;
    assert!(projection.project_report(&wrong_order).is_err());
}

fn report_update(
    class: openiec61850_mms::ied::report_data::ReportClass,
    sequence: u16,
    gi: bool,
) -> openiec61850_mms::ied::report_monitor::ReportUpdate {
    use openiec61850_mms::{
        ied::{report_data::IedReport, report_monitor::ReportUpdate},
        variable_access::information_report::{InformationReportLimits, OwnedInformationReport},
    };
    let wire=b"\xa3\x29\xa0\x27\xa1\x05\x80\x03RPT\xa0\x1e\x8a\x07Events2\x84\x03\x06\x00\x00\x84\x02\x04\xf0\x83\x01\x00\x83\x01\x00\x83\x01\x00\x83\x01\x00";
    let owned = OwnedInformationReport::decode(wire, InformationReportLimits::default()).unwrap();
    let mut report = IedReport::decode(&owned, class, 4).unwrap();
    report.sequence = Some(sequence);
    report.data_set = Some("TestIEDLD0/LLN0$events".into());
    report.configuration_revision = Some(7);
    for member in &mut report.members {
        member.reason = Some(if gi { 4 } else { 0x40 });
    }
    ReportUpdate {
        report,
        resynchronized: gi,
    }
}
fn report_state(
    class: openiec61850_mms::ied::report_data::ReportClass,
) -> openiec61850_mms::ied::scl_values::InputReportState {
    let projection = InputValueProjection::new(
        &[binding(&xml(), &[])],
        &vec![T::Boolean; 4],
        InputProjectionLimits::default(),
    )
    .unwrap();
    openiec61850_mms::ied::scl_values::InputReportState::new(
        projection,
        "Events2",
        "TestIEDLD0/LLN0$events",
        7,
        class,
    )
    .unwrap()
}
#[test]
fn typed_report_state_requires_gi_applies_sparse_deltas_and_recovers_after_gap() {
    use openiec61850_mms::{ied::report_data::ReportClass, runner::ReadResult};
    for (class, last) in [
        (ReportClass::Unbuffered, 255),
        (ReportClass::Buffered, 65535),
    ] {
        let mut state = report_state(class);
        assert!(state.apply(&report_update(class, last, false)).is_err());
        assert!(!state.is_ready());
        state.apply(&report_update(class, last, true)).unwrap();
        let mut delta = report_update(class, 0, false);
        delta.report.members.truncate(1);
        delta.report.members[0].value = ReadResult::Success(OwnedData::Boolean(true));
        state.apply(&delta).unwrap();
        assert_eq!(state.project().unwrap(), [BorrowedData::Boolean(true)]);
        delta.report.sequence = Some(1);
        delta.report.members[0].index = 3;
        state.apply(&delta).unwrap();
        assert_eq!(state.project().unwrap(), [BorrowedData::Boolean(true)]);
        assert!(state.apply(&delta).is_err()); // duplicate invalidates freshness
        assert!(state.project().is_err());
        state.apply(&report_update(class, 5, true)).unwrap();
        assert!(state.apply(&report_update(class, 7, false)).is_err());
        assert!(!state.is_ready());
        state.apply(&report_update(class, 8, true)).unwrap();
        state.reset();
        assert!(!state.is_ready());
    }
}
#[test]
fn typed_report_state_rejects_partial_gi_and_invalid_candidates_without_publication() {
    use openiec61850_mms::{ied::report_data::ReportClass, runner::ReadResult};
    let class = ReportClass::Unbuffered;
    for variant in 0..10 {
        let mut state = report_state(class);
        state.apply(&report_update(class, 0, true)).unwrap();
        let mut update = report_update(class, 1, false);
        match variant {
            0 => update.report.members[3].value = ReadResult::Success(OwnedData::Integer(1)),
            1 => update.report.members[3].value = ReadResult::Failure(3),
            2 => update.report.members[1].index = 0,
            3 => update.report.members[3].index = 4,
            4 => update.report.configuration_revision = Some(8),
            5 => update.report.data_set = None,
            6 => update.report.buffer_overflow = Some(true),
            7 => {
                update.resynchronized = true;
                update.report.members.pop();
            }
            8 => update.report.more_segments = true,
            _ => update.report.sequence = Some(256),
        }
        assert!(state.apply(&update).is_err(), "variant {variant}");
        assert!(!state.is_ready());
        assert!(state.project().is_err());
        state.apply(&report_update(class, 2, true)).unwrap();
        assert_eq!(state.project().unwrap(), [BorrowedData::Boolean(false)]);
    }
    let mut state = report_state(class);
    let mut not_gi = report_update(class, 0, true);
    not_gi.report.members[2].reason = None;
    assert!(state.apply(&not_gi).is_err());
}

#[test]
fn typed_report_state_enforces_full_cache_node_budget_and_rejects_deep_delta() {
    use openiec61850_mms::{
        ied::{report_data::ReportClass, scl_values::InputReportState},
        runner::ReadResult,
    };
    let class = ReportClass::Unbuffered;
    let mut limits = InputProjectionLimits::default();
    limits.data.max_values = 3;
    let projection =
        InputValueProjection::new(&[binding(&xml(), &[])], &vec![T::Boolean; 4], limits).unwrap();
    let mut state =
        InputReportState::new(projection, "Events2", "TestIEDLD0/LLN0$events", 7, class).unwrap();
    assert!(state.apply(&report_update(class, 0, true)).is_err());
    assert!(!state.is_ready());
    let mut state = report_state(class);
    state.apply(&report_update(class, 0, true)).unwrap();
    let mut deep = OwnedData::Boolean(false);
    for _ in 0..80 {
        deep = OwnedData::Structure(vec![deep]);
    }
    let mut delta = report_update(class, 1, false);
    delta.report.members.truncate(1);
    delta.report.members[0].value = ReadResult::Success(deep);
    assert!(state.apply(&delta).is_err());
    assert!(!state.is_ready());
}

#[test]
fn quality_admits_fixed_or_maximum13_schema_but_only_exact13_bit_values() {
    let source = xml()
        .replace("bType=\"BOOLEAN\"", "bType=\"Quality\"")
        .replace("<Val>false</Val>", "<Val>0000000000000</Val>");
    let input = binding(&source, &[]);
    for width in [13, -13] {
        let projection = InputValueProjection::new(
            std::slice::from_ref(&input),
            &[T::BitString(width)],
            InputProjectionLimits::default(),
        )
        .unwrap();
        for actual in 0_usize..=16 {
            let value = OwnedData::BitString {
                unused_bits: u8::try_from((8 - actual % 8) % 8).unwrap(),
                bytes: vec![0; actual.div_ceil(8)],
            };
            assert_eq!(projection.project_owned(&[value]).is_ok(), actual == 13);
        }
    }
    for width in [12, -12, 14, -14, 32, -32] {
        assert!(
            InputValueProjection::new(
                std::slice::from_ref(&input),
                &[T::BitString(width)],
                InputProjectionLimits::default()
            )
            .is_err()
        );
    }
    let source = source.replace("bType=\"Quality\"", "bType=\"Quality\" count=\"2\"");
    let input = binding(&source, &[]);
    let projection = InputValueProjection::new(
        &[input],
        &[T::Array {
            count: 2,
            element: Box::new(T::BitString(-13)),
        }],
        InputProjectionLimits::default(),
    )
    .unwrap();
    let good = OwnedData::BitString {
        unused_bits: 3,
        bytes: vec![0, 0],
    };
    let short = OwnedData::BitString {
        unused_bits: 4,
        bytes: vec![0, 0],
    };
    assert!(
        projection
            .project_owned(&[OwnedData::Array(vec![good.clone(), good.clone()])])
            .is_ok()
    );
    assert!(
        projection
            .project_owned(&[OwnedData::Array(vec![good, short])])
            .is_err()
    );
}
