//! Exhaustive cooperative cancellation checkpoints for owned SCL generation.
use openiec61850_scl::{
    model::DocumentKind,
    namespace::NamespaceError,
    runtime, type_model,
    version::{CompatibilityPolicy, SclEdition},
};
use std::error::Error;

const INPUT: &[u8] = br#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="A"><Header id="test"/><IED name="I"><AccessPoint name="A"><Server><LDevice inst="D"><LN0 lnClass="LLN0" inst="" lnType="L"/></LDevice></Server></AccessPoint></IED><DataTypeTemplates><LNodeType id="L" lnClass="LLN0"><DO name="Beh" type="D"/></LNodeType><DOType id="D" cdc="SPS"><DA name="stVal" bType="BOOLEAN" fc="ST"><Val>true</Val></DA><DA name="detail" bType="Struct" type="A" fc="DC"/></DOType><DAType id="A"><BDA name="mode" bType="Enum" type="E"><Val>on</Val></BDA></DAType><EnumType id="E"><EnumVal ord="1">on</EnumVal></EnumType></DataTypeTemplates></SCL>"#;

fn is_cancelled(error: &(dyn Error + 'static)) -> bool {
    let mut current = Some(error);
    while let Some(cause) = current {
        if cause.downcast_ref::<NamespaceError>() == Some(&NamespaceError::Cancelled) {
            return true;
        }
        current = cause.source();
    }
    false
}

#[test]
fn runtime_cancels_at_every_checkpoint_and_preserves_normal_result() {
    let policy = CompatibilityPolicy::Exact(SclEdition::Edition2_0);
    let limits = runtime::RuntimeLimits::default();
    let expected = runtime::generate(INPUT, DocumentKind::Scd, policy, limits).unwrap();
    let mut total = 0;
    assert_eq!(
        runtime::generate_cancellable(INPUT, DocumentKind::Scd, policy, limits, &mut || {
            total += 1;
            false
        })
        .unwrap(),
        expected
    );
    assert!(total > 50);
    for stop in 0..total {
        let mut calls = 0;
        let error =
            runtime::generate_cancellable(INPUT, DocumentKind::Scd, policy, limits, &mut || {
                let cancelled = calls == stop;
                calls += 1;
                cancelled
            })
            .unwrap_err();
        assert!(is_cancelled(&error), "checkpoint {stop}: {error}");
        assert_eq!(
            calls,
            stop + 1,
            "must stop polling immediately after cancellation"
        );
    }
}

#[test]
fn types_cancel_at_every_checkpoint_including_final_graph_checks() {
    let policy = CompatibilityPolicy::Exact(SclEdition::Edition2_0);
    let limits = type_model::TypeModelLimits::default();
    let expected = type_model::generate(INPUT, DocumentKind::Scd, policy, limits).unwrap();
    let mut total = 0;
    assert_eq!(
        type_model::generate_cancellable(INPUT, DocumentKind::Scd, policy, limits, &mut || {
            total += 1;
            false
        })
        .unwrap(),
        expected
    );
    assert!(total > 50);
    for stop in 0..total {
        let mut calls = 0;
        let error =
            type_model::generate_cancellable(INPUT, DocumentKind::Scd, policy, limits, &mut || {
                let cancelled = calls == stop;
                calls += 1;
                cancelled
            })
            .unwrap_err();
        assert!(is_cancelled(&error), "checkpoint {stop}: {error}");
        assert_eq!(calls, stop + 1);
    }
}

#[test]
fn cancellation_precedes_reader_initialization() {
    let policy = CompatibilityPolicy::Exact(SclEdition::Edition2_0);
    assert!(is_cancelled(
        &runtime::generate_cancellable(
            &[0xff],
            DocumentKind::Icd,
            policy,
            runtime::RuntimeLimits::default(),
            &mut || true
        )
        .unwrap_err()
    ));
    assert!(is_cancelled(
        &type_model::generate_cancellable(
            &[0xff],
            DocumentKind::Icd,
            policy,
            type_model::TypeModelLimits::default(),
            &mut || true
        )
        .unwrap_err()
    ));
}

#[test]
fn instances_cancel_at_every_checkpoint_including_binding_and_publication() {
    use openiec61850_scl::{SourceSpan, instance_model};
    let node_tag = r#"<LN0 lnClass="LLN0" inst="" lnType="L">"#;
    let object_tag = r#"<DOI name="Beh">"#;
    let scalar_tag = r#"<DAI name="stVal">"#;
    let struct_tag = r#"<SDI name="detail">"#;
    let member_tag = r#"<DAI name="mode">"#;
    let first_value = r#"<Val sGroup="1">"#;
    let second_value = r#"<Val sGroup="2">"#;
    let input = String::from_utf8(INPUT.to_vec()).unwrap().replace(
        r#"<LN0 lnClass="LLN0" inst="" lnType="L"/>"#,
        &format!("{node_tag}{object_tag}{scalar_tag}{first_value}true</Val></DAI>{struct_tag}{member_tag}{second_value}on</Val></DAI></SDI></DOI></LN0>"),
    );
    let original = input.clone();
    let policy = CompatibilityPolicy::Exact(SclEdition::Edition2_0);
    let runtime_limits = runtime::RuntimeLimits::default();
    let type_limits = type_model::TypeModelLimits::default();
    let limits = instance_model::InstanceLimits::default();
    let expected = instance_model::generate(
        input.as_bytes(),
        DocumentKind::Scd,
        policy,
        runtime_limits,
        type_limits,
        limits,
    )
    .unwrap();
    let mut total = 0;
    assert_eq!(
        instance_model::generate_cancellable(
            input.as_bytes(),
            DocumentKind::Scd,
            policy,
            runtime_limits,
            type_limits,
            limits,
            &mut || {
                total += 1;
                false
            }
        )
        .unwrap(),
        expected
    );
    let targets = [
        node_tag,
        object_tag,
        scalar_tag,
        scalar_tag,
        first_value,
        member_tag,
        struct_tag,
        member_tag,
        second_value,
    ];
    assert!(total > targets.len() + 50);
    for stop in 0..total {
        let mut calls = 0;
        let error = instance_model::generate_cancellable(
            input.as_bytes(),
            DocumentKind::Scd,
            policy,
            runtime_limits,
            type_limits,
            limits,
            &mut || {
                let cancelled = calls == stop;
                calls += 1;
                cancelled
            },
        )
        .unwrap_err();
        assert!(is_cancelled(&error), "checkpoint {stop}: {error}");
        assert_eq!(calls, stop + 1, "stop immediately on cancellation");
        assert!(error.span.start <= error.span.end && error.span.end <= input.len());
        if stop == total - 1 {
            assert_eq!(
                error.span,
                SourceSpan {
                    start: input.len(),
                    end: input.len()
                }
            );
        } else if stop >= total - 1 - targets.len() {
            let target = targets[stop - (total - 1 - targets.len())];
            let start = input.find(target).unwrap();
            assert_eq!(
                error.span,
                SourceSpan {
                    start,
                    end: start + target.len()
                },
                "binding checkpoint {stop}"
            );
        }
    }
    assert_eq!(input, original);
}

#[test]
fn instance_cancellation_precedes_invalid_utf8_and_checks_empty_model_publication() {
    use openiec61850_scl::{SourceSpan, instance_model};
    let run = |input: &[u8], cancelled: &mut dyn FnMut() -> bool| {
        instance_model::generate_cancellable(
            input,
            DocumentKind::Icd,
            CompatibilityPolicy::Exact(SclEdition::Edition2_0),
            runtime::RuntimeLimits::default(),
            type_model::TypeModelLimits::default(),
            instance_model::InstanceLimits::default(),
            cancelled,
        )
    };
    assert!(is_cancelled(&run(&[0xff], &mut || true).unwrap_err()));
    let input = br#"<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="A"><Header id="empty"/></SCL>"#;
    let mut total = 0;
    assert_eq!(
        run(input, &mut || {
            total += 1;
            false
        })
        .unwrap()
        .logical_nodes,
        [] as [openiec61850_scl::instance_model::LogicalNodeInstance; 0]
    );
    let mut calls = 0;
    let error = run(input, &mut || {
        calls += 1;
        calls == total
    })
    .unwrap_err();
    assert!(is_cancelled(&error));
    assert_eq!(calls, total);
    assert_eq!(
        error.span,
        SourceSpan {
            start: input.len(),
            end: input.len()
        }
    );
}
