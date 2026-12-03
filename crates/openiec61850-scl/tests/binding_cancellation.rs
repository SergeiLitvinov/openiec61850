//! Original exhaustive operation-level cancellation, preserving graph and row diagnostics.
use openiec61850_scl::{
    engineering::*,
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
fn graph(source: &str) -> EngineeringDocument {
    EngineeringDocument::parse(
        source.as_bytes(),
        DocumentKind::Cid,
        CompatibilityPolicy::Exact(SclEdition::Edition2_1),
        EngineeringLimits::default(),
    )
    .unwrap()
}
fn source() -> String {
    include_str!("fixtures/v1/ed2_1.cid").replace("<DataSet",r#"<Inputs><ExtRef/><ExtRef iedName="TestIED" ldInst="LD0" lnClass="LLN0" doName="Mod" daName="stVal" serviceType="MMS" srcCBName="report"/></Inputs><DataSet"#)
}
fn exhaustive<T: core::fmt::Debug + PartialEq>(
    mut run: impl FnMut(&mut dyn FnMut() -> bool) -> Result<T, EngineeringError>,
) {
    let mut total = 0;
    let expected = run(&mut || {
        total += 1;
        false
    })
    .unwrap();
    assert!(total > 10);
    for stop in 0..total {
        let mut calls = 0;
        let error = run(&mut || {
            let hit = calls == stop;
            calls += 1;
            hit
        })
        .unwrap_err();
        assert!(error.is_cancelled(), "checkpoint {stop}: {error}");
        assert_eq!(calls, stop + 1, "must stop polling after cancellation");
    }
    assert_eq!(run(&mut || false).unwrap(), expected);
}
#[test]
fn source_publisher_and_row_inspection_cancel_globally_at_every_checkpoint() {
    let source = source();
    let document = graph(&source);
    let limits = PublisherBindingLimits::default();
    exhaustive(|cancel| document.resolve_input_bindings_cancellable(limits.inputs, cancel));
    exhaustive(|cancel| document.inspect_input_bindings_cancellable(limits.inputs, cancel));
    exhaustive(|cancel| {
        document.resolve_publisher_bindings_selected_cancellable(limits, &[], cancel)
    });
    exhaustive(|cancel| {
        document.inspect_publisher_bindings_selected_cancellable(limits, &[], cancel)
    });
    let broken = graph(&source.replace(
        "doName=\"Mod\" daName=\"stVal\" serviceType",
        "doName=\"Missing\" daName=\"stVal\" serviceType",
    ));
    exhaustive(|cancel| {
        broken.inspect_publisher_bindings_selected_cancellable(limits, &[], cancel)
    });
    assert_eq!(document.original(), source.as_bytes());
    let mut restricted = limits;
    restricted.inputs.max_work_units = 1;
    assert_eq!(
        document
            .resolve_publisher_bindings_selected_cancellable(restricted, &[], &mut || false)
            .unwrap_err()
            .code,
        "SCL_LIMIT"
    );
    let error = document
        .resolve_publisher_bindings_selected_cancellable(limits, &[], &mut || true)
        .unwrap_err();
    assert!(error.is_cancelled());
}
#[test]
fn explicit_dimension_binding_cancels_before_partial_row_publication() {
    let source = include_str!("fixtures/v1/extref_arrays.cid");
    let document = graph(source);
    let choices = [
        InputPathArraySelection {
            input: 0,
            location: InputArrayLocation::DataObject(1),
            index: 1,
        },
        InputPathArraySelection {
            input: 0,
            location: InputArrayLocation::DataAttribute(0),
            index: 2,
        },
        InputPathArraySelection {
            input: 0,
            location: InputArrayLocation::DataAttribute(1),
            index: 3,
        },
    ];
    let limits = PublisherBindingLimits::default();
    exhaustive(|cancel| {
        document.resolve_publisher_bindings_paths_cancellable(limits, &choices, cancel)
    });
    exhaustive(|cancel| {
        document.inspect_publisher_bindings_paths_cancellable(limits, &choices, cancel)
    });
    assert_eq!(document.original(), source.as_bytes());
    let original = document
        .access_point_index()
        .resolve("TestIED", "AP1")
        .unwrap();
    let mut total = 0;
    assert_eq!(
        document
            .access_point_index_cancellable(&mut || {
                total += 1;
                false
            })
            .unwrap()
            .resolve("TestIED", "AP1"),
        Ok(original)
    );
    for stop in 0..total {
        let mut calls = 0;
        assert!(
            document
                .access_point_index_cancellable(&mut || {
                    let hit = calls == stop;
                    calls += 1;
                    hit
                })
                .unwrap_err()
                .is_cancelled()
        );
        assert_eq!(calls, stop + 1);
    }
}
