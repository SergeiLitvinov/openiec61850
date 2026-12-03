//! Whole inactive multicast preparation is cancellable through final endpoint admission.
use super::*;
#[test]
fn goose_and_sv_plan_preparation_cancel_at_every_checkpoint() {
    let (document, _) = input_fixture();
    let original = document.original().to_vec();
    for row in [0, 1] {
        for paths in [false, true] {
            let build = |cancelled: &mut dyn FnMut() -> bool| {
                if paths {
                    SclMulticastInputs::from_document_paths_cancellable(
                        &document,
                        &[row],
                        &[],
                        0,
                        PublisherBindingLimits::default(),
                        cancelled,
                    )
                } else {
                    SclMulticastInputs::from_document_cancellable(
                        &document,
                        &[row],
                        &[],
                        0,
                        PublisherBindingLimits::default(),
                        cancelled,
                    )
                }
            };
            let mut total = 0;
            let expected = build(&mut || {
                total += 1;
                false
            })
            .unwrap();
            for stop in 0..total {
                let mut calls = 0;
                let Err(error) = build(&mut || {
                    let hit = calls == stop;
                    calls += 1;
                    hit
                }) else {
                    panic!("checkpoint {stop} published a partial plan");
                };
                assert!(
                    matches!(error,MulticastError::Engineering(ref cause) if cause.is_cancelled()),
                    "{error}"
                );
                assert_eq!(calls, stop + 1);
            }
            let plan = build(&mut || false).unwrap();
            assert_eq!(plan.inputs(), expected.inputs());
            assert_eq!(plan.wire_identifier(), expected.wire_identifier());
        }
    }
    assert_eq!(document.original(), original);
}
