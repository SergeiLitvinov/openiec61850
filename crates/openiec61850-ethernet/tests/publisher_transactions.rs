//! Host-acceptance transactions, callback boundaries and legacy scheduling parity.
use openiec61850_ethernet::{
    goose::{GooseError, GoosePublisher, GoosePublisherConfig, ManualGoosePublisher},
    sampled_values::{
        SampledValuesPublisher, SampledValuesPublisherConfig, SampledValuesPublisherError,
    },
};
#[test]
fn goose_discard_drop_and_send_retry_keep_exact_metadata_and_deadline() {
    let mut p = GoosePublisher::new(GoosePublisherConfig::default(), 0).unwrap();
    let original = *p.prepare(0).unwrap().transmission().unwrap();
    p.prepare(0).unwrap().discard();
    assert_eq!(p.next_due_ms(), 0);
    let prepared = p.prepare(0).unwrap();
    // A failed host send may retain the lease and retry the same metadata.
    assert_eq!(prepared.transmission(), Some(&original));
    assert_eq!(prepared.transmission(), Some(&original));
    assert_eq!(prepared.commit(), Some(original));
    assert_eq!(p.next_due_ms(), 4);
    p.prepare(4).unwrap().discard();
    assert_eq!(p.poll(4).unwrap().unwrap().sequence_number, 1);
    p.state_changed(5).unwrap();
    let changed = p.poll(5).unwrap().unwrap();
    assert_eq!((changed.state_number, changed.sequence_number), (2, 0));
}
#[test]
fn goose_idle_commit_observes_clock_but_discard_does_not() {
    let mut p = GoosePublisher::new(GoosePublisherConfig::default(), 0).unwrap();
    p.poll(0).unwrap();
    let idle = p.prepare(3).unwrap();
    assert!(idle.transmission().is_none());
    idle.discard();
    assert!(p.prepare(2).is_ok());
    p.prepare(3).unwrap().commit();
    assert!(matches!(p.prepare(2), Err(GooseError::TimeRegression)));
    assert_eq!(p.next_due_ms(), 4);
}
#[test]
fn sv_retained_lease_does_not_reacquire_and_discard_does_not_undo_application_effects() {
    let mut p = SampledValuesPublisher::new(SampledValuesPublisherConfig::default(), 0).unwrap();
    let mut bytes = [0; 8];
    let mut calls = 0;
    let mut source = |count: u16, _: u64, output: &mut [u8]| -> Result<usize, ()> {
        calls += 1;
        output[..2].copy_from_slice(&count.to_be_bytes());
        Ok(2)
    };
    let prepared = p.prepare(0, &mut bytes, &mut source).unwrap();
    assert_eq!(prepared.transmission().unwrap().sample_count, 0);
    assert_eq!(prepared.transmission().unwrap().sample, &[0, 0]);
    prepared.discard();
    assert_eq!((p.sample_count(), p.next_due_ns()), (0, 0));
    let prepared = p.prepare(0, &mut bytes, &mut source).unwrap();
    assert_eq!(prepared.transmission().unwrap().sample_count, 0);
    prepared.commit();
    assert_eq!(calls, 2);
    assert_eq!((p.sample_count(), p.next_due_ns()), (1, 250_000));
}
#[test]
fn sv_overflow_size_and_acquisition_errors_preserve_scheduler() {
    let mut overflow =
        SampledValuesPublisher::new(SampledValuesPublisherConfig::default(), u64::MAX).unwrap();
    let mut empty = [];
    let mut must_not_acquire = |_: u16, _: u64, _: &mut [u8]| -> Result<usize, ()> {
        panic!("overflow must precede acquisition")
    };
    assert!(matches!(
        overflow.prepare(u64::MAX, &mut empty, &mut must_not_acquire),
        Err(SampledValuesPublisherError::TimeOverflow)
    ));
    assert_eq!(
        (overflow.sample_count(), overflow.next_due_ns()),
        (0, u64::MAX)
    );
    let mut p = SampledValuesPublisher::new(SampledValuesPublisherConfig::default(), 0).unwrap();
    let mut bytes = [0; 1];
    let mut too_large = |_: u16, _: u64, _: &mut [u8]| -> Result<usize, ()> { Ok(2) };
    assert!(matches!(
        p.prepare(0, &mut bytes, &mut too_large),
        Err(SampledValuesPublisherError::SampleLimit(1))
    ));
    let mut failed = |_: u16, _: u64, _: &mut [u8]| -> Result<usize, ()> { Err(()) };
    assert!(matches!(
        p.prepare(0, &mut bytes, &mut failed),
        Err(SampledValuesPublisherError::Application(()))
    ));
    assert_eq!((p.sample_count(), p.next_due_ns()), (0, 0));
}
#[test]
fn prepared_commit_and_legacy_poll_match_through_wrap_and_late_catch_up() {
    let config = SampledValuesPublisherConfig {
        sample_count_wrap: 3,
        ..SampledValuesPublisherConfig::default()
    };
    let mut a = SampledValuesPublisher::new(config, 0).unwrap();
    let mut b = a.clone();
    let mut first = [0; 1];
    let mut second = [0; 1];
    let mut source = |_: u16, _: u64, out: &mut [u8]| -> Result<usize, ()> {
        out[0] = 42;
        Ok(1)
    };
    for _ in 0..20 {
        assert_eq!(
            a.poll(5_000_000, &mut first, &mut source).unwrap(),
            b.prepare(5_000_000, &mut second, &mut source)
                .unwrap()
                .commit()
        );
        assert_eq!(a.sample_count(), b.sample_count());
        assert_eq!(a.next_due_ns(), b.next_due_ns());
    }
}

#[test]
fn explicit_curve_restarts_holds_tail_and_preserves_transactions() {
    let config = GoosePublisherConfig {
        minimum_interval_ms: 1,
        maximum_interval_ms: 50,
        time_allowed_to_live_multiplier: 3,
        ..GoosePublisherConfig::default()
    };
    let mut p = GoosePublisher::with_curve(config, 10, [3, 11, 2, 50]).unwrap();
    for (seq, now, due, ttl) in [
        (0, 10, 13, 9),
        (1, 13, 24, 33),
        (2, 24, 26, 6),
        (3, 26, 76, 150),
        (4, 76, 126, 150),
        (5, 200, 250, 150),
    ] {
        let value = *p.prepare(now).unwrap().transmission().unwrap();
        assert_eq!(
            (value.sequence_number, value.time_allowed_to_live_ms),
            (seq, ttl)
        );
        p.prepare(now).unwrap().discard();
        assert_eq!(p.prepare(now).unwrap().commit(), Some(value));
        assert_eq!(p.next_due_ms(), due);
    }
    p.state_changed(201).unwrap();
    let v = p.poll(201).unwrap().unwrap();
    assert_eq!(
        (v.state_number, v.sequence_number, v.time_allowed_to_live_ms),
        (2, 0, 9)
    );
    assert_eq!(p.next_due_ms(), 204);
    p.prepare(203).unwrap().discard();
    p.prepare(202).unwrap().commit();
    assert!(matches!(p.prepare(201), Err(GooseError::TimeRegression)));
    assert_eq!(p.next_due_ms(), 204);
}

#[test]
fn curve_validation_and_deadline_overflow_are_atomic() {
    let config = GoosePublisherConfig::default();
    assert!(matches!(
        GoosePublisher::with_curve(config, 0, []),
        Err(GooseError::InvalidConfiguration)
    ));
    for curve in [[0, 4], [4, 1001]] {
        assert!(matches!(
            GoosePublisher::with_curve(config, 0, curve),
            Err(GooseError::InvalidConfiguration)
        ));
    }
    let mut p = GoosePublisher::with_curve(config, u64::MAX - 4, [4]).unwrap();
    assert_eq!(p.poll(u64::MAX - 4).unwrap().unwrap().sequence_number, 0);
    assert!(matches!(p.prepare(u64::MAX), Err(GooseError::TimeOverflow)));
    assert_eq!(p.next_due_ms(), u64::MAX);
    p.state_changed(u64::MAX - 3).unwrap(); // failed preparation did not advance the clock
    assert!(matches!(
        p.prepare(u64::MAX - 3),
        Err(GooseError::TimeOverflow)
    ));
}

#[test]
fn manual_send_retry_burst_explicit_ttl_and_state_change() {
    let mut p = ManualGoosePublisher::new(GoosePublisherConfig::default(), 10).unwrap();
    assert!(matches!(
        p.prepare(11, 0),
        Err(GooseError::InvalidConfiguration)
    ));
    let first = *p.prepare(10, 7).unwrap().transmission().unwrap();
    p.prepare(20, 9).unwrap().discard();
    let retained = p.prepare(10, 7).unwrap();
    assert_eq!(retained.transmission(), Some(&first));
    assert_eq!(retained.commit(), Some(first));
    assert_eq!(
        (
            first.state_number,
            first.sequence_number,
            first.time_allowed_to_live_ms
        ),
        (1, 0, 7)
    );
    let burst = p.prepare(10, u32::MAX).unwrap().commit().unwrap();
    assert_eq!(
        (burst.sequence_number, burst.time_allowed_to_live_ms),
        (1, u32::MAX)
    );
    assert!(matches!(p.prepare(9, 1), Err(GooseError::TimeRegression)));
    p.state_changed(11).unwrap();
    let changed = p.prepare(11, 1).unwrap().commit().unwrap();
    assert_eq!((changed.state_number, changed.sequence_number), (2, 0));
    // Manual publication has no deadline addition and permits the final clock value.
    assert_eq!(
        p.prepare(u64::MAX, 1)
            .unwrap()
            .commit()
            .unwrap()
            .sequence_number,
        1
    );
    assert!(matches!(
        p.state_changed(12),
        Err(GooseError::TimeRegression)
    ));
}
