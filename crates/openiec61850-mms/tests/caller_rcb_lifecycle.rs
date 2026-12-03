//! Transport-free shared RCB transitions, original-ID ownership and retained uncertainty.
use core::convert::Infallible;
use openiec61850_mms::caller_ied::rcb::*;
fn step(life: &mut CallerRcbLifecycle, phase: CallerRcbPhase, id: u32) {
    assert_eq!(life.phase(), phase);
    assert!(life.preflight::<Infallible>(1).unwrap());
    life.admit::<Infallible>(id, 1).unwrap();
    assert!(life.preflight::<Infallible>(1).is_err());
    assert!(life.acknowledge::<Infallible>(id + 1).is_err());
    assert_eq!(life.pending(), Some(id));
    life.acknowledge::<Infallible>(id).unwrap();
    assert_eq!(life.pending(), None);
}
#[test]
fn urcb_configuration_gi_cleanup_are_one_acknowledged_plan() {
    use CallerRcbPhase as P;
    let mut life = CallerRcbLifecycle::new(CallerRcbPolicy::Unbuffered, 50);
    for (i, phase) in [
        P::ReadEnabled,
        P::ReadReserved,
        P::Reserve,
        P::DataSet,
        P::ReportId,
        P::Options,
        P::Triggers,
        P::BufferTime,
        P::IntegrityPeriod,
        P::Enable,
    ]
    .into_iter()
    .enumerate()
    {
        step(&mut life, phase, u32::try_from(i).unwrap());
    }
    assert_eq!(life.phase(), P::Active);
    assert!(!life.preflight::<Infallible>(100).unwrap());
    assert!(life.recovery().lease_possible && life.recovery().mutation_possible);
    life.begin_gi(80).unwrap();
    step(&mut life, P::GeneralInterrogation, 20);
    life.begin_unsubscribe(100).unwrap();
    step(&mut life, P::Disable, 21);
    step(&mut life, P::Release, 22);
    assert_eq!(life.phase(), P::Complete);
    assert!(!life.recovery().lease_possible);
    assert!(life.recovery().mutation_possible);
}
#[test]
fn all_buffered_startup_reservation_purge_resume_policies_share_transitions() {
    use CallerRcbPhase as P;
    for reservation in [false, true] {
        for start in [
            CallerBrcbStart::Fresh { purge: false },
            CallerBrcbStart::Fresh { purge: true },
            CallerBrcbStart::Resume([7; 8]),
        ] {
            let policy = CallerRcbPolicy::Buffered { reservation, start };
            let mut life = CallerRcbLifecycle::new(policy, 50);
            let mut id = 0;
            while life.phase() != P::Active {
                let phase = life.phase();
                let resume = matches!(start, CallerBrcbStart::Resume(_));
                if matches!(
                    phase,
                    P::DataSet
                        | P::ReportId
                        | P::Options
                        | P::Triggers
                        | P::BufferTime
                        | P::IntegrityPeriod
                ) {
                    assert_eq!(life.reading(), resume);
                    if resume {
                        assert!(!life.recovery().mutation_possible);
                    }
                }
                if phase == P::PurgeBuffer {
                    assert_eq!(start, CallerBrcbStart::Fresh { purge: true });
                }
                if phase == P::EntryId {
                    assert!(resume);
                }
                step(&mut life, phase, id);
                id += 1;
                assert!(id < 15);
            }
            assert_eq!(life.recovery().lease_possible, reservation);
            life.begin_unsubscribe(100).unwrap();
            step(&mut life, P::Disable, 20);
            if reservation {
                step(&mut life, P::Release, 21);
            }
            assert_eq!(life.phase(), P::Complete);
            assert!(!life.recovery().lease_possible);
        }
    }
}
#[test]
fn refusal_failure_retirement_preserve_ids_and_remote_uncertainty() {
    let mut life = CallerRcbLifecycle::new(CallerRcbPolicy::Unbuffered, 5);
    assert!(life.admit::<Infallible>(0, 5).is_err());
    assert_eq!(life.pending(), None);
    assert!(!life.recovery().mutation_possible);
    step(&mut life, CallerRcbPhase::ReadEnabled, 0);
    step(&mut life, CallerRcbPhase::ReadReserved, 1);
    life.admit::<Infallible>(2, 1).unwrap();
    life.fail();
    assert_eq!(life.pending(), Some(2));
    assert!(life.recovery().lease_possible && life.recovery().mutation_possible);
    assert!(life.retire::<Infallible>(3).is_err());
    assert_eq!(life.pending(), Some(2));
    life.retire::<Infallible>(2).unwrap();
    assert_eq!(life.pending(), None);
    assert!(life.recovery().lease_possible && life.recovery().mutation_possible);
    assert!(life.begin_unsubscribe(100).is_err());
}
