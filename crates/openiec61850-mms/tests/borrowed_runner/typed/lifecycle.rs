//! Common shutdown transport exercise for caller-owned bound client APIs.
macro_rules! exercise_bound_shutdown {
    ($session:ident, $right:ident, $event:ident, $conclude:expr, $live:block, $concluded:block) => {{
        use openiec61850_acse::ReleaseResponseReason;
        let limits = VariableAccessLimits::default();
        $session.queue_other::<Infallible>(99, 99, BorrowedMmsRequest::Identify, limits).unwrap();
        drop(drain_acse($session.acse_mut(), 1));
        assert!($session.queue_conclude::<Infallible>().is_err());
        assert!($session.begin_release::<Infallible>(super::super::release_request()).is_err());
        assert_eq!($session.phase(), MmsPhase::Associated);
        assert_eq!($session.pending_operation(99), Some(MmsOperation::Identify));
        $session.cancel_other::<Infallible>(99).unwrap();
        $live
        while $session.acse_mut().queue_data::<Infallible>(&[0xa3, 0]).is_ok() {}
        if $conclude {
            assert!($session.queue_conclude::<Infallible>().is_err());
        } else {
            assert!($session.begin_release::<Infallible>(super::super::release_request()).is_err());
        }
        assert_eq!($session.phase(), MmsPhase::Associated);
        $live
        drop(drain_acse($session.acse_mut(), 1));
        if $conclude {
            $session.queue_conclude::<Infallible>().unwrap();
            assert_eq!($session.phase(), MmsPhase::Concluding);
            let mut wire = drain_acse($session.acse_mut(), 1);
            assert_eq!(super::super::event(&mut $right, &mut wire), BorrowedMmsEvent::ConcludeRequested);
            let error = openiec61850_mms::error_pdu::ServiceError { error_class: ErrorClass { class: 7, value: 3 }, additional_code: None,
                additional_description: None, service_specific_information: None };
            $right.reject_conclude::<Infallible>(error, ConcludeErrorEncoding::default()).unwrap();
            assert!(matches!($event(&mut $session, &mut drain(&mut $right, 1)), BorrowedMmsEvent::ConcludeRefused(_)));
            assert_eq!($session.phase(), MmsPhase::Associated);
            $live
            $session.queue_other::<Infallible>(100, 99, BorrowedMmsRequest::Status(false), limits).unwrap();
            drop(drain_acse($session.acse_mut(), 1));
            $session.cancel_other::<Infallible>(100).unwrap();
            $session.queue_conclude::<Infallible>().unwrap();
            let mut wire = drain_acse($session.acse_mut(), 1);
            assert_eq!(super::super::event(&mut $right, &mut wire), BorrowedMmsEvent::ConcludeRequested);
            $right.respond_conclude::<Infallible>().unwrap();
            assert_eq!($event(&mut $session, &mut drain(&mut $right, 1)), BorrowedMmsEvent::Concluded);
            assert_eq!($session.phase(), MmsPhase::Concluded);
            $concluded
        }
        let resume = $session.phase();
        $session.begin_release::<Infallible>(super::super::release_request()).unwrap();
        assert_eq!($session.phase(), MmsPhase::Releasing);
        let mut wire = drain_acse($session.acse_mut(), 1);
        assert!(matches!(super::super::event(&mut $right, &mut wire), BorrowedMmsEvent::ReleaseRequested(_)));
        $right.respond_release::<Infallible>(super::super::release_response(ReleaseResponseReason::NotFinished)).unwrap();
        assert!(matches!($event(&mut $session, &mut drain(&mut $right, 1)), BorrowedMmsEvent::ReleaseRefused(_)));
        assert_eq!($session.phase(), resume);
        if !$conclude { $live }
        $session.begin_release::<Infallible>(super::super::release_request()).unwrap();
        let mut wire = drain_acse($session.acse_mut(), 1);
        assert!(matches!(super::super::event(&mut $right, &mut wire), BorrowedMmsEvent::ReleaseRequested(_)));
        $right.respond_release::<Infallible>(super::super::release_response(ReleaseResponseReason::Normal)).unwrap();
        assert!(matches!($event(&mut $session, &mut drain(&mut $right, 1)), BorrowedMmsEvent::Released(_)));
        assert_eq!($session.pending_count(), 0);
    }};
}
