//! Shared real-transport exercise for single and multi-contract Read ownership.
macro_rules! exercise_read_incoming {
    ($session:ident, $right:ident, $deliver:ident, $event:ident, $id:expr) => {{
        use openiec61850_mms::{file_service::*, variable_access::information_report::*};
        let initial = $session.pending_count();
        let values = [BorrowedAccessResult::Success(BorrowedData::Boolean(true))];
        let report = BorrowedInformationReport {
            variables: BorrowedVariableAccess::VariableListName(ObjectName::VmdSpecific(b"RPT")),
            results: BorrowedAccessResults::from_slice(&values),
        };
        $right
            .queue_information_report::<Infallible>(report, InformationReportLimits::default())
            .unwrap();
        assert!(matches!(
            $event(&mut $session, &mut drain(&mut $right, 1)),
            BorrowedMmsEvent::Data(_)
        ));
        assert!(
            $session
                .accept_information_report::<Infallible>(InformationReportLimits {
                    max_pdu_size: 1,
                    ..Default::default()
                })
                .is_err()
        );
        assert!(
            $session
                .accept_response::<Infallible>(1, MmsResponseLimits::default())
                .is_err()
        );
        assert!(
            $session
                .accept_other_response::<Infallible>(1, MmsResponseLimits::default())
                .is_err()
        );
        assert!(
            $session
                .accept_file_request::<Infallible>(FileLimits::default())
                .is_err()
        );
        assert_eq!(
            $session
                .accept_information_report::<Infallible>(InformationReportLimits::default())
                .unwrap(),
            report
        );
        assert_eq!($session.pending_count(), initial);
        $session.discard_pending_pdu();
        for invalid in [&[0xa3, 0][..], &[0xa0, 0][..]] {
            $deliver(&mut $session, &mut $right, invalid);
            assert!(
                $session
                    .accept_information_report::<Infallible>(InformationReportLimits::default())
                    .is_err()
            );
            assert!(
                $session
                    .accept_file_request::<Infallible>(FileLimits::default())
                    .is_err()
            );
            assert_eq!($session.pending_count(), initial);
            $session.discard_pending_pdu();
        }
        let mut output = [0; 128];
        let n = encode_file_request_into(
            $id,
            BorrowedFileRequest::Read(7),
            FileLimits::default(),
            &mut output,
        )
        .unwrap();
        $deliver(&mut $session, &mut $right, &output[..n]);
        assert_eq!(
            $session
                .accept_file_request::<Infallible>(FileLimits::default())
                .unwrap(),
            ($id, BorrowedFileRequest::Read(7))
        );
        assert!(
            $session
                .accept_information_report::<Infallible>(InformationReportLimits::default())
                .is_err()
        );
        assert!(
            $session
                .accept_response::<Infallible>(1, MmsResponseLimits::default())
                .is_err()
        );
        assert!(
            $session
                .accept_other_response::<Infallible>(1, MmsResponseLimits::default())
                .is_err()
        );
        let response = BorrowedFileResponse::Read(FileReadResponse {
            data: b"chunk",
            more_follows: false,
        });
        assert!(
            $session
                .queue_file_response::<Infallible>(
                    $id,
                    response,
                    FileLimits {
                        max_read_size: 1,
                        ..Default::default()
                    }
                )
                .is_err()
        );
        assert_eq!($session.pending_count(), initial);
        while $session
            .acse_mut()
            .queue_data::<Infallible>(&[0xa3, 0])
            .is_ok()
        {}
        assert!(
            $session
                .queue_file_response::<Infallible>($id, response, FileLimits::default())
                .is_err()
        );
        assert_eq!($session.pending_count(), initial);
        drop(drain_acse($session.acse_mut(), 1));
        $session
            .queue_file_response::<Infallible>($id, response, FileLimits::default())
            .unwrap();
        let mut wire = drain_acse($session.acse_mut(), 1);
        let BorrowedMmsEvent::Data(bytes) = super::super::event(&mut $right, &mut wire) else {
            panic!()
        };
        assert_eq!(
            decode_file_response_borrowed(bytes, FileLimits::default()).unwrap(),
            ($id, response)
        );
        assert_eq!($session.pending_count(), initial);
        $session.discard_pending_pdu();
    }};
}
