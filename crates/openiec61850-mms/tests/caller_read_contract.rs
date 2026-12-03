//! Detached exact Read contracts: capacity, validation and ownership.
use openiec61850_ber::SliceEncodeError;
use openiec61850_mms::{runner::CallerMmsReadContract, variable_access::*};
#[test]
fn explicit_and_named_contracts_preflight_every_short_buffer_and_preserve_tail() {
    let path = [
        AlternateAccessStep::Component(b"mag"),
        AlternateAccessStep::Index(1),
    ];
    let variables = [BorrowedVariableSpecification {
        name: ObjectName::DomainSpecific {
            domain_id: b"LD",
            item_id: b"X",
        },
        alternate_access: Some(BorrowedAlternateAccess::Path(
            BorrowedAccessPath::from_slice(&path),
        )),
    }];
    let members = BorrowedVariables::from_slice(&variables);
    for named in [false, true] {
        let request = BorrowedReadRequest {
            specification_with_result: true,
            variables: if named {
                BorrowedVariableAccess::VariableListName(ObjectName::AssociationSpecific(b"set"))
            } else {
                BorrowedVariableAccess::ListOfVariables(members)
            },
        };
        let snapshot = named.then_some(members);
        let mut bytes = [0xa5; 256];
        let contract = CallerMmsReadContract::new(
            9,
            request,
            snapshot,
            VariableAccessLimits::default(),
            &mut bytes,
        )
        .unwrap();
        assert_eq!(contract.request(), request);
        assert_eq!(contract.expected_variables(), members);
        assert_eq!(contract.invoke_id(), 9);
        let required = contract.encoded_len();
        let restored = contract.into_buffer();
        assert!(restored[required..].iter().all(|byte| *byte == 0xa5));
        for capacity in 0..required {
            let mut bytes = [0xa5; 256];
            assert_eq!(
                CallerMmsReadContract::new(
                    9,
                    request,
                    snapshot,
                    VariableAccessLimits::default(),
                    &mut bytes[..capacity]
                )
                .unwrap_err(),
                VariableAccessError::BerSlice(SliceEncodeError::BufferTooSmall { required })
            );
            assert_eq!(bytes, [0xa5; 256]);
        }
    }
}
#[test]
fn contract_rejects_missing_or_inconsistent_snapshot_and_late_invalid_members_atomically() {
    let names = [ObjectName::VmdSpecific(b"x")];
    let members = BorrowedVariables::from_names(&names);
    let explicit = BorrowedReadRequest {
        specification_with_result: true,
        variables: BorrowedVariableAccess::ListOfVariables(members),
    };
    let list_request = BorrowedReadRequest {
        variables: BorrowedVariableAccess::VariableListName(ObjectName::VmdSpecific(b"set")),
        ..explicit
    };
    let different = [ObjectName::AssociationSpecific(b"x")];
    let invalid = [
        ObjectName::VmdSpecific(b"x"),
        ObjectName::VmdSpecific(&[0xff]),
    ];
    for (request, snapshot) in [
        (
            BorrowedReadRequest {
                specification_with_result: false,
                ..explicit
            },
            None,
        ),
        (list_request, None),
        (explicit, Some(BorrowedVariables::from_names(&different))),
        (list_request, Some(BorrowedVariables::from_names(&invalid))),
    ] {
        let mut bytes = [0xa5; 256];
        assert!(
            CallerMmsReadContract::new(
                9,
                request,
                snapshot,
                VariableAccessLimits::default(),
                &mut bytes
            )
            .is_err()
        );
        assert_eq!(bytes, [0xa5; 256]);
    }
}
