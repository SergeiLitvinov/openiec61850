//! Original standalone selection boundaries over the same service encoder/decoder.
use openiec61850_mms::variable_access::{
    AlternateAccessStep, BorrowedAccessBranch, BorrowedAccessBranches, BorrowedAccessPath,
    BorrowedAlternateAccess, VariableAccessLimits,
};

#[test]
fn complete_contents_preserve_nested_paths_branches_and_atomic_output() {
    let steps = [
        AlternateAccessStep::Index(2),
        AlternateAccessStep::Component(b"stVal"),
    ];
    let branches = [
        BorrowedAccessBranch {
            component_name: Some(b"value"),
            path: BorrowedAccessPath::from_slice(&steps),
        },
        BorrowedAccessBranch {
            component_name: None,
            path: BorrowedAccessPath::from_slice(&[AlternateAccessStep::AllElements]),
        },
    ];
    let limits = VariableAccessLimits::default();
    for access in [
        BorrowedAlternateAccess::Path(BorrowedAccessPath::from_slice(&steps)),
        BorrowedAlternateAccess::Branches(BorrowedAccessBranches::from_slice(&branches)),
    ] {
        let mut bytes = [0xa5; 256];
        assert!(access.encode_field_into(limits, &mut bytes[..1]).is_err());
        assert_eq!(bytes, [0xa5; 256]);
        let n = access.encode_field_into(limits, &mut bytes).unwrap();
        assert_eq!(
            BorrowedAlternateAccess::decode_field(&bytes[..n], limits).unwrap(),
            access
        );
        assert!(BorrowedAlternateAccess::decode_field(&bytes[..n - 1], limits).is_err());
        assert!(
            BorrowedAlternateAccess::decode_field(
                &bytes[..n],
                VariableAccessLimits {
                    max_alternate_access_depth: 1,
                    ..limits
                }
            )
            .is_err()
        );
        bytes[n] = 0xff;
        assert!(BorrowedAlternateAccess::decode_field(&bytes[..=n], limits).is_err());
    }
    assert!(BorrowedAlternateAccess::decode_field(&[], limits).is_err());
}
