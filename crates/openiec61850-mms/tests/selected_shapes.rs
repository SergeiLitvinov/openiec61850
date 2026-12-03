//! Typed selected-array admission is separate from raw codecs; all fixtures use borrowed views.
use openiec61850_mms::{
    data::{BorrowedData as D, BorrowedDataValues as Values, DataLimits},
    variable_access::{
        AlternateAccessStep, BorrowedAccessBranch, BorrowedAccessBranches, BorrowedAccessPath,
        BorrowedAlternateAccess, BorrowedVariableAccess, BorrowedVariableSpecification,
        BorrowedVariables, BorrowedWriteRequest, ObjectName, VariableAccessError,
        VariableAccessLimits, decode_write_request_borrowed, encode_write_request_into,
    },
};
fn request<'a>(
    variables: &'a [BorrowedVariableSpecification<'a>],
    values: &'a [D<'a>],
) -> BorrowedWriteRequest<'a> {
    BorrowedWriteRequest {
        variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
            variables,
        )),
        values: Values::from_slice(values),
    }
}
fn variable(access: BorrowedAlternateAccess<'_>) -> BorrowedVariableSpecification<'_> {
    BorrowedVariableSpecification {
        name: ObjectName::VmdSpecific(b"value"),
        alternate_access: Some(access),
    }
}
fn range(n: u32) -> AlternateAccessStep<'static> {
    AlternateAccessStep::IndexRange {
        low_index: 1,
        number_of_elements: n,
    }
}
#[test]
fn ranged_scalar_short_long_and_decoded_wire_refuse_without_touching_raw_codec() {
    let variables = [variable(BorrowedAlternateAccess::Selection(range(2)))];
    let one = [D::Integer(1)];
    let three = [D::Integer(1), D::Integer(2), D::Integer(3)];
    for value in [
        D::Integer(1),
        D::Array(Values::from_slice(&one)),
        D::Array(Values::from_slice(&three)),
    ] {
        let values = [value];
        let r = request(&variables, &values);
        assert_eq!(
            r.validate_selection_shapes(VariableAccessLimits::default()),
            Err(VariableAccessError::WriteSelectionShapeMismatch { member: 0 })
        );
        let mut wire = [0xCC; 256];
        let n = encode_write_request_into(7, r, &mut wire).unwrap();
        let (_, decoded) = decode_write_request_borrowed(&wire[..n]).unwrap();
        assert_eq!(
            decoded.validate_selection_shapes(VariableAccessLimits::default()),
            Err(VariableAccessError::WriteSelectionShapeMismatch { member: 0 })
        );
    }
    let two = [D::Integer(1), D::Integer(2)];
    let values = [D::Array(Values::from_slice(&two))];
    assert_eq!(
        request(&variables, &values).validate_selection_shapes(VariableAccessLimits::default()),
        Ok(())
    );
}
#[test]
fn single_unnamed_branch_alias_cannot_bypass_range_shape_policy() {
    let path = [range(2)];
    let branches = [BorrowedAccessBranch {
        component_name: None,
        path: BorrowedAccessPath::from_slice(&path),
    }];
    let variables = [variable(BorrowedAlternateAccess::Branches(
        BorrowedAccessBranches::from_slice(&branches),
    ))];
    let one = [D::Integer(1)];
    let values = [D::Array(Values::from_slice(&one))];
    assert_eq!(
        request(&variables, &values).validate_selection_shapes(VariableAccessLimits::default()),
        Err(VariableAccessError::WriteSelectionShapeMismatch { member: 0 })
    );
}
#[test]
fn nested_ranges_preserve_each_dimension_and_enforce_selected_work_budget() {
    let path = [
        AlternateAccessStep::Component(b"outer"),
        range(2),
        AlternateAccessStep::Component(b"inner"),
        range(3),
    ];
    let variables = [variable(BorrowedAlternateAccess::Path(
        BorrowedAccessPath::from_slice(&path),
    ))];
    let three = [D::Integer(1), D::Integer(2), D::Integer(3)];
    let two = [D::Integer(1), D::Integer(2)];
    let correct = [D::Array(Values::from_slice(&three)); 2];
    let wrong = [correct[0], D::Array(Values::from_slice(&two))];
    let values = [D::Array(Values::from_slice(&wrong))];
    assert_eq!(
        request(&variables, &values).validate_selection_shapes(VariableAccessLimits::default()),
        Err(VariableAccessError::WriteSelectionShapeMismatch { member: 0 })
    );
    let values = [D::Array(Values::from_slice(&correct))];
    let r = request(&variables, &values);
    assert_eq!(
        r.validate_selection_shapes(VariableAccessLimits::default()),
        Ok(())
    );
    assert!(matches!(
        r.validate_selection_shapes(VariableAccessLimits {
            data: DataLimits {
                max_values: 8,
                ..DataLimits::default()
            },
            ..VariableAccessLimits::default()
        }),
        Err(VariableAccessError::ResourceLimitExceeded { .. })
    ));
    assert!(matches!(
        r.validate_selection_shapes(VariableAccessLimits {
            max_alternate_access_depth: 3,
            ..VariableAccessLimits::default()
        }),
        Err(VariableAccessError::ResourceLimitExceeded { .. })
    ));
}
#[test]
fn all_elements_requires_array_and_reports_the_explicit_member_position() {
    let variables = [
        variable(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::Index(1),
        )),
        variable(BorrowedAlternateAccess::Selection(
            AlternateAccessStep::AllElements,
        )),
    ];
    let values = [D::Integer(1), D::Integer(2)];
    assert_eq!(
        request(&variables, &values).validate_selection_shapes(VariableAccessLimits::default()),
        Err(VariableAccessError::WriteSelectionShapeMismatch { member: 1 })
    );
    let one = [D::Integer(2)];
    let values = [values[0], D::Array(Values::from_slice(&one))];
    assert_eq!(
        request(&variables, &values).validate_selection_shapes(VariableAccessLimits::default()),
        Ok(())
    );
}
