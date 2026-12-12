//! Validate schema storage and compile only explicit names/indices into projection steps.
use super::{
    InputProjectionLimits, InputValueProjection, Row, Step, T, TypeDescription, Vec,
    decode_type_borrowed, encode_type, matches_basic,
};
use super::{ProjectionDiagnostic as D, ProjectionReason as R, ProjectionStage as S};
use openiec61850_scl::engineering::PublisherBinding;
fn fail(reason: R, message: &'static str) -> D {
    D::new(S::Compile, reason, message)
}

pub(super) fn build(
    selections: Option<&[PublisherBinding]>,
    schemas: &[TypeDescription],
    limits: InputProjectionLimits,
) -> Result<InputValueProjection, D> {
    limits.validate()?;
    if selections.is_some_and(<[_]>::is_empty) || schemas.is_empty() {
        return Err(fail(R::InvalidArgument, "input projection limits"));
    }
    let inputs = selections.unwrap_or_default();
    if inputs.len() > limits.max_inputs || schemas.len() > limits.max_members {
        return Err(fail(R::Quota, "input projection limits"));
    }
    let mut stored = Vec::with_capacity(schemas.len());
    let mut octets = 0usize;
    for (member, schema) in schemas.iter().enumerate() {
        let mut bytes = Vec::new();
        encode_type(schema, limits.types, &mut bytes).map_err(|error| {
            fail(
                super::diagnostic::codec_reason(&error).unwrap_or(R::SchemaMismatch),
                "input projection schema limits",
            )
            .at_member(member)
        })?;
        octets = octets
            .checked_add(bytes.len())
            .filter(|total| *total <= limits.max_schema_octets)
            .ok_or_else(|| {
                fail(R::Quota, "input projection aggregate schema bytes").at_member(member)
            })?;
        stored.push(bytes);
    }
    let mut rows = Vec::with_capacity(inputs.len());
    let mut enum_entries = 0usize;
    for (index, input) in inputs.iter().enumerate() {
        enum_entries = enum_entries
            .checked_add(input.input.enum_values.as_ref().map_or(0, Vec::len))
            .filter(|total| *total <= limits.data.max_values)
            .ok_or_else(|| {
                fail(R::Quota, "input projection enum metadata limit").at_input(index, input.member)
            })?;
        let row = compile_row(input, &stored, limits)
            .map_err(|diagnostic| diagnostic.at_input(index, input.member))?;
        rows.push(row);
    }
    Ok(InputValueProjection {
        schemas: stored,
        rows,
        limits,
        admission: None,
    })
}

#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn compile_row(
    input: &PublisherBinding,
    stored: &[Vec<u8>],
    limits: InputProjectionLimits,
) -> Result<Row, D> {
    let bytes = stored
        .get(input.member)
        .ok_or_else(|| fail(R::InvalidArgument, "input projection member index"))?;
    let mut kind = decode_type_borrowed(bytes, limits.types)
        .map_err(|_| fail(R::Protocol, "input projection schema"))?;
    let mut steps = Vec::new();
    if input
        .projection
        .len()
        .saturating_add(input.projection_arrays.len())
        .saturating_add(usize::from(input.payload_array_index.is_some()))
        > limits.types.max_depth
    {
        return Err(fail(R::Quota, "input projection combined path depth"));
    }
    let mut arrays = input.projection_arrays.iter().peekable();
    if input
        .projection_arrays
        .windows(2)
        .any(|pair| pair[0].before_component >= pair[1].before_component)
    {
        return Err(fail(
            R::InvalidArgument,
            "input projection array step order",
        ));
    }
    for (selection, name) in input.projection.iter().enumerate() {
        if let Some(array) = arrays
            .peek()
            .filter(|array| array.before_component == selection)
        {
            let T::Array { count, element } = kind.node() else {
                return Err(fail(
                    R::SchemaMismatch,
                    "input projection intermediate array mismatch",
                )
                .at_selection(selection));
            };
            if count != array.count || array.index >= count || count == 0 {
                return Err(fail(
                    R::ArrayCardinality,
                    "input projection intermediate cardinality/index mismatch",
                )
                .at_selection(selection)
                .counts(array.count as usize, count as usize));
            }
            steps
                .push(Step::Index(usize::try_from(array.index).map_err(|_| {
                    fail(R::InvalidArgument, "input projection index")
                })?));
            kind = element;
            arrays.next();
        }
        let T::Structure(fields) = kind.node() else {
            return Err(fail(
                R::SchemaMismatch,
                "input projection component on nonstructure",
            )
            .at_selection(selection)
            .names(name.as_bytes(), &[]));
        };
        let mut found = fields
            .iter()
            .enumerate()
            .filter(|(_, field)| field.name == Some(name.as_bytes()));
        let (index, field) = found.next().ok_or_else(|| {
            fail(
                R::ComponentMissing,
                "input projection missing named component",
            )
            .at_selection(selection)
            .names(name.as_bytes(), &[])
        })?;
        if found.next().is_some() {
            return Err(fail(
                R::ComponentAmbiguous,
                "input projection ambiguous named component",
            )
            .at_selection(selection)
            .names(name.as_bytes(), &[]));
        }
        steps.push(Step::Component(index));
        kind = field.description;
    }
    if arrays.next().is_some() {
        return Err(fail(
            R::InvalidArgument,
            "input projection intermediate array position",
        ));
    }
    let base = array_base(input, kind, &mut steps)?;
    validate_basic(input, base)?;
    let mut enum_values = input.input.enum_values.clone();
    if let Some(ordinals) = &mut enum_values {
        if input.input.basic_type.as_deref() != Some("Enum") {
            return Err(fail(
                R::InvalidArgument,
                "input projection enum metadata on non-Enum",
            ));
        }
        ordinals.sort_unstable();
        if ordinals.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(fail(
                R::InvalidArgument,
                "input projection duplicate enum ordinal",
            ));
        }
    }
    Ok(Row {
        member: input.member,
        steps,
        enum_values,
        quality: input.input.basic_type.as_deref() == Some("Quality"),
    })
}

fn array_base<'a>(
    input: &PublisherBinding,
    kind: crate::variable_access::type_description::BorrowedType<'a>,
    steps: &mut Vec<Step>,
) -> Result<crate::variable_access::type_description::BorrowedType<'a>, D> {
    let terminal_count = input.input.array_count;
    match (input.array_index, input.payload_array_index) {
        (Some(index), _) if index >= terminal_count => {
            return Err(fail(
                R::InvalidArgument,
                "input projection terminal index out of range",
            ));
        }
        (selected, Some(payload)) if selected != Some(payload) => {
            return Err(fail(
                R::InvalidArgument,
                "input projection payload index differs from selection",
            ));
        }
        (Some(_), None) if input.indexed_array_count != Some(terminal_count) => {
            return Err(fail(
                R::InvalidArgument,
                "input projection indexed member lacks terminal cardinality",
            ));
        }
        _ => {}
    }
    let base = if input.input.array_count > 0
        && input.payload_array_index.is_none()
        && input.array_index.is_none()
    {
        let T::Array { count, element } = kind.node() else {
            return Err(fail(
                R::SchemaMismatch,
                "input projection source array mismatch",
            ));
        };
        if count != input.input.array_count {
            return Err(fail(
                R::ArrayCardinality,
                "input projection source cardinality mismatch",
            )
            .counts(input.input.array_count as usize, count as usize));
        }
        element
    } else if let Some(index) = input.payload_array_index {
        let T::Array { count, element } = kind.node() else {
            return Err(fail(
                R::SchemaMismatch,
                "input projection source array mismatch",
            ));
        };
        if count != input.input.array_count || index >= count {
            return Err(fail(
                R::ArrayCardinality,
                "input projection source cardinality/index mismatch",
            )
            .counts(input.input.array_count as usize, count as usize));
        }
        steps.push(Step::Index(
            index
                .try_into()
                .map_err(|_| fail(R::InvalidArgument, "input projection index"))?,
        ));
        element
    } else {
        kind
    };
    Ok(base)
}
fn validate_basic(
    input: &PublisherBinding,
    base: crate::variable_access::type_description::BorrowedType<'_>,
) -> Result<(), D> {
    let compatible = matches_basic(input.input.basic_type.as_deref(), base.node());
    if compatible != Some(true) {
        let reason = if compatible.is_some() {
            R::SchemaMismatch
        } else {
            R::Unsupported
        };
        return Err(fail(
            reason,
            "input projection SCL basic type mismatch/unsupported profile",
        )
        .names(
            input
                .input
                .basic_type
                .as_deref()
                .unwrap_or("Struct")
                .as_bytes(),
            &[],
        ));
    }
    if input.input.basic_type.as_deref() == Some("Enum") {
        let ordinals = input
            .input
            .enum_values
            .as_ref()
            .filter(|values| !values.is_empty())
            .ok_or_else(|| fail(R::Unsupported, "input projection enum declaration"))?;
        let kind = base.node();
        if ordinals
            .iter()
            .any(|&ordinal| !super::basic_type::enum_ordinal_fits(kind, ordinal))
        {
            return Err(fail(R::SchemaMismatch, "input projection enum precision"));
        }
    }
    Ok(())
}
