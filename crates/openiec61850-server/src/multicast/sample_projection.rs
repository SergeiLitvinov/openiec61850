//! Explicit raw sample-to-Data mapping.
use alloc::{vec, vec::Vec};
use core::num::NonZeroU64;
use openiec61850_ethernet::sample_layout::{
    SampleIntegerScale, SampleLayout, SampleType, SampleValue,
};
use openiec61850_mms::{
    data::{BorrowedData, encoded_data_size},
    ied::scl_values::{InputProjectionLimits, InputValueProjection},
    runner::OwnedData,
    variable_access::type_description::TypeDescription as T,
};
use openiec61850_scl::engineering::PublisherBinding;
use openiec61850_scl::lexical::QualityWordFormat;

/// Explicit structure of one DataSet-output column, after its FCDA selection.
/// Every scalar identifies its wire field; mappings may reorder fields. Each field must
/// be used exactly once across the full set, including unselected columns. Padding,
/// and unassigned quality-word bits are never silently discarded.
pub enum SampleColumnMapping {
    /// Zero-based field index in the explicitly supplied SampleLayout.
    Field(usize),
    /// Apply an exact integer ratio to a signed or unsigned raw field, retaining
    /// its signedness. Fractional results and results outside the MMS type fail.
    ScaledInteger {
        /// Zero-based field index.
        field: usize,
        /// Numerator of the scale ratio.
        numerator: i64,
        /// Positive denominator of the scale ratio.
        denominator: NonZeroU64,
    },
    /// Explicit four-octet Quality word: wire positions0..12 occupy numeric bits31..19.
    /// The other19 bits must be zero. Produces exactly MMS BitString(13), without truncation.
    /// This is a caller-declared representation, not an inferred IEC9-2 layout.
    Quality13Msb(usize),
    /// Explicit four-octet position mask: numeric bit n is MMS wire position n (0..12).
    /// Numeric bits13..31 must be zero; validity is not a C enum or an implicit bit reversal.
    /// Produces exactly MMS BitString(13); caller selects the representation independently.
    Quality13Positions(usize),
    /// One mapping per array element, in Data order.
    Array(Vec<Self>),
    /// One mapping per named schema component, in the schema's declared order.
    Structure(Vec<Self>),
}
enum Kind {
    Boolean,
    Signed,
    Unsigned,
    Float32,
    Float64,
    Quality32,
    Quality13(QualityWordFormat),
    UtcTime,
}
enum Node {
    Field(usize, Kind),
    ScaledInteger(usize, SampleIntegerScale),
    Array(Vec<Self>),
    Structure(Vec<Self>),
}
/// Allocating typed conversion over a bounded, explicitly declared raw-SV profile.
/// Configure only after source/schema/membership admission. Feed sample bytes only after
/// the runtime validates publisher/ConfRev/counter/freshness. No transport or metadata
/// validation is performed here; there is no implied normative 9-2/CDC sample layout.
pub struct SampleValueProjection {
    layout: SampleLayout,
    columns: Vec<Node>,
    projection: InputValueProjection,
    limits: InputProjectionLimits,
}
impl SampleValueProjection {
    /// Compile exact output schemas and explicit raw-field mappings before publication.
    /// Boolean uses U8 with exactly 0/1; signed/unsigned preserve values within admitted
    /// schema precision; IEEE formats preserve all bits. Ordinary Quality fields map to BitString(32); explicit Quality13Msb/Positions mappings
    /// require BitString(13) and zero unassigned bits. UTC retains eight octets. Unsupported scalar/profile pairs reject.
    /// # Errors
    /// Column/shape/field coverage/type/source/resource mismatch or invalid projection.
    pub fn new(
        inputs: &[PublisherBinding],
        schemas: &[T],
        mappings: &[SampleColumnMapping],
        layout: &SampleLayout,
        limits: InputProjectionLimits,
    ) -> Result<Self, &'static str> {
        if schemas.len() != mappings.len() {
            return Err("sample projection column count");
        }
        let projection = InputValueProjection::new(inputs, schemas, limits)?;
        Self::with_projection(projection, schemas, mappings, layout, limits)
    }

    /// Compile a publisher layout without subscriber bindings. All columns are checked
    /// against their MMS schemas. No ExtRef selections or Enum catalogs are inferred.
    /// Use encode and decode for complete batches. Project returns no selected rows.
    /// # Errors
    /// Empty or invalid schema, incompatible mapping, incomplete coverage or exceeded limits.
    pub fn for_publisher(
        schemas: &[T],
        mappings: &[SampleColumnMapping],
        layout: &SampleLayout,
        limits: InputProjectionLimits,
    ) -> Result<Self, &'static str> {
        if schemas.len() != mappings.len() {
            return Err("sample projection column count");
        }
        let projection = InputValueProjection::for_publisher(schemas, limits)?;
        Self::with_projection(projection, schemas, mappings, layout, limits)
    }

    fn with_projection(
        projection: InputValueProjection,
        schemas: &[T],
        mappings: &[SampleColumnMapping],
        layout: &SampleLayout,
        limits: InputProjectionLimits,
    ) -> Result<Self, &'static str> {
        let mut seen = vec![false; layout.fields().len()];
        let mut nodes = 0usize;
        let mut columns = Vec::with_capacity(schemas.len());
        for (schema, mapping) in schemas.iter().zip(mappings) {
            columns.push(compile(
                schema, mapping, layout, &mut seen, &mut nodes, 1, limits,
            )?);
        }
        if seen.iter().any(|used| !used) {
            return Err("sample projection unused raw field");
        }
        Ok(Self {
            layout: layout.clone(),
            columns,
            projection,
            limits,
        })
    }
    /// Required exact sample length.
    pub fn byte_len(&self) -> usize {
        self.layout.byte_len()
    }
    /// Full column count, including columns not selected for ExtRef output.
    pub fn members(&self) -> usize {
        self.projection.members()
    }
    /// Encode all DataSet columns into a raw SV sample using the compiled field order.
    /// This allocates temporary field storage. All columns, including unselected ones,
    /// must pass the same schema checks as on receipt. No frame metadata is generated.
    /// # Errors
    /// A schema, scale, width, padding or length error leaves the destination unchanged.
    pub fn encode(&self, values: &[OwnedData], sample: &mut [u8]) -> Result<(), &'static str> {
        if sample.len() != self.byte_len() {
            return Err("sample projection payload length");
        }
        self.projection.project_owned(values)?;
        // Compilation proves each field is assigned exactly once.
        let mut fields = vec![SampleValue::Unsigned(0); self.layout.fields().len()];
        for (node, value) in self.columns.iter().zip(values) {
            encode_node(node, value, &mut fields)?;
        }
        self.layout
            .write_values(sample, &fields)
            .map_err(|_| "sample projection raw encode")
    }
    /// Decode and validate every DataSet column atomically. Result owns converted values.
    /// # Errors
    /// Wrong payload length, invalid Boolean, precision/enum/schema or aggregate limit.
    pub fn decode(&self, sample: &[u8]) -> Result<Vec<OwnedData>, &'static str> {
        let values = self.convert(sample)?;
        self.projection.project_owned(&values)?;
        Ok(values)
    }
    fn convert(&self, sample: &[u8]) -> Result<Vec<OwnedData>, &'static str> {
        if sample.len() != self.byte_len() {
            return Err("sample projection payload length");
        }
        self.columns
            .iter()
            .map(|node| decode(node, &self.layout, sample))
            .collect::<Result<Vec<_>, _>>()
    }
    /// Decode the full payload and return selected owned values in input-row order.
    /// All columns pass validation before any selected output is returned. This method
    /// allocates the full conversion plus selected copies; use decode() and projection()
    /// for borrowed selection over retained column storage.
    /// # Errors
    /// Same full-batch decoding/validation failures as decode().
    pub fn project(&self, sample: &[u8]) -> Result<Vec<OwnedData>, &'static str> {
        let values = self.convert(sample)?;
        let selected = self.projection.project_owned(&values)?;
        let mut nodes = 0;
        let mut octets = 0usize;
        for value in &selected {
            selected_nodes(*value, &mut nodes, self.limits.data.max_values)?;
            octets = octets
                .checked_add(
                    encoded_data_size(*value, self.limits.data)
                        .map_err(|_| "sample projection selected Data limits")?,
                )
                .filter(|size| *size <= self.limits.max_value_octets)
                .ok_or("sample projection selected byte limit")?;
        }
        Ok(selected.into_iter().map(OwnedData::from_core).collect())
    }
    /// Borrow the same compiled projection for selecting retained decoded column storage.
    pub fn projection(&self) -> &InputValueProjection {
        &self.projection
    }
}
fn selected_nodes(
    value: BorrowedData<'_>,
    count: &mut usize,
    maximum: usize,
) -> Result<(), &'static str> {
    if *count >= maximum {
        return Err("sample projection selected node limit");
    }
    *count += 1;
    if let BorrowedData::Array(children) | BorrowedData::Structure(children) = value {
        if children.len() > maximum - *count {
            return Err("sample projection selected node limit");
        }
        for child in children.iter() {
            selected_nodes(child, count, maximum)?;
        }
    }
    Ok(())
}
fn compile(
    schema: &T,
    mapping: &SampleColumnMapping,
    layout: &SampleLayout,
    seen: &mut [bool],
    nodes: &mut usize,
    depth: usize,
    limits: InputProjectionLimits,
) -> Result<Node, &'static str> {
    if depth > 64 || depth > limits.data.max_depth || *nodes >= limits.data.max_values {
        return Err("sample projection expanded node/depth limit");
    }
    *nodes += 1;
    match (schema, mapping) {
        (T::Array { count, element }, SampleColumnMapping::Array(elements))
            if usize::try_from(*count).ok() == Some(elements.len()) =>
        {
            if elements.len() > limits.data.max_values - *nodes {
                return Err("sample projection expanded node limit");
            }
            Ok(Node::Array(
                elements
                    .iter()
                    .map(|mapping| {
                        compile(element, mapping, layout, seen, nodes, depth + 1, limits)
                    })
                    .collect::<Result<_, _>>()?,
            ))
        }
        (T::Structure(fields), SampleColumnMapping::Structure(mappings))
            if fields.len() == mappings.len() =>
        {
            if fields.len() > limits.data.max_values - *nodes {
                return Err("sample projection expanded node limit");
            }
            Ok(Node::Structure(
                fields
                    .iter()
                    .zip(mappings)
                    .map(|(field, mapping)| {
                        compile(
                            &field.description,
                            mapping,
                            layout,
                            seen,
                            nodes,
                            depth + 1,
                            limits,
                        )
                    })
                    .collect::<Result<_, _>>()?,
            ))
        }
        (
            _,
            SampleColumnMapping::Field(field)
            | SampleColumnMapping::ScaledInteger { field, .. }
            | SampleColumnMapping::Quality13Msb(field)
            | SampleColumnMapping::Quality13Positions(field),
        ) => {
            let kind = scalar_kind(schema, mapping, layout.fields().get(*field))?;
            let used = seen
                .get_mut(*field)
                .ok_or("sample projection raw field index")?;
            if *used {
                return Err("sample projection duplicate raw field");
            }
            *used = true;
            if let SampleColumnMapping::ScaledInteger {
                numerator,
                denominator,
                ..
            } = mapping
            {
                if !matches!(kind, Kind::Signed | Kind::Unsigned) {
                    return Err(
                        "sample projection integer scaling requires an integer field and schema",
                    );
                }
                Ok(Node::ScaledInteger(
                    *field,
                    SampleIntegerScale {
                        numerator: *numerator,
                        denominator: *denominator,
                    },
                ))
            } else {
                Ok(Node::Field(*field, kind))
            }
        }
        _ => Err("sample projection mapping shape"),
    }
}
fn scalar_kind(
    schema: &T,
    mapping: &SampleColumnMapping,
    raw: Option<&SampleType>,
) -> Result<Kind, &'static str> {
    Ok(match mapping {
        SampleColumnMapping::Quality13Msb(_) | SampleColumnMapping::Quality13Positions(_) => {
            if !matches!(schema, T::BitString(13 | -13)) || raw != Some(&SampleType::Quality) {
                return Err("sample projection explicit Quality13 representation");
            }
            if matches!(mapping, SampleColumnMapping::Quality13Msb(_)) {
                Kind::Quality13(QualityWordFormat::MostSignificantFirst)
            } else {
                Kind::Quality13(QualityWordFormat::PositionMask)
            }
        }
        _ => match (schema, raw) {
            (T::Boolean, Some(SampleType::U8)) => Kind::Boolean,
            (
                T::Integer(_),
                Some(
                    SampleType::I8
                    | SampleType::I16
                    | SampleType::I24
                    | SampleType::I32
                    | SampleType::I64,
                ),
            ) => Kind::Signed,
            (
                T::Unsigned(_),
                Some(
                    SampleType::U8
                    | SampleType::U16
                    | SampleType::U24
                    | SampleType::U32
                    | SampleType::U64,
                ),
            ) => Kind::Unsigned,
            (
                T::FloatingPoint {
                    format_width: 32,
                    exponent_width: 8,
                },
                Some(SampleType::F32),
            ) => Kind::Float32,
            (
                T::FloatingPoint {
                    format_width: 64,
                    exponent_width: 11,
                },
                Some(SampleType::F64),
            ) => Kind::Float64,
            (T::BitString(32), Some(SampleType::Quality)) => Kind::Quality32,
            (T::UtcTime, Some(SampleType::UtcTime)) => Kind::UtcTime,
            _ => return Err("sample projection unsupported scalar representation"),
        },
    })
}
fn decode(node: &Node, layout: &SampleLayout, sample: &[u8]) -> Result<OwnedData, &'static str> {
    match node {
        Node::Array(nodes) => Ok(OwnedData::Array(
            nodes
                .iter()
                .map(|node| decode(node, layout, sample))
                .collect::<Result<_, _>>()?,
        )),
        Node::Structure(nodes) => Ok(OwnedData::Structure(
            nodes
                .iter()
                .map(|node| decode(node, layout, sample))
                .collect::<Result<_, _>>()?,
        )),
        Node::ScaledInteger(field, scale) => {
            let raw = layout
                .value(sample, *field)
                .map_err(|_| "sample projection raw decode")?;
            match scale.apply(raw)? {
                SampleValue::Signed(value) => Ok(OwnedData::Integer(value)),
                SampleValue::Unsigned(value) => Ok(OwnedData::Unsigned(value)),
                _ => Err("sample projection integer scaling requires an integer value"),
            }
        }
        Node::Field(field, kind) => {
            let value = layout
                .value(sample, *field)
                .map_err(|_| "sample projection raw decode")?;
            Ok(match (kind, value) {
                (Kind::Boolean, SampleValue::Unsigned(value)) if value <= 1 => {
                    OwnedData::Boolean(value != 0)
                }
                (Kind::Signed, SampleValue::Signed(value)) => OwnedData::Integer(value),
                (Kind::Unsigned, SampleValue::Unsigned(value)) => OwnedData::Unsigned(value),
                (Kind::Float32, SampleValue::Float32(bits)) => {
                    let mut bytes = vec![8];
                    bytes.extend_from_slice(&bits.to_be_bytes());
                    OwnedData::FloatingPoint(bytes)
                }
                (Kind::Float64, SampleValue::Float64(bits)) => {
                    let mut bytes = vec![11];
                    bytes.extend_from_slice(&bits.to_be_bytes());
                    OwnedData::FloatingPoint(bytes)
                }
                (Kind::Quality32, SampleValue::Quality(bits)) => OwnedData::BitString {
                    unused_bits: 0,
                    bytes: bits.to_be_bytes().to_vec(),
                },
                (Kind::Quality13(format), SampleValue::Quality(bits)) => {
                    let quality = format
                        .decode(bits)
                        .ok_or("sample projection invalid scalar value")?;
                    OwnedData::BitString {
                        unused_bits: quality.unused_bits(),
                        bytes: quality.bytes().to_vec(),
                    }
                }
                (Kind::UtcTime, SampleValue::UtcTime(bytes)) => OwnedData::UtcTime(bytes.to_vec()),
                _ => return Err("sample projection invalid scalar value"),
            })
        }
    }
}

fn encode_node(
    node: &Node,
    value: &OwnedData,
    fields: &mut [SampleValue],
) -> Result<(), &'static str> {
    use OwnedData as D;
    use SampleValue as S;
    const INVALID: &str = "sample projection invalid scalar value";
    match (node, value) {
        (Node::Array(nodes), D::Array(values)) | (Node::Structure(nodes), D::Structure(values)) => {
            if nodes.len() != values.len() {
                return Err("sample projection shape");
            }
            for (child, item) in nodes.iter().zip(values) {
                encode_node(child, item, fields)?;
            }
        }
        (Node::ScaledInteger(field, scale), D::Integer(v)) => {
            fields[*field] = scale.unapply(S::Signed(*v))?;
        }
        (Node::ScaledInteger(field, scale), D::Unsigned(v)) => {
            fields[*field] = scale.unapply(S::Unsigned(*v))?;
        }
        (Node::Field(field, kind), data) => {
            fields[*field] = match (kind, data) {
                (Kind::Boolean, D::Boolean(v)) => S::Unsigned(u64::from(*v)),
                (Kind::Signed, D::Integer(v)) => S::Signed(*v),
                (Kind::Unsigned, D::Unsigned(v)) => S::Unsigned(*v),
                (Kind::Float32, D::FloatingPoint(v)) => S::Float32(u32::from_be_bytes(
                    v.strip_prefix(&[8])
                        .ok_or(INVALID)?
                        .try_into()
                        .map_err(|_| INVALID)?,
                )),
                (Kind::Float64, D::FloatingPoint(v)) => S::Float64(u64::from_be_bytes(
                    v.strip_prefix(&[11])
                        .ok_or(INVALID)?
                        .try_into()
                        .map_err(|_| INVALID)?,
                )),
                (
                    Kind::Quality32,
                    D::BitString {
                        unused_bits: 0,
                        bytes,
                    },
                ) => S::Quality(u32::from_be_bytes(
                    bytes.as_slice().try_into().map_err(|_| INVALID)?,
                )),
                (Kind::Quality13(format), D::BitString { unused_bits, bytes }) => {
                    let quality = openiec61850_scl::lexical::SclBitString::from_wire(
                        "Quality",
                        bytes,
                        *unused_bits,
                    )
                    .ok_or(INVALID)?;
                    S::Quality(format.encode(quality).ok_or(INVALID)?)
                }
                (Kind::UtcTime, D::UtcTime(bytes)) => {
                    S::UtcTime(bytes.as_slice().try_into().map_err(|_| INVALID)?)
                }
                _ => return Err(INVALID),
            };
        }
        _ => return Err("sample projection shape"),
    }
    Ok(())
}
