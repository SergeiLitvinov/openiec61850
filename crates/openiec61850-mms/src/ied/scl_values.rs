//! Bounded typed ExtRef projection using exact named schemas, never guessed structure offsets.
use crate::{
    data::{BorrowedData, DataLimits, encoded_data_size},
    runner::OwnedData,
    variable_access::type_description::{
        BorrowedTypeDescription as T, TypeDescription, TypeLimits, decode_type_borrowed,
        encode_type,
    },
};
use alloc::vec::Vec;
use openiec61850_scl::engineering::PublisherBinding;
mod admission;
mod basic_type;
mod compile;
mod diagnostic;
mod numeric;
mod scalar;
pub use diagnostic::{
    ProjectionDiagnostic, ProjectionDiagnosticDetail, ProjectionReason, ProjectionStage,
};
pub use numeric::{parse_discrete_val, parse_float32_val, parse_float64_val};
pub use scalar::{DomainEnum, ScalarVal};
mod report_state;
pub use admission::{InputProjectionAdmission, ObservedReportBinding};
pub use basic_type::PHYCOMADDR_FIELDS;
use basic_type::matches_basic;
pub use report_state::InputReportState;

/// Prepare a borrowed MMS string from decoded XML character data using the
/// selected SCL string declaration. No output buffer is required.
pub fn parse_string_val<'a>(basic_type: &str, text: &'a str) -> Option<crate::data::Data<'a>> {
    use crate::data::Data;
    use openiec61850_scl::lexical::{normalize_value, visible_string_max};
    use openiec61850_scl::type_model::{
        LexicalValueStatus, TypeProfile, lexical_scalar_value_status,
    };
    let bytes = normalize_value(basic_type, text).as_bytes();
    let value = match basic_type {
        "Unicode255" => Data::MmsString(bytes),
        "ObjRef" | "Currency" => Data::VisibleString(bytes),
        name if visible_string_max(name).is_some() => Data::VisibleString(bytes),
        _ => return None,
    };
    (lexical_scalar_value_status(TypeProfile::Supported, basic_type, text)
        == LexicalValueStatus::Valid)
        .then_some(value)
}

/// Borrow a losslessly representable SCL string from MMS data. Rejects a
/// mismatched MMS tag or text whose normalization would alter the wire bytes.
pub fn string_val_text<'a>(basic_type: &str, value: BorrowedData<'a>) -> Option<&'a str> {
    let (BorrowedData::VisibleString(bytes) | BorrowedData::MmsString(bytes)) = value else {
        return None;
    };
    let text = core::str::from_utf8(bytes).ok()?;
    let parsed = parse_string_val(basic_type, text)?;
    (BorrowedData::from_owned(&parsed) == value).then_some(text)
}

/// Prepare an MMS Write value from a declared Enum label. Numeric labels are
/// resolved through the same catalog as any other label.
pub fn parse_enum_val(
    catalog: &openiec61850_scl::type_model::CheckedEnum<'_>,
    label: &str,
) -> Option<crate::data::Data<'static>> {
    Some(crate::data::Data::Integer(i64::from(
        catalog.entry(label)?.ordinal,
    )))
}

/// Prepare an MMS Write value from the supported Boolean, integer, time, float, octet and bit-field
/// Val spellings. Returned data borrows caller storage (64 bytes suffice for
/// all supported types). Invalid text and short buffers leave storage intact.
pub fn parse_special_val<'a>(
    basic_type: &str,
    text: &str,
    storage: &'a mut [u8],
) -> Option<crate::data::Data<'a>> {
    use crate::data::Data;
    use openiec61850_scl::lexical::{
        SclBitString, decode_entry_id, decode_entry_time, decode_octet64_into, decode_timestamp,
    };
    fn store<'a>(storage: &'a mut [u8], bytes: &[u8]) -> Option<&'a [u8]> {
        let out = storage.get_mut(..bytes.len())?;
        out.copy_from_slice(bytes);
        Some(out)
    }
    match basic_type {
        "FLOAT32" => Some(Data::FloatingPoint(store(
            storage,
            &parse_float32_val(text)?,
        )?)),
        "FLOAT64" => Some(Data::FloatingPoint(store(
            storage,
            &parse_float64_val(text)?,
        )?)),
        "Timestamp" => Some(Data::UtcTime(store(storage, &decode_timestamp(text)?)?)),
        "EntryTime" => Some(Data::BinaryTime(store(storage, &decode_entry_time(text)?)?)),
        "EntryID" => Some(Data::OctetString(store(storage, &decode_entry_id(text)?)?)),
        "Octet64" => {
            let len = decode_octet64_into(text, storage)?;
            Some(Data::OctetString(&storage[..len]))
        }
        kind if openiec61850_scl::lexical::bit_string_width(kind).is_some() => {
            let bits = SclBitString::from_lexical(basic_type, Some(text))?;
            Some(Data::BitString(crate::BitString {
                unused_bits: bits.unused_bits(),
                bytes: store(storage, bits.bytes())?,
            }))
        }
        _ => parse_discrete_val(basic_type, text),
    }
}

/// Recover the SCL Enum literal for an MMS signed integer using the selected
/// attribute's catalog. The returned label borrows the model, including when
/// empty. A type mismatch or unknown ordinal returns None.
pub fn enum_val_label<'a>(
    catalog: &openiec61850_scl::type_model::CheckedEnum<'a>,
    value: BorrowedData<'_>,
) -> Option<&'a str> {
    let BorrowedData::Integer(ordinal) = value else {
        return None;
    };
    Some(
        catalog
            .entry_by_ordinal(i32::try_from(ordinal).ok()?)?
            .label(),
    )
}

/// Write the SCL Val text for a borrowed MMS Boolean, integer, time, float, octet string or fixed bit
/// field using the declared SCL basic type. The text borrows caller storage.
/// Returns None without writing for a type mismatch, a lossy conversion or
/// insufficient capacity. The longest supported output is 88 bytes (Octet64).
pub fn write_special_val<'a>(
    basic_type: &str,
    value: BorrowedData<'_>,
    output: &'a mut [u8],
) -> Option<&'a str> {
    use openiec61850_scl::lexical::{
        SclBitString, encode_entry_time_into, encode_octet64_into, encode_timestamp_into,
    };
    match (basic_type, value) {
        (kind, BorrowedData::FloatingPoint(bytes)) => numeric::write_float_val(kind, bytes, output),
        (
            kind,
            value @ (BorrowedData::Integer(_)
            | BorrowedData::Unsigned(_)
            | BorrowedData::Boolean(_)),
        ) => numeric::write_discrete_val(kind, value, output),
        ("Timestamp", BorrowedData::UtcTime(bytes)) => {
            encode_timestamp_into(bytes.try_into().ok()?, output)
        }
        ("EntryTime", BorrowedData::BinaryTime(bytes)) => {
            encode_entry_time_into(bytes.try_into().ok()?, output)
        }
        ("EntryID", BorrowedData::OctetString(bytes)) if bytes.len() == 8 => {
            encode_octet64_into(bytes, output)
        }
        ("Octet64", BorrowedData::OctetString(bytes)) => encode_octet64_into(bytes, output),
        (kind, BorrowedData::BitString(bits)) => {
            SclBitString::from_wire(kind, bits.bytes, bits.unused_bits)?.write_digits(output)
        }
        _ => None,
    }
}

/// Admission and per-batch validation bounds; default profile does not expand arrays.
#[derive(Clone, Copy, Debug)]
pub struct InputProjectionLimits {
    /// Full publisher column quota.
    pub max_members: usize,
    /// Selected row quota.
    pub max_inputs: usize,
    /// Total encoded schema storage across columns.
    pub max_schema_octets: usize,
    /// Total encoded Data size across all supplied columns.
    pub max_value_octets: usize,
    /// Exact schema tree/name limits per column.
    pub types: TypeLimits,
    /// Data limits; max_values is also enforced over the entire column batch.
    pub data: DataLimits,
}
impl Default for InputProjectionLimits {
    fn default() -> Self {
        Self {
            max_members: 4096,
            max_inputs: 4096,
            max_schema_octets: 1024 * 1024,
            max_value_octets: 16 * 1024 * 1024,
            types: TypeLimits::default(),
            data: DataLimits::default(),
        }
    }
}
impl InputProjectionLimits {
    /// Validate per-schema and Data resource bounds without compiling rows or issuing I/O.
    /// Member/input count quotas are checked against the actual plan separately.
    /// # Errors
    /// Invalid type/Data depth, node, byte or identifier bounds.
    pub fn validate(self) -> Result<(), ProjectionDiagnostic> {
        if self.types.max_depth == 0
            || self.types.max_depth > 64
            || self.types.max_nodes == 0
            || self.types.max_identifier_length == 0
            || self.types.max_pdu_size == 0
        {
            return Err(ProjectionDiagnostic::new(
                ProjectionStage::Compile,
                ProjectionReason::InvalidArgument,
                "input projection schema limits",
            ));
        }
        if self.max_schema_octets == 0
            || self.max_value_octets == 0
            || self.data.max_encoded_size == 0
            || self.data.max_depth == 0
            || self.data.max_depth > 64
            || self.data.max_values == 0
        {
            return Err(ProjectionDiagnostic::new(
                ProjectionStage::Compile,
                ProjectionReason::InvalidArgument,
                "input projection limits",
            ));
        }
        Ok(())
    }
}
enum Step {
    Component(usize),
    Index(usize),
}
struct Row {
    member: usize,
    steps: Vec<Step>,
    enum_values: Option<Vec<i32>>,
    quality: bool,
}
/// Compiled input projection over full ordered DataSet-output schemas.
/// Schemas must describe each column after its FCDA AlternateAccess, from an admitted
/// source snapshot/profile. Named component positions follow the supplied schema's order.
/// Source identity, ConfRev and membership admission precede use; this object performs no I/O.
/// Rebuild when source configuration/schema changes. It establishes a bounded local mapping,
/// not normative CDC/edition acceptance or an atomic remote engineering snapshot.
pub struct InputValueProjection {
    schemas: Vec<Vec<u8>>,
    rows: Vec<Row>,
    limits: InputProjectionLimits,
    admission: Option<InputProjectionAdmission>,
}
impl InputValueProjection {
    /// Immutable construction and per-batch validation bounds.
    pub const fn limits(&self) -> InputProjectionLimits {
        self.limits
    }
    /// Compile named SCL paths and explicit terminal-array extraction against admitted schemas.
    /// Exact SCL basic type/cardinality and enum ordinals constrain selected outputs. Unknown
    /// names, duplicate names along a selected path, unsupported basic profiles or shape changes
    /// reject the whole plan. Scalar columns selected by indexed FCDA are never indexed twice.
    /// # Errors
    /// Empty/excessive rows/schema, invalid type, missing component, array or source-type mismatch.
    pub fn new(
        inputs: &[PublisherBinding],
        schemas: &[TypeDescription],
        limits: InputProjectionLimits,
    ) -> Result<Self, &'static str> {
        Self::new_detailed(inputs, schemas, limits).map_err(|diagnostic| diagnostic.message)
    }
    /// Compile with typed native failure positions/reasons; failed compilation publishes no plan.
    /// # Errors
    /// Same complete admission failures as new(), with stable diagnostics instead of text alone.
    pub fn new_detailed(
        inputs: &[PublisherBinding],
        schemas: &[TypeDescription],
        limits: InputProjectionLimits,
    ) -> Result<Self, ProjectionDiagnostic> {
        compile::build(Some(inputs), schemas, limits)
    }
    /// Validate publisher columns without creating subscriber selections or live admission.
    /// Projection checks every schema and returns an empty selection on success.
    /// No external Enum catalog or ExtRef constraints are inferred.
    /// # Errors
    /// Invalid limits, empty schemas, unsupported type or exceeded schema budget.
    pub fn for_publisher(
        schemas: &[TypeDescription],
        limits: InputProjectionLimits,
    ) -> Result<Self, &'static str> {
        compile::build(None, schemas, limits).map_err(|diagnostic| diagnostic.message)
    }
    /// Number of selected output rows in construction order.
    pub fn inputs(&self) -> usize {
        self.rows.len()
    }
    /// Full expected publisher column count.
    pub fn members(&self) -> usize {
        self.schemas.len()
    }
    /// Complete canonical BER TypeDescription of one DataSet-output column, in original order.
    /// Includes unselected columns and full selected container schemas after FCDA AlternateAccess.
    /// None means an out-of-range column; no new query or reconstruction is performed.
    pub fn schema(&self, member: usize) -> Option<&[u8]> {
        self.schemas.get(member).map(Vec::as_slice)
    }
    /// Live observation provenance, present only after the shared snapshot operation succeeds.
    /// Caller-supplied schema compilation does not create observation authority.
    pub fn admission(&self) -> Option<&InputProjectionAdmission> {
        self.admission.as_ref()
    }
    pub(super) fn admit(&mut self, admission: InputProjectionAdmission) {
        self.admission = Some(admission);
    }
    /// Validate the complete column batch before returning borrowed selected outputs.
    /// Unselected columns also require exact admitted schemas; no partial output escapes.
    /// Values borrow their original storage and cannot outlive it. No recursive copy is made.
    /// # Errors
    /// Count, resource, schema/width/array/enum or extraction failure.
    pub fn project<'v>(
        &self,
        values: &[BorrowedData<'v>],
    ) -> Result<Vec<BorrowedData<'v>>, &'static str> {
        if values.len() != self.schemas.len() {
            return Err("input projection column count");
        }
        let mut octets = 0usize;
        let mut nodes = 0usize;
        for (schema, value) in self.schemas.iter().zip(values) {
            count_values(*value, 1, &mut nodes, self.limits.data)?;
            octets = octets
                .checked_add(
                    encoded_data_size(*value, self.limits.data)
                        .map_err(|_| "input projection Data limits")?,
                )
                .filter(|total| *total <= self.limits.max_value_octets)
                .ok_or("input projection aggregate bytes")?;
            let schema = decode_type_borrowed(schema, self.limits.types)
                .map_err(|_| "input projection type limits")?;
            if !schema
                .check_value(*value, self.limits.types, self.limits.data)
                .map_err(|_| "input projection Data validation")?
            {
                return Err("input projection schema mismatch");
            }
        }
        let mut output = Vec::with_capacity(self.rows.len());
        for row in &self.rows {
            let mut value = values[row.member];
            for step in &row.steps {
                value = match (step, value) {
                    (Step::Component(index), BorrowedData::Structure(fields)) => {
                        fields.iter().nth(*index)
                    }
                    (Step::Index(index), BorrowedData::Array(elements)) => {
                        elements.iter().nth(*index)
                    }
                    _ => None,
                }
                .ok_or("input projection path shape")?;
            }
            if let Some(ordinals) = &row.enum_values {
                if let BorrowedData::Array(elements) = value {
                    for element in elements.iter() {
                        enum_value(element, ordinals)?;
                    }
                } else {
                    enum_value(value, ordinals)?;
                }
            }
            if row.quality {
                if let BorrowedData::Array(elements) = value {
                    for element in elements.iter() {
                        quality_value(element)?;
                    }
                } else {
                    quality_value(value)?;
                }
            }
            output.push(value);
        }
        Ok(output)
    }
    /// Project owned client/report values through borrowed views, without copying their trees.
    /// # Errors
    /// Same complete-batch admission and projection failures as project().
    pub fn project_owned<'v>(
        &self,
        values: &'v [OwnedData],
    ) -> Result<Vec<BorrowedData<'v>>, &'static str> {
        if values.len() != self.schemas.len() {
            return Err("input projection column count");
        }
        self.project(
            &values
                .iter()
                .map(OwnedData::borrow_data)
                .collect::<Vec<_>>(),
        )
    }
    /// Validate/project complete GOOSE allData after external source/ConfRev/freshness admission.
    /// Outputs borrow immutable wire bytes. Count, malformed/trailing or type/resource mismatch
    /// rejects the whole batch; no partial selected values escape.
    /// # Errors
    /// BER/Data/schema/source/resource or projection mismatch.
    pub fn project_goose<'v>(
        &self,
        all_data: &'v [u8],
        entry_count: u32,
    ) -> Result<Vec<BorrowedData<'v>>, &'static str> {
        if usize::try_from(entry_count).ok() != Some(self.schemas.len())
            || all_data.len() > self.limits.max_value_octets
        {
            return Err("input projection GOOSE count/bytes");
        }
        let mut rest = all_data;
        let mut values = Vec::with_capacity(self.schemas.len());
        for _ in &self.schemas {
            let (_, next) =
                openiec61850_ber::decode_tlv(rest).map_err(|_| "input projection GOOSE BER")?;
            let length = rest.len() - next.len();
            values.push(
                crate::data::decode_data_borrowed_with_limits(&rest[..length], self.limits.data)
                    .map_err(|_| "input projection GOOSE Data")?,
            );
            rest = next;
        }
        if !rest.is_empty() {
            return Err("input projection GOOSE trailing values");
        }
        self.project(&values)
    }
    /// Project a complete full-column report/GI snapshot. Segment/partial inclusion and
    /// access failures reject; callers must reconcile deltas before using this full-state API.
    /// Identity, ConfRev and continuity checks belong to the original report monitor.
    /// # Errors
    /// Partial/segmented/count/order/access, schema/resource or extraction failure.
    pub fn project_report<'v>(
        &self,
        report: &'v crate::ied::report_data::IedReport,
    ) -> Result<Vec<BorrowedData<'v>>, &'static str> {
        if report.more_segments
            || report.member_count != self.members()
            || report.members.len() != self.members()
        {
            return Err("input projection requires a complete full-column report");
        }
        let mut values = Vec::with_capacity(self.members());
        for (index, member) in report.members.iter().enumerate() {
            if member.index != index {
                return Err("input projection report column order");
            }
            let crate::runner::ReadResult::Success(value) = &member.value else {
                return Err("input projection report access failure");
            };
            values.push(value.borrow_data());
        }
        self.project(&values)
    }
}
fn count_values(
    value: BorrowedData<'_>,
    depth: usize,
    nodes: &mut usize,
    limits: DataLimits,
) -> Result<(), &'static str> {
    if depth > limits.max_depth || depth > 64 || *nodes >= limits.max_values {
        return Err("input projection aggregate nodes/depth");
    }
    *nodes += 1;
    if let BorrowedData::Array(children) | BorrowedData::Structure(children) = value {
        if children.len() > limits.max_values - *nodes {
            return Err("input projection aggregate nodes/depth");
        }
        for child in children.iter() {
            count_values(child, depth + 1, nodes, limits)?;
        }
    }
    Ok(())
}
fn enum_value(value: BorrowedData<'_>, ordinals: &[i32]) -> Result<(), &'static str> {
    let BorrowedData::Integer(value) = value else {
        return Err("input projection enum representation");
    };
    if i32::try_from(value).is_ok_and(|ordinal| ordinals.binary_search(&ordinal).is_ok()) {
        Ok(())
    } else {
        Err("input projection undeclared enum ordinal")
    }
}

fn quality_value(value: BorrowedData<'_>) -> Result<(), &'static str> {
    crate::iec_values::IecQuality::from_data(value, 13)
        .map(|_| ())
        .map_err(|_| "input projection Quality requires exactly13 bits")
}
