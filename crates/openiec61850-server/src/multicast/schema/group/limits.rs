//! Explicit retained protocol quotas; independent of allocator overhead.
use super::SclMulticastSchemaAdmission;
/// Complete group bounds. Retained protocol bytes/rows are charged per installation,
/// including invalidated history and conservatively repeated shared XML; not allocator usage.
#[derive(Clone, Copy, Debug)]
pub struct SclMulticastGroupLimits {
    /// Owned MMS clients, 1..1024.
    pub maximum_connections: usize,
    /// Installed/history entries, 1..1024. Remove history explicitly to reclaim its quota.
    pub maximum_streams: usize,
    /// Shared receive storage,64..65535 bytes.
    pub maximum_frame: usize,
    /// Sum of original SCL XML bytes per retained installation.
    pub maximum_source_octets: usize,
    /// Sum of canonical complete output-column schemas per retained installation.
    pub maximum_schema_octets: usize,
    /// Sum of retained DataSet directory response bytes.
    pub maximum_directory_octets: usize,
    /// Sum of selected ExtRef output rows, including invalidated history.
    pub maximum_inputs: usize,
}
impl Default for SclMulticastGroupLimits {
    fn default() -> Self {
        Self {
            maximum_connections: 32,
            maximum_streams: 64,
            maximum_frame: 1522,
            maximum_source_octets: 16 * 1024 * 1024,
            maximum_schema_octets: 4 * 1024 * 1024,
            maximum_directory_octets: 4 * 1024 * 1024,
            maximum_inputs: 4096,
        }
    }
}
/// Current retained protocol accounting. Source sharing is deliberately charged repeatedly;
/// metadata/allocator overhead and caller-held source storage are not heap-reservation claims.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SclMulticastGroupUsage {
    /// Original SCL XML octets, per retained installation.
    pub source_octets: usize,
    /// Canonical output-column schema octets.
    pub schema_octets: usize,
    /// Retained complete DataSet directory response octets.
    pub directory_octets: usize,
    /// Selected ExtRef rows, including invalidated entries.
    pub inputs: usize,
}
impl SclMulticastGroupUsage {
    pub(super) fn cost(admission: &SclMulticastSchemaAdmission) -> Option<Self> {
        let projection = admission.projection();
        let mut schemas = 0usize;
        for member in 0..projection.members() {
            schemas = schemas.checked_add(projection.schema(member)?.len())?;
        }
        Some(Self {
            source_octets: admission.source.document.original().len(),
            schema_octets: schemas,
            directory_octets: admission
                .observation()
                .data_set_schemas()
                .directory()
                .encoded_len(),
            inputs: projection.inputs(),
        })
    }
    pub(super) fn add(self, cost: Self) -> Option<Self> {
        Some(Self {
            source_octets: self.source_octets.checked_add(cost.source_octets)?,
            schema_octets: self.schema_octets.checked_add(cost.schema_octets)?,
            directory_octets: self.directory_octets.checked_add(cost.directory_octets)?,
            inputs: self.inputs.checked_add(cost.inputs)?,
        })
    }
    pub(super) fn fits(self, limits: SclMulticastGroupLimits) -> bool {
        self.source_octets <= limits.maximum_source_octets
            && self.schema_octets <= limits.maximum_schema_octets
            && self.directory_octets <= limits.maximum_directory_octets
            && self.inputs <= limits.maximum_inputs
    }
}
