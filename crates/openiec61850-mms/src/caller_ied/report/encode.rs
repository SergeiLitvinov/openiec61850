//! Shared producer for complete IEC report segments over the existing MMS encoder.
use super::{CallerReportMember, ReportClass, valid_report_text};
use crate::{
    BitString,
    data::BorrowedData,
    variable_access::{
        BorrowedAccessResult, BorrowedAccessResults, BorrowedVariableAccess, ObjectName,
        VariableAccessError,
        borrowed::GeneratedReadSource,
        information_report::{
            BorrowedInformationReport, InformationReportLimits, encode_information_report_into,
            information_report_size,
        },
    },
};
/// Explicit metadata for one immutable report segment; no RCB state or counters are advanced.
#[derive(Clone, Copy)]
pub struct CallerIedReportHeader<'a> {
    /// Configured report identity.
    pub report_id: &'a str,
    /// Explicit sequence-width profile.
    pub class: ReportClass,
    /// Exact OptFlds octets; reserved bits must be zero.
    pub options: [u8; 2],
    /// Required by option 1; URCB <=255, BRCB <=65535.
    pub sequence: Option<u16>,
    /// Required six-octet binary timestamp when option 2 is enabled.
    pub timestamp: Option<&'a [u8; 6]>,
    /// Required by option 4.
    pub data_set: Option<&'a str>,
    /// Required by option 6.
    pub buffer_overflow: Option<bool>,
    /// Required eight-octet identity when option 7 is enabled.
    pub entry_id: Option<&'a [u8; 8]>,
    /// Required by option 8.
    pub configuration_revision: Option<u32>,
    /// Required by option 9, including explicit zero for an unsegmented segment profile.
    pub subsequence: Option<u16>,
    /// Encoded only with option 9; must be false when that option is disabled.
    pub more_segments: bool,
    /// Complete configured data-set size, independent of sparse included count.
    pub member_count: usize,
}

impl core::fmt::Debug for CallerIedReportHeader<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CallerIedReportHeader")
            .field("class", &self.class)
            .field("options", &self.options)
            .field("sequence", &self.sequence)
            .field("buffer_overflow", &self.buffer_overflow)
            .field("configuration_revision", &self.configuration_revision)
            .field("subsequence", &self.subsequence)
            .field("more_segments", &self.more_segments)
            .field("member_count", &self.member_count)
            .finish_non_exhaustive()
    }
}
/// Independent data-set and whole MMS/result/Data quotas.
#[derive(Clone, Copy, Debug)]
pub struct CallerIedReportEncodeLimits {
    /// Complete configured member bound, including omitted members.
    pub maximum_members: usize,
    /// Shared MMS InformationReport profile.
    pub report: InformationReportLimits,
}
impl Default for CallerIedReportEncodeLimits {
    fn default() -> Self {
        Self {
            maximum_members: 4096,
            report: InformationReportLimits::default(),
        }
    }
}
fn invalid() -> VariableAccessError {
    VariableAccessError::MissingField("complete IEC report segment metadata")
}
fn enabled(options: [u8; 2], bit: usize) -> bool {
    options[bit / 8] & (0x80 >> (bit % 8)) != 0
}
/// Sealed library-only immutable source; applications cannot change fields between passes.
pub(crate) trait GeneratedReportMembers: core::fmt::Debug {
    fn count(&self) -> usize;
    fn index(&self, position: usize) -> usize;
    fn reference(&self, position: usize) -> Option<&str>;
    fn value(&self, position: usize) -> BorrowedAccessResult<'_>;
    fn reason(&self, position: usize) -> Option<&u8>;
}
#[derive(Clone, Copy, Debug)]
enum Members<'a> {
    Slice(&'a [CallerReportMember<'a>]),
    Generated(&'a dyn GeneratedReportMembers),
}
impl<'a> Members<'a> {
    fn len(self) -> usize {
        match self {
            Self::Slice(s) => s.len(),
            Self::Generated(s) => s.count(),
        }
    }
    fn index(self, n: usize) -> usize {
        match self {
            Self::Slice(s) => s[n].index,
            Self::Generated(s) => s.index(n),
        }
    }
    fn reference(self, n: usize) -> Option<&'a str> {
        match self {
            Self::Slice(s) => s[n].reference,
            Self::Generated(s) => s.reference(n),
        }
    }
    fn value(self, n: usize) -> BorrowedAccessResult<'a> {
        match self {
            Self::Slice(s) => s[n].value,
            Self::Generated(s) => s.value(n),
        }
    }
    fn reason(self, n: usize) -> Option<&'a u8> {
        match self {
            Self::Slice(s) => s[n].reason.as_ref(),
            Self::Generated(s) => s.reason(n),
        }
    }
}
#[derive(Debug)]
struct Fields<'a> {
    header: CallerIedReportHeader<'a>,
    members: Members<'a>,
    inclusion: &'a [u8],
    prefix: usize,
}
impl Fields<'_> {
    fn prefix(&self) -> [Option<BorrowedData<'_>>; 11] {
        let h = self.header;
        let has = |bit| enabled(h.options, bit);
        [
            Some(BorrowedData::VisibleString(h.report_id.as_bytes())),
            Some(BorrowedData::BitString(BitString {
                unused_bits: 6,
                bytes: &self.header.options,
            })),
            h.sequence
                .filter(|_| has(1))
                .map(|n| BorrowedData::Unsigned(u64::from(n))),
            h.timestamp
                .filter(|_| has(2))
                .map(|b| BorrowedData::BinaryTime(b)),
            h.data_set
                .filter(|_| has(4))
                .map(|s| BorrowedData::VisibleString(s.as_bytes())),
            h.buffer_overflow
                .filter(|_| has(6))
                .map(BorrowedData::Boolean),
            h.entry_id
                .filter(|_| has(7))
                .map(|b| BorrowedData::OctetString(b)),
            h.configuration_revision
                .filter(|_| has(8))
                .map(|n| BorrowedData::Unsigned(u64::from(n))),
            h.subsequence
                .filter(|_| has(9))
                .map(|n| BorrowedData::Unsigned(u64::from(n))),
            has(9).then_some(BorrowedData::Boolean(h.more_segments)),
            Some(BorrowedData::BitString(BitString {
                unused_bits: u8::try_from((8 - h.member_count % 8) % 8).unwrap_or(0),
                bytes: self.inclusion,
            })),
        ]
    }
    fn count(&self) -> Option<usize> {
        let columns = 1
            + usize::from(enabled(self.header.options, 5))
            + usize::from(enabled(self.header.options, 3));
        self.members
            .len()
            .checked_mul(columns)?
            .checked_add(self.prefix)
    }
    fn report(&self) -> BorrowedInformationReport<'_> {
        BorrowedInformationReport {
            variables: BorrowedVariableAccess::VariableListName(ObjectName::VmdSpecific(b"RPT")),
            results: BorrowedAccessResults::generated(
                self,
                self.count().expect("validated field count"),
            ),
        }
    }
}
impl GeneratedReadSource for Fields<'_> {
    fn get(&self, index: usize) -> BorrowedAccessResult<'_> {
        if index < self.prefix {
            return BorrowedAccessResult::Success(
                self.prefix()
                    .into_iter()
                    .flatten()
                    .nth(index)
                    .expect("validated prefix"),
            );
        }
        let mut index = index - self.prefix;
        if enabled(self.header.options, 5) {
            if index < self.members.len() {
                return BorrowedAccessResult::Success(BorrowedData::VisibleString(
                    self.members
                        .reference(index)
                        .expect("validated reference")
                        .as_bytes(),
                ));
            }
            index -= self.members.len();
        }
        if index < self.members.len() {
            return self.members.value(index);
        }
        BorrowedAccessResult::Success(BorrowedData::BitString(BitString {
            unused_bits: 2,
            bytes: core::slice::from_ref(
                self.members
                    .reason(index - self.members.len())
                    .expect("validated inclusion reason"),
            ),
        }))
    }
}
fn prepare<'a>(
    header: CallerIedReportHeader<'a>,
    members: Members<'a>,
    inclusion: &'a mut [u8],
    limits: CallerIedReportEncodeLimits,
) -> Result<Fields<'a>, VariableAccessError> {
    let has = |bit| enabled(header.options, bit);
    if !valid_report_text(header.report_id.as_bytes())
        || header.options[0] & 0x80 != 0
        || header.options[1] & 0x3f != 0
        || (has(1)
            && header
                .sequence
                .is_none_or(|n| header.class == ReportClass::Unbuffered && n > 255))
        || (has(2) && header.timestamp.is_none())
        || (has(4)
            && header
                .data_set
                .is_none_or(|text| !valid_report_text(text.as_bytes())))
        || (has(6) && header.buffer_overflow.is_none())
        || (has(7) && header.entry_id.is_none())
        || (has(8) && header.configuration_revision.is_none())
        || (has(9) && header.subsequence.is_none())
        || (!has(9) && header.more_segments)
    {
        return Err(invalid());
    }
    if header.member_count > limits.maximum_members {
        return Err(VariableAccessError::ResourceLimitExceeded {
            resource: "IEC report members",
            limit: limits.maximum_members,
        });
    }
    if inclusion.len() < header.member_count.div_ceil(8) {
        return Err(VariableAccessError::ResourceLimitExceeded {
            resource: "IEC report inclusion workspace bytes",
            limit: inclusion.len(),
        });
    }
    let mut previous = None;
    for position in 0..members.len() {
        let index = members.index(position);
        if index >= header.member_count
            || previous.is_some_and(|n| n >= index)
            || (has(5)
                && members
                    .reference(position)
                    .is_none_or(|text| !valid_report_text(text.as_bytes())))
            || (has(3) && members.reason(position).is_none_or(|bits| bits & 0x83 != 0))
        {
            return Err(invalid());
        }
        previous = Some(index);
    }
    let inclusion = &mut inclusion[..header.member_count.div_ceil(8)];
    inclusion.fill(0);
    for position in 0..members.len() {
        let index = members.index(position);
        inclusion[index / 8] |= 0x80 >> (index % 8);
    }
    let mut fields = Fields {
        header,
        members,
        inclusion,
        prefix: 0,
    };
    fields.prefix = fields.prefix().iter().flatten().count();
    fields.count().ok_or_else(invalid)?;
    Ok(fields)
}
/// Measure a complete segment with the shared MMS encoder; no allocation/callback/counter update.
/// Inclusion workspace may change; no RCB scheduling, segmentation or reference inference occurs.
/// Members must be strictly increasing unique indexes, with required references/reasons supplied.
/// # Errors
/// Invalid metadata/options/member order, missing workspace, MMS/Data quotas or size overflow.
pub fn ied_report_size(
    header: CallerIedReportHeader<'_>,
    members: &[CallerReportMember<'_>],
    inclusion: &mut [u8],
    limits: CallerIedReportEncodeLimits,
) -> Result<usize, VariableAccessError> {
    let fields = prepare(header, Members::Slice(members), inclusion, limits)?;
    information_report_size(fields.report(), limits.report)
}
/// Encode one complete segment without allocation. Errors preserve all output; success preserves
/// the unused tail. Inclusion workspace can change on refusal. No state/callback is retained.
/// # Errors
/// The same complete validation as sizing, plus insufficient output capacity.
pub fn encode_ied_report_into(
    header: CallerIedReportHeader<'_>,
    members: &[CallerReportMember<'_>],
    inclusion: &mut [u8],
    limits: CallerIedReportEncodeLimits,
    output: &mut [u8],
) -> Result<usize, VariableAccessError> {
    let fields = prepare(header, Members::Slice(members), inclusion, limits)?;
    encode_information_report_into(fields.report(), limits.report, output)
}
pub(crate) fn encode_generated_report_into(
    header: CallerIedReportHeader<'_>,
    members: &dyn GeneratedReportMembers,
    inclusion: &mut [u8],
    limits: CallerIedReportEncodeLimits,
    output: &mut [u8],
) -> Result<usize, VariableAccessError> {
    let fields = prepare(header, Members::Generated(members), inclusion, limits)?;
    encode_information_report_into(fields.report(), limits.report, output)
}
pub(crate) fn generated_report_size(
    header: CallerIedReportHeader<'_>,
    members: &dyn GeneratedReportMembers,
    inclusion: &mut [u8],
    limits: CallerIedReportEncodeLimits,
) -> Result<usize, VariableAccessError> {
    let fields = prepare(header, Members::Generated(members), inclusion, limits)?;
    information_report_size(fields.report(), limits.report)
}
