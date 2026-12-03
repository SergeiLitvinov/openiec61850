//! Protected local-atomic MMS LG scalar endpoint over the original caller LogControl/journal.
use super::{CallerMmsLogCommand, CallerMmsLogControl, CallerMmsLogControlError};
use crate::{
    BitString,
    caller_ied::{
        rcb::{CallerRcbReference, TriggerOptions},
        report::ReportClass,
    },
    data::BorrowedData,
    journal::CallerJournalStore,
    runner::{BorrowedMmsRequest, MmsOperation},
    server::{
        BorrowedServerRequest, CallerMmsServiceAdapter, CallerMmsServiceHandler,
        ServerServiceLimits,
    },
    variable_access::{
        self, BorrowedAccessResult, BorrowedAccessResults, BorrowedReadRequest,
        BorrowedVariableAccess, BorrowedWriteRequest, BorrowedWriteResults, ObjectName,
        VariableAccessError, WriteResult, borrowed::GeneratedReadSource,
    },
    writer,
};
mod group;
mod group_configuration;
mod group_metadata;
pub use group::{CallerMmsLcbGroupService, CallerMmsLcbGroupTarget, CallerMmsLcbGroupWorkspace};
mod named;
pub use named::CallerMmsLcbNamedService;
mod destinations;
mod lifecycle;
mod publication;
pub use destinations::{CallerMmsLcbDestination, CallerMmsLcbDestinationConfig};
use publication::Journal;
mod metadata;
pub use metadata::CallerMmsLcbMetadata;
mod read;
pub use read::CallerMmsLcbReadTarget;
mod selection;
pub use crate::caller_ied::lcb::CallerLcbAttribute as CallerMmsLcbAttribute;
pub use selection::CallerMmsLcbSelectionAccess;
// Whole-control wire order observed through the pinned independent peer's schema.
const ATTRIBUTES: [CallerMmsLcbAttribute; 9] = [
    CallerMmsLcbAttribute::Enabled,
    CallerMmsLcbAttribute::LogReference,
    CallerMmsLcbAttribute::DataSet,
    CallerMmsLcbAttribute::OldTime,
    CallerMmsLcbAttribute::NewTime,
    CallerMmsLcbAttribute::OldEntry,
    CallerMmsLcbAttribute::NewEntry,
    CallerMmsLcbAttribute::Triggers,
    CallerMmsLcbAttribute::Period,
];
/// Explicit immutable engineering metadata; LG items use the existing conservative identifiers.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsLcbBinding<'a> {
    /// Exact MMS domain.
    pub domain: &'a str,
    /// Logical node identifier.
    pub logical_node: &'a str,
    /// Original LCB name.
    pub name: &'a str,
    /// Fixed dataset reference, <=129 printable ASCII bytes.
    pub data_set: &'a str,
    /// Fixed log reference, <=129 printable ASCII bytes.
    pub log_reference: &'a str,
}
impl CallerMmsLcbBinding<'_> {
    /// Map a complete LG item after preflight; failure preserves output.
    /// # Errors
    /// Invalid engineering identifiers/text or short item capacity.
    pub fn attribute_into<'a>(
        &'a self,
        attribute: CallerMmsLcbAttribute,
        maximum: usize,
        item: &'a mut [u8],
    ) -> Result<ObjectName<'a>, CallerMmsLcbServiceError> {
        self.validate()?;
        let parts = [
            self.logical_node.as_bytes(),
            b"$LG$",
            self.name.as_bytes(),
            b"$",
            attribute.name().as_bytes(),
        ];
        let length = parts.iter().map(|p| p.len()).sum::<usize>();
        if self.domain.len() > maximum || length > maximum || length > item.len() {
            return Err(CallerMmsLcbServiceError::Binding);
        }
        let mut offset = 0;
        for part in parts {
            item[offset..offset + part.len()].copy_from_slice(part);
            offset += part.len();
        }
        Ok(ObjectName::DomainSpecific {
            domain_id: self.domain.as_bytes(),
            item_id: &item[..length],
        })
    }
    fn validate(&self) -> Result<(), CallerMmsLcbServiceError> {
        CallerRcbReference::new(
            self.domain,
            self.logical_node,
            self.name,
            ReportClass::Unbuffered,
        )
        .map_err(|_| CallerMmsLcbServiceError::Binding)?;
        if self.logical_node.len() + self.name.len() + 14 > 64
            || [self.data_set, self.log_reference].iter().any(|s| {
                s.is_empty() || s.len() > 129 || !s.bytes().all(|b| (0x20..=0x7e).contains(&b))
            })
        {
            return Err(CallerMmsLcbServiceError::Binding);
        }
        Ok(())
    }
}
/// Trusted connection identity/generation and monotonic milliseconds, never from wire values.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsLcbServiceContext {
    /// Authenticated original association identity/generation.
    pub association: crate::server::CallerMmsReportAssociation,
    /// Original monotonic time for this dispatch.
    pub now: u64,
}
/// Explicit default-deny access and external engineering quiescence contract.
pub trait CallerMmsLcbAccessPolicy {
    /// Separate default-deny admission of a visible retained list, before member callbacks.
    /// The authenticated context remains available alongside its original ownership/membership.
    fn authorize_named_list(
        &mut self,
        _: CallerMmsLcbServiceContext,
        _: bool,
        _: crate::server::CallerNamedList<'_>,
    ) -> bool {
        false
    }
    /// Default-deny admission of an exact proven component selection, independent of leaf access.
    fn authorize_selection(&mut self, _: CallerMmsLcbSelectionAccess<'_>) -> bool {
        false
    }
    /// Additional default-deny permission for a whole LCB/LG Read. Every nested scalar is also
    /// independently checked through authorize_attribute with the original request index.
    fn authorize_read_structure(
        &mut self,
        _: CallerMmsLcbServiceContext,
        _: usize,
        _: CallerMmsLcbReadTarget,
    ) -> bool {
        false
    }
    /// Separate metadata disclosure permission; value Read never grants schema access.
    fn authorize_metadata(&mut self, _: CallerMmsLcbServiceContext, _: ObjectName<'_>) -> bool {
        false
    }
    /// Whole operation admission; default deny.
    fn authorize_batch(
        &mut self,
        _context: CallerMmsLcbServiceContext,
        _write: bool,
        _count: usize,
    ) -> bool {
        false
    }
    /// Original ordered attribute admission; None means Read; default deny.
    fn authorize_attribute(
        &mut self,
        _context: CallerMmsLcbServiceContext,
        _index: usize,
        _attribute: CallerMmsLcbAttribute,
        _value: Option<BorrowedData<'_>>,
    ) -> bool {
        false
    }
    /// Hold external producer/dataset/journal quiescence for configuration through return.
    fn authorize_configuration(&mut self, _context: CallerMmsLcbServiceContext) -> bool {
        false
    }
}
/// Explicit scratch arrays; retained control/history never store request references.
pub struct CallerMmsLcbServiceWorkspace<'a> {
    /// One resolved LG attribute per original variable.
    pub attributes: &'a mut [CallerMmsLcbAttribute],
    /// One validated command per original Write member.
    pub commands: &'a mut [CallerMmsLogCommand],
    /// One success result per original Write member.
    pub results: &'a mut [WriteResult],
}
/// Local explicit endpoint refusal; pair with a finite application-selected wire-error responder.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsLcbServiceError {
    /// Invalid engineering identity/text or interval outside unsigned32 milliseconds.
    Binding,
    /// Unknown endpoint, unsupported selection, named/empty list or count beyond configured limit.
    Access,
    /// Original retained-list validation or visibility refusal.
    NamedList(crate::server::CallerNamedListError),
    /// Short scratch arrays.
    Workspace,
    /// Wrong scalar type/width/reserved bits or immutable metadata Write.
    Scalar,
    /// Aggregate/member access refusal.
    Denied(Option<usize>),
    /// External configuration lease refused.
    Quiescence,
    /// Original control/configuration/time refusal.
    Control(CallerMmsLogControlError),
    /// Shared response codec/quota/output failure.
    Codec(VariableAccessError),
    /// Shared protected directory request, sorting, comparison or PDU failure.
    Directory(crate::server::CallerMmsModelDirectoryError),
    /// Typed operation outside LG Read/Write and explicit metadata.
    Unsupported(MmsOperation),
}
impl core::fmt::Display for CallerMmsLcbServiceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "caller LCB service: {self:?}")
    }
}
impl core::error::Error for CallerMmsLcbServiceError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Control(e) => Some(e),
            Self::Codec(e) => Some(e),
            _ => None,
        }
    }
}
impl From<VariableAccessError> for CallerMmsLcbServiceError {
    fn from(e: VariableAccessError) -> Self {
        Self::Codec(e)
    }
}
/// Live protected LG Read/Write over one original caller control and immutable journal view.
/// DatSet/LogRef are read-only unless a resolved destination catalog is attached. Actual retained
/// endpoint IDs/times remain read-only. Empty history returns
/// empty IDs and six zero time octets. Opaque ID lengths and 4/6-octet times remain the journal's
/// explicit profile; this does not synthesize edition-specific identifiers or normative errors.
pub struct CallerMmsLcbService<'a, 'name, 'slots, 'memory, 'binding, 'work, P> {
    control: &'a mut CallerMmsLogControl,
    journal: Journal<'a, 'name, 'slots, 'memory>,
    binding: CallerMmsLcbBinding<'binding>,
    context: CallerMmsLcbServiceContext,
    workspace: CallerMmsLcbServiceWorkspace<'work>,
    policy: &'a mut P,
    limits: ServerServiceLimits,
    trigger: [u8; 1],
    metadata: Option<CallerMmsLcbMetadata>,
    read_targets: Option<&'work mut [CallerMmsLcbReadTarget]>,
    component_access: bool,
    destinations: Option<&'binding [CallerMmsLcbDestination<'a, 'name, 'slots, 'memory>]>,
    selected_destination: Option<&'a mut usize>,
}
impl<'a, 'n, 's, 'm, 'b, 'w, P: CallerMmsLcbAccessPolicy>
    CallerMmsLcbService<'a, 'n, 's, 'm, 'b, 'w, P>
{
    /// Attach original owners and explicit scratch; construction does not observe time.
    /// # Errors
    /// Invalid identifiers/text or interval not representable by unsigned32 milliseconds.
    pub fn new(
        control: &'a mut CallerMmsLogControl,
        journal: &'a CallerJournalStore<'n, 's, 'm>,
        binding: CallerMmsLcbBinding<'b>,
        context: CallerMmsLcbServiceContext,
        workspace: CallerMmsLcbServiceWorkspace<'w>,
        policy: &'a mut P,
        limits: ServerServiceLimits,
    ) -> Result<Self, CallerMmsLcbServiceError> {
        Self::attach(
            control,
            Journal::Read(journal),
            binding,
            context,
            workspace,
            policy,
            &limits,
        )
    }
    fn attach(
        control: &'a mut CallerMmsLogControl,
        journal: Journal<'a, 'n, 's, 'm>,
        binding: CallerMmsLcbBinding<'b>,
        context: CallerMmsLcbServiceContext,
        workspace: CallerMmsLcbServiceWorkspace<'w>,
        policy: &'a mut P,
        limits: &ServerServiceLimits,
    ) -> Result<Self, CallerMmsLcbServiceError> {
        validate_endpoint(control, &journal, binding)?;
        let trigger = [control.triggers().wire_byte()];
        Ok(Self {
            control,
            journal,
            binding,
            context,
            workspace,
            policy,
            limits: *limits,
            trigger,
            metadata: None,
            read_targets: None,
            component_access: false,
            destinations: None,
            selected_destination: None,
        })
    }
    /// Inspect the original control without changing its clock.
    pub fn control(&self) -> &CallerMmsLogControl {
        self.control
    }
    /// Replace context for the next original operation, never a saved-response replay.
    pub fn set_context(&mut self, context: CallerMmsLcbServiceContext) {
        self.context = context;
    }
    /// Exact paired typed request/response limits.
    pub const fn service_limits(&self) -> ServerServiceLimits {
        self.limits
    }
    /// Existing typed MMS adapter; pair with a finite negative responder when needed.
    pub fn adapter(&mut self) -> CallerMmsServiceAdapter<'_, Self> {
        let limits = self.limits;
        CallerMmsServiceAdapter::new(self, limits)
    }
    fn resolve(
        &mut self,
        access: BorrowedVariableAccess<'_>,
        list: Option<crate::server::CallerNamedList<'_>>,
    ) -> Result<usize, CallerMmsLcbServiceError> {
        let vars = named::variables(access, list)?;
        if vars.is_empty() || vars.len() > self.limits.services.variables.max_items {
            return Err(CallerMmsLcbServiceError::Access);
        }
        if vars.len() > self.workspace.attributes.len() {
            return Err(CallerMmsLcbServiceError::Workspace);
        }
        for (slot, var) in self.workspace.attributes.iter_mut().zip(vars.iter()) {
            if self.component_access {
                let CallerMmsLcbReadTarget::Attribute(attribute) = self.binding.selected_target(
                    var.name,
                    var.alternate_access,
                    self.limits.services.variables,
                )?
                else {
                    return Err(CallerMmsLcbServiceError::Access);
                };
                *slot = attribute;
                continue;
            }
            if var.alternate_access.is_some() {
                return Err(CallerMmsLcbServiceError::Access);
            }
            let mut found = None;
            for attr in ATTRIBUTES {
                let mut bytes = [0; 64];
                if self.binding.attribute_into(
                    attr,
                    self.limits.services.variables.max_identifier_length,
                    &mut bytes,
                )? == var.name
                {
                    found = Some(attr);
                    break;
                }
            }
            *slot = found.ok_or(CallerMmsLcbServiceError::Access)?;
        }
        Ok(vars.len())
    }
    fn authorize(
        &mut self,
        count: usize,
        values: Option<crate::data::BorrowedDataValues<'_>>,
        access: BorrowedVariableAccess<'_>,
        list: Option<crate::server::CallerNamedList<'_>>,
    ) -> Result<(), CallerMmsLcbServiceError> {
        self.authorize_operation(values.is_some(), count, list)?;
        let write = values.is_some();
        let mut values = values.map(crate::data::BorrowedDataValues::iter);
        let vars = named::variables(access, list)?;
        for ((i, attr), variable) in self.workspace.attributes[..count]
            .iter()
            .enumerate()
            .zip(vars.iter())
        {
            if let Some(selection) = variable.alternate_access
                && !self
                    .policy
                    .authorize_selection(CallerMmsLcbSelectionAccess {
                        context: self.context,
                        index: i,
                        name: variable.name,
                        source: self.binding.read_target(
                            variable.name,
                            self.limits.services.variables.max_identifier_length,
                        )?,
                        selected: CallerMmsLcbReadTarget::Attribute(*attr),
                        selection,
                        write,
                    })
            {
                return Err(CallerMmsLcbServiceError::Denied(Some(i)));
            }
            if !self.policy.authorize_attribute(
                self.context,
                i,
                *attr,
                values.as_mut().and_then(Iterator::next),
            ) {
                return Err(CallerMmsLcbServiceError::Denied(Some(i)));
            }
        }
        Ok(())
    }
    fn read(
        &mut self,
        id: u32,
        request: BorrowedReadRequest<'_>,
        list: Option<crate::server::CallerNamedList<'_>>,
        output: &mut [u8],
    ) -> Result<usize, CallerMmsLcbServiceError> {
        self.validate_live()?;
        if self.read_targets.is_some() {
            return self.read_structured(id, request, list, output);
        }
        let count = self.resolve(request.variables, list)?;
        let source = Scalars {
            control: self.control,
            journal: &self.journal,
            binding: self.binding,
            trigger: &self.trigger,
            includes_date: self.metadata.is_none_or(|p| p.includes_date),
            attributes: &self.workspace.attributes[..count],
        };
        let values = BorrowedAccessResults::generated(&source, count);
        let encode = |w: &mut writer::Writer<'_>| {
            variable_access::borrowed::encode_read_response_with::<VariableAccessError>(
                id,
                request
                    .specification_with_result
                    .then_some(request.variables),
                count,
                self.limits.services.variables,
                |w| {
                    variable_access::borrowed::encode_access_results(
                        values,
                        self.limits.services.variables,
                        w,
                    )
                },
                w,
            )
        };
        preflight(output.len().min(self.limits.max_pdu_size), encode)?;
        self.authorize(count, None, request.variables, list)?;
        let source = Scalars {
            control: self.control,
            journal: &self.journal,
            binding: self.binding,
            trigger: &self.trigger,
            includes_date: self.metadata.is_none_or(|p| p.includes_date),
            attributes: &self.workspace.attributes[..count],
        };
        let values = BorrowedAccessResults::generated(&source, count);
        writer::encode_into(output, |w| {
            variable_access::borrowed::encode_read_response_with::<VariableAccessError>(
                id,
                request
                    .specification_with_result
                    .then_some(request.variables),
                count,
                self.limits.services.variables,
                |w| {
                    variable_access::borrowed::encode_access_results(
                        values,
                        self.limits.services.variables,
                        w,
                    )
                },
                w,
            )
        })
        .map_err(Into::into)
    }
    fn write(
        &mut self,
        id: u32,
        request: BorrowedWriteRequest<'_>,
        list: Option<crate::server::CallerNamedList<'_>>,
        output: &mut [u8],
    ) -> Result<usize, CallerMmsLcbServiceError> {
        self.validate_live()?;
        let count = self.resolve(request.variables, list)?;
        if count != request.values.len()
            || self.workspace.commands.len() < count
            || self.workspace.results.len() < count
        {
            return Err(CallerMmsLcbServiceError::Workspace);
        }
        self.workspace.results[..count].fill(WriteResult::Success);
        preflight(output.len().min(self.limits.max_pdu_size), |w| {
            variable_access::borrowed::encode_write_response(
                id,
                BorrowedWriteResults::from_slice(&self.workspace.results[..count]),
                self.limits.services.variables,
                w,
            )
        })?;
        if self.destinations.is_some() {
            return self.write_destinations(id, request, list, count, output);
        }
        for ((attr, value), command) in self.workspace.attributes[..count]
            .iter()
            .zip(request.values.iter())
            .zip(self.workspace.commands.iter_mut())
        {
            *command = command_value(*attr, value)?;
        }
        let mut candidate = self.control.clone();
        candidate
            .configure_batch(
                self.context.now,
                &self.workspace.commands[..count],
                self.limits.services.variables.max_items,
            )
            .map_err(CallerMmsLcbServiceError::Control)?;
        self.authorize(count, Some(request.values), request.variables, list)?;
        if self.workspace.commands[..count]
            .iter()
            .any(|c| !matches!(c, CallerMmsLogCommand::Enable(_)))
            && !self.policy.authorize_configuration(self.context)
        {
            return Err(CallerMmsLcbServiceError::Quiescence);
        }
        *self.control = candidate;
        self.trigger = [self.control.triggers().wire_byte()];
        variable_access::encode_write_response_into_with_limits(
            id,
            &self.workspace.results[..count],
            self.limits.services.variables,
            output,
        )
        .map_err(Into::into)
    }
}
fn validate_endpoint(
    control: &CallerMmsLogControl,
    journal: &CallerJournalStore<'_, '_, '_>,
    binding: CallerMmsLcbBinding<'_>,
) -> Result<(), CallerMmsLcbServiceError> {
    binding.validate()?;
    validate_log_reference(journal, binding.log_reference)?;
    if control
        .integrity_period()
        .is_some_and(|p| p > u64::from(u32::MAX))
    {
        return Err(CallerMmsLcbServiceError::Binding);
    }
    Ok(())
}
fn validate_log_reference(
    journal: &CallerJournalStore<'_, '_, '_>,
    reference: &str,
) -> Result<(), CallerMmsLcbServiceError> {
    let (domain, item) = reference
        .split_once('/')
        .ok_or(CallerMmsLcbServiceError::Binding)?;
    if journal.name()
        != (ObjectName::DomainSpecific {
            domain_id: domain.as_bytes(),
            item_id: item.as_bytes(),
        })
    {
        return Err(CallerMmsLcbServiceError::Binding);
    }
    Ok(())
}
fn command_value(
    attr: CallerMmsLcbAttribute,
    value: BorrowedData<'_>,
) -> Result<CallerMmsLogCommand, CallerMmsLcbServiceError> {
    match (attr, value) {
        (CallerMmsLcbAttribute::Enabled, BorrowedData::Boolean(v)) => {
            Ok(CallerMmsLogCommand::Enable(v))
        }
        (CallerMmsLcbAttribute::Period, BorrowedData::Unsigned(v)) => u32::try_from(v)
            .map(CallerMmsLogCommand::Period)
            .map_err(|_| CallerMmsLcbServiceError::Scalar),
        (CallerMmsLcbAttribute::Triggers, BorrowedData::BitString(bits))
            if bits.unused_bits == 2 && bits.bytes.len() == 1 =>
        {
            TriggerOptions::from_wire(bits.bytes[0])
                .map(CallerMmsLogCommand::Triggers)
                .map_err(|_| CallerMmsLcbServiceError::Scalar)
        }
        _ => Err(CallerMmsLcbServiceError::Scalar),
    }
}
fn preflight(
    capacity: usize,
    encode: impl Fn(&mut writer::Writer<'_>) -> Result<(), VariableAccessError>,
) -> Result<(), CallerMmsLcbServiceError> {
    let required = writer::measured(encode)?;
    if required > capacity {
        return Err(VariableAccessError::from(
            openiec61850_ber::SliceEncodeError::BufferTooSmall { required },
        )
        .into());
    }
    Ok(())
}
impl<P: CallerMmsLcbAccessPolicy> CallerMmsServiceHandler
    for CallerMmsLcbService<'_, '_, '_, '_, '_, '_, P>
{
    type Error = CallerMmsLcbServiceError;
    fn handle_service(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
    ) -> Result<usize, Self::Error> {
        match request.value {
            BorrowedMmsRequest::Read(r) => self.read(request.invoke_id, r, None, output),
            BorrowedMmsRequest::Write(r) => self.write(request.invoke_id, r, None, output),
            BorrowedMmsRequest::GetVariableAccessAttributes {
                name,
                limits: types,
            } => self.metadata_response(request.invoke_id, name, types, output),
            other => Err(CallerMmsLcbServiceError::Unsupported(other.operation())),
        }
    }
}
#[derive(Debug)]
struct Scalars<'a, 'n, 's, 'm, 'b> {
    control: &'a CallerMmsLogControl,
    journal: &'a CallerJournalStore<'n, 's, 'm>,
    binding: CallerMmsLcbBinding<'b>,
    trigger: &'a [u8; 1],
    includes_date: bool,
    attributes: &'a [CallerMmsLcbAttribute],
}
impl GeneratedReadSource for Scalars<'_, '_, '_, '_, '_> {
    fn get(&self, index: usize) -> BorrowedAccessResult<'_> {
        BorrowedAccessResult::Success(self.value(self.attributes[index]))
    }
}
impl Scalars<'_, '_, '_, '_, '_> {
    fn value(&self, attr: CallerMmsLcbAttribute) -> BorrowedData<'_> {
        use CallerMmsLcbAttribute as A;
        match attr {
            A::Enabled => BorrowedData::Boolean(self.control.enabled()),
            A::DataSet => BorrowedData::VisibleString(self.binding.data_set.as_bytes()),
            A::LogReference => BorrowedData::VisibleString(self.binding.log_reference.as_bytes()),
            A::Triggers => BorrowedData::BitString(BitString {
                unused_bits: 2,
                bytes: self.trigger,
            }),
            A::Period => BorrowedData::Unsigned(self.control.integrity_period().unwrap_or(0)),
            A::OldEntry | A::NewEntry | A::OldTime | A::NewTime => {
                let position = if matches!(attr, A::OldEntry | A::OldTime) {
                    0
                } else {
                    self.journal.len().saturating_sub(1)
                };
                let entry = self.journal.entry_at(position);
                if matches!(attr, A::OldEntry | A::NewEntry) {
                    BorrowedData::OctetString(entry.map_or(&[], |e| e.cursor.entry_id))
                } else {
                    BorrowedData::BinaryTime(
                        entry.map_or(if self.includes_date { &[0; 6] } else { &[0; 4] }, |e| {
                            e.cursor.time
                        }),
                    )
                }
            }
        }
    }
}

mod data;
