//! Live scalar RCB endpoint over the existing typed service/Data/negative-response engines.
use super::brcb_history::{
    BufferedAccess, BufferedControl, CallerBrcbPrincipal, CallerBrcbReportRuntime,
};
use super::{
    BorrowedServerRequest, CallerMmsReportAssociation, CallerMmsReportCommand,
    CallerMmsReportRuntime, CallerMmsReportRuntimeError, CallerMmsServiceAdapter,
    CallerMmsServiceHandler, ServerServiceLimits,
};
use crate::{
    BitString,
    caller_ied::{
        rcb::{
            BrcbAttribute, CallerRcbAttribute, CallerRcbError, CallerRcbReference, CallerRcbValue,
            ReportOptions, TriggerOptions, UrcbAttribute as A,
        },
        report::ReportClass,
    },
    data::BorrowedData,
    runner::{BorrowedMmsRequest, MmsOperation},
    variable_access::{
        self, BorrowedAccessResult, BorrowedAccessResults, BorrowedReadRequest,
        BorrowedVariableAccess, BorrowedVariables, BorrowedWriteRequest, BorrowedWriteResults,
        VariableAccessError, VariableAccessLimits, WriteResult, borrowed::GeneratedReadSource,
    },
    writer,
};

/// Immutable engineering metadata for one exact RP/BR server endpoint.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsRcbBinding<'a> {
    /// Common validated mapper used by the original caller IED client.
    pub reference: CallerRcbReference<'a>,
    /// Configured report identifier, using the shared scalar text profile.
    pub report_id: &'a str,
    /// Original data-set reference, retained verbatim.
    pub data_set: &'a str,
    /// Initial OptFlds, used only until the original runtime has a configured override.
    pub options: ReportOptions,
    /// Application engineering revision, not inferred from metadata reads.
    pub configuration_revision: u32,
}
/// Trusted dispatch context supplied by the original server connection, not the wire payload.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsRcbServiceContext {
    /// Original association id/generation.
    pub association: CallerMmsReportAssociation,
    /// Monotonic milliseconds; wire BufTm/IntgPd use this declared unit.
    pub now: u64,
}
/// Explicit caller-owned transient request/command/result arrays.
pub struct CallerMmsRcbServiceWorkspace<'a> {
    /// One resolved attribute per requested variable.
    pub attributes: &'a mut [CallerRcbAttribute],
    /// One staged lifecycle command per Write member.
    pub commands: &'a mut [CallerMmsReportCommand],
    /// One success result per admitted Write member.
    pub results: &'a mut [WriteResult],
}
/// Application authorization before the original-runtime commit.
pub trait CallerMmsRcbAccessPolicy {
    /// Separate disclosure permission for a complete live RCB. Every nested attribute is
    /// independently authorized at the original request position after whole reply preflight.
    fn authorize_read_control(
        &mut self,
        _context: CallerMmsRcbServiceContext,
        _index: usize,
        _reference: CallerRcbReference<'_>,
    ) -> bool {
        false
    }
    /// Admit access through one exact retained list before aggregate/member authorization.
    /// Default denies named access; visibility and static membership alone grant no authority.
    fn authorize_named_list(
        &mut self,
        _context: CallerMmsRcbServiceContext,
        _write: bool,
        _list: super::CallerNamedList<'_>,
    ) -> bool {
        false
    }
    /// Confirm/hold external engineering quiescence through the synchronous commit/return.
    /// Called once after original-owner/disabled/local-window validation for a configuration
    /// Write, and after ordinary batch/member authorization. Default refuses configuration.
    /// The application must keep original queued/lower/in-flight work under its lease; a
    /// boolean confirmation by itself is not independent evidence of physical quiescence.
    fn authorize_configuration(&mut self, _context: CallerMmsRcbServiceContext) -> bool {
        false
    }
    /// Admit the entire operation after complete input/output preflight.
    fn authorize_batch(
        &mut self,
        context: CallerMmsRcbServiceContext,
        write: bool,
        count: usize,
    ) -> bool;
    /// Admit the exact original member; None is Read, Some is a validated Write value.
    fn authorize_attribute(
        &mut self,
        context: CallerMmsRcbServiceContext,
        index: usize,
        attribute: CallerRcbAttribute,
        value: Option<BorrowedData<'_>>,
    ) -> bool;
}
/// Default-deny policy, with no application callback or side effects.
#[derive(Debug, Default)]
pub struct CallerMmsRcbDenyAll;
impl CallerMmsRcbAccessPolicy for CallerMmsRcbDenyAll {
    fn authorize_batch(&mut self, _: CallerMmsRcbServiceContext, _: bool, _: usize) -> bool {
        false
    }
    fn authorize_attribute(
        &mut self,
        _: CallerMmsRcbServiceContext,
        _: usize,
        _: CallerRcbAttribute,
        _: Option<BorrowedData<'_>>,
    ) -> bool {
        false
    }
}
/// Declared local RCB service refusal; pair with an explicit finite wire-error profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsRcbServiceError {
    /// Retained buffered history, reservation or resume validation refused.
    History(super::CallerBrcbHistoryError),
    /// Binding class differs from the original runtime.
    Class,
    /// Named lists, AlternateAccess, empty operations or names outside this exact endpoint.
    Access,
    /// Short attributes/commands/results arrays.
    Workspace,
    /// Inconsistent/duplicate endpoint identities, contexts or paired limits.
    Binding,
    /// Original retained-list visibility/lookup failure.
    NamedList(super::CallerNamedListError),
    /// Shared scalar class/width/type/bit validation.
    Scalar(CallerRcbError),
    /// Fixed RptID/DatSet engineering identity or absent history/edition extension.
    FixedMetadata(CallerRcbAttribute),
    /// Application denied the whole operation or one original member.
    Denied(Option<usize>),
    /// Application did not confirm/hold external engineering quiescence for configuration.
    Quiescence,
    /// Shared original-owner/timer/control-batch refusal.
    Runtime(CallerMmsReportRuntimeError),
    /// Existing response codec/quota/output refusal.
    Codec(VariableAccessError),
    /// Typed operation outside this explicit RCB Read/Write endpoint.
    Unsupported(MmsOperation),
}
impl core::fmt::Display for CallerMmsRcbServiceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Scalar(e) => e.fmt(f),
            Self::History(e) => e.fmt(f),
            Self::Runtime(e) => e.fmt(f),
            Self::Codec(e) => e.fmt(f),
            Self::NamedList(e) => e.fmt(f),
            _ => write!(f, "caller RCB service: {self:?}"),
        }
    }
}
impl core::error::Error for CallerMmsRcbServiceError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Scalar(e) => Some(e),
            Self::History(e) => Some(e),
            Self::Runtime(e) => Some(e),
            Self::Codec(e) => Some(e),
            Self::NamedList(e) => Some(e),
            _ => None,
        }
    }
}
impl From<VariableAccessError> for CallerMmsRcbServiceError {
    fn from(e: VariableAccessError) -> Self {
        Self::Codec(e)
    }
}
const ATTRIBUTES: [A; 11] = [
    A::ReportId,
    A::ReportEnabled,
    A::Reserved,
    A::DataSet,
    A::ConfigurationRevision,
    A::OptionalFields,
    A::BufferTime,
    A::SequenceNumber,
    A::TriggerOptions,
    A::IntegrityPeriod,
    A::GeneralInterrogation,
];
fn mapped(class: ReportClass, attr: A) -> Option<CallerRcbAttribute> {
    match (class, attr) {
        (ReportClass::Unbuffered, a) => Some(CallerRcbAttribute::Unbuffered(a)),
        (ReportClass::Buffered, A::Reserved) => None,
        (ReportClass::Buffered, A::SequenceNumber) => {
            Some(CallerRcbAttribute::Buffered(BrcbAttribute::SequenceNumber))
        }
        (ReportClass::Buffered, a) => Some(CallerRcbAttribute::Buffered(BrcbAttribute::Common(a))),
    }
}
fn attributes(class: ReportClass) -> impl Iterator<Item = CallerRcbAttribute> {
    ATTRIBUTES
        .into_iter()
        .filter_map(move |a| mapped(class, a))
        .chain(
            [
                BrcbAttribute::PurgeBuffer,
                BrcbAttribute::EntryId,
                BrcbAttribute::TimeOfEntry,
                BrcbAttribute::ReservationTime,
                BrcbAttribute::Owner,
            ]
            .into_iter()
            .filter_map(move |a| {
                (class == ReportClass::Buffered).then_some(CallerRcbAttribute::Buffered(a))
            }),
        )
}
/// One live RCB endpoint with fixed engineering identities and protected lifecycle/configuration.
/// Ordinary Read and ordered local-atomic Write share the IED client's RP/BR mapper and scalar
/// validator. BufTm/IntgPd/TrgOps/OptFlds editing requires an owned disabled locally quiescent
/// runtime plus application-held external quiescence. Buffered extensions require attached
/// original CallerBrcbReportRuntime storage; absent history is never synthesized.
/// Pair its adapter/error responder with the original server association and negotiated limits.
pub struct CallerMmsRcbService<'service, 'slots, 'name, 'memory, 'binding, 'work, P: ?Sized> {
    runtime: &'service mut CallerMmsReportRuntime<'slots, 'name, 'memory>,
    binding: CallerMmsRcbBinding<'binding>,
    context: CallerMmsRcbServiceContext,
    workspace: CallerMmsRcbServiceWorkspace<'work>,
    policy: &'service mut P,
    limits: ServerServiceLimits,
    trigger_bytes: [u8; 1],
    option_bytes: [u8; 2],
    buffered: Option<(
        &'service mut dyn BufferedAccess,
        Option<CallerBrcbPrincipal>,
    )>,
}
impl<'service, 'slots, 'name, 'memory, 'binding, 'work, P: CallerMmsRcbAccessPolicy + ?Sized>
    CallerMmsRcbService<'service, 'slots, 'name, 'memory, 'binding, 'work, P>
{
    /// Bind one original runtime, immutable metadata, trusted context and explicit workspace.
    /// # Errors
    /// Class mismatch or shared text/numeric/bit profile refusal, including u64 intervals
    /// that cannot be represented by this wire profile's unsigned 32-bit milliseconds.
    pub fn new(
        runtime: &'service mut CallerMmsReportRuntime<'slots, 'name, 'memory>,
        binding: CallerMmsRcbBinding<'binding>,
        context: CallerMmsRcbServiceContext,
        workspace: CallerMmsRcbServiceWorkspace<'work>,
        policy: &'service mut P,
        limits: ServerServiceLimits,
    ) -> Result<Self, CallerMmsRcbServiceError> {
        if binding.reference.class() != runtime.clock().config().class {
            return Err(CallerMmsRcbServiceError::Class);
        }
        let trigger_bytes = [runtime.clock().config().triggers.wire_byte()];
        let option_bytes = runtime
            .clock()
            .report_options()
            .unwrap_or(binding.options)
            .wire_bytes();
        let endpoint = Self {
            runtime,
            binding,
            context,
            workspace,
            policy,
            limits,
            trigger_bytes,
            option_bytes,
            buffered: None,
        };
        let source = endpoint.source(&[]);
        for attr in ATTRIBUTES
            .into_iter()
            .filter_map(|a| mapped(binding.reference.class(), a))
        {
            source.scalar(attr)?;
        }
        Ok(endpoint)
    }
    /// Attach actual caller-owned history and a stable application principal to a BR endpoint.
    /// Retain both original runtimes across connections and retire both on disconnect.
    /// # Errors
    /// An unbuffered endpoint cannot expose buffered history/reservation fields.
    pub fn with_brcb_history(
        mut self,
        history: &'service mut CallerBrcbReportRuntime<'_, '_>,
        principal: CallerBrcbPrincipal,
    ) -> Result<Self, CallerMmsRcbServiceError> {
        if self.binding.reference.class() != ReportClass::Buffered {
            return Err(CallerMmsRcbServiceError::Class);
        }
        self.buffered = Some((history, Some(principal)));
        Ok(self)
    }
    /// Check this original sampling/history pair before a caller-coordinated disconnect batch.
    /// Matching clocks and reservation deadline arithmetic are validated without observing time
    /// or mutating either owner. Stale association generations do not observe their supplied time.
    /// Keep exclusive ownership until all participants pass and the batch commits; this Result
    /// is not a transferable admission capability. disconnect repeats these checks before commit.
    /// # Errors
    /// Matching sampling/history clock regression or reservation deadline overflow.
    pub fn validate_disconnect(
        &self,
        association: CallerMmsReportAssociation,
        now: u64,
    ) -> Result<(), CallerMmsRcbServiceError> {
        if let Some((history, _)) = &self.buffered {
            history
                .validate_disconnect(association, now)
                .map_err(CallerMmsRcbServiceError::History)?;
        }
        if self.runtime.owner() == Some(association) {
            self.runtime
                .validate_poll(association, now)
                .map_err(CallerMmsRcbServiceError::Runtime)?;
        }
        Ok(())
    }
    fn commit_disconnect(&mut self, association: CallerMmsReportAssociation, now: u64) -> bool {
        if let Some((history, _)) = &mut self.buffered {
            history.retire(association, now);
        }
        let retired = self
            .runtime
            .disconnect(association, now)
            .expect("matching original clocks preflighted");
        self.refresh();
        retired
    }
    /// Retire this exact original association/generation in both sampling and attached retained
    /// history. Preflight both clocks and reservation overflow before changing either runtime.
    /// Stale callbacks observe no clock; history, completed EntryID and timed reservation survive.
    /// # Errors
    /// Matching sampling/history clock regression or reservation deadline overflow; no mutation.
    /// # Panics
    /// Only if private exclusive preflight/commit invariants contradict one another.
    pub fn disconnect(
        &mut self,
        association: CallerMmsReportAssociation,
        now: u64,
    ) -> Result<bool, CallerMmsRcbServiceError> {
        self.validate_disconnect(association, now)?;
        Ok(self.commit_disconnect(association, now))
    }
    fn begin_buffered(&self) -> Result<Option<BufferedControl>, CallerMmsRcbServiceError> {
        self.buffered
            .as_ref()
            .map(|(history, principal)| {
                history
                    .begin(
                        self.context,
                        principal.ok_or(CallerMmsRcbServiceError::History(
                            super::CallerBrcbHistoryError::Owner,
                        ))?,
                    )
                    .map_err(CallerMmsRcbServiceError::History)
            })
            .transpose()
    }
    fn stage_command(
        &self,
        attribute: CallerRcbAttribute,
        value: BorrowedData<'_>,
        candidate: &mut Option<BufferedControl>,
    ) -> Result<CallerMmsReportCommand, CallerMmsRcbServiceError> {
        if let (Some((history, _)), Some(candidate)) = (&self.buffered, candidate)
            && let Some(command) = history
                .apply(candidate, attribute, value)
                .map_err(CallerMmsRcbServiceError::History)?
        {
            return Ok(command);
        }
        command_value(attribute, value)
    }
    fn commit_buffered(&mut self, candidate: Option<BufferedControl>) {
        if let (Some((history, _)), Some(candidate)) = (&mut self.buffered, candidate) {
            history.commit(candidate);
        }
    }
    /// Replace trusted context only for the next original request; saved replies must drain
    /// without redispatching an already committed command.
    /// Changing association clears the attached history's dispatch principal. Supply the
    /// new connection's authenticated identity with `set_context_with_principal` before writing.
    pub fn set_context(&mut self, context: CallerMmsRcbServiceContext) {
        if self.context.association != context.association
            && let Some((_, principal)) = &mut self.buffered
        {
            *principal = None;
        }
        self.context = context;
    }
    /// Bind the authenticated principal for this association before dispatching buffered writes.
    /// A context-only association change clears the previous binding; a clock update retains it.
    pub fn set_context_with_principal(
        &mut self,
        context: CallerMmsRcbServiceContext,
        principal: CallerBrcbPrincipal,
    ) {
        self.set_context(context);
        if let Some((_, binding)) = &mut self.buffered {
            *binding = Some(principal);
        }
    }
    /// Read-only original runtime inspection.
    pub fn runtime(&self) -> &CallerMmsReportRuntime<'slots, 'name, 'memory> {
        self.runtime
    }
    /// Exact paired request/response limits, including finite negative-response bounds.
    pub const fn service_limits(&self) -> ServerServiceLimits {
        self.limits
    }
    /// Typed adapter using those same limits; no opaque-service fallback.
    pub fn adapter(&mut self) -> CallerMmsServiceAdapter<'_, Self> {
        let limits = self.limits;
        CallerMmsServiceAdapter::new(self, limits)
    }
    fn refresh(&mut self) {
        self.trigger_bytes = [self.runtime.clock().config().triggers.wire_byte()];
        self.option_bytes = self
            .runtime
            .clock()
            .report_options()
            .unwrap_or(self.binding.options)
            .wire_bytes();
    }
    fn source<'a>(
        &'a self,
        attributes: &'a [CallerRcbAttribute],
    ) -> Scalars<'a, 'slots, 'name, 'memory, 'binding> {
        Scalars {
            runtime: self.runtime,
            binding: self.binding,
            attributes,
            trigger_bytes: &self.trigger_bytes,
            option_bytes: &self.option_bytes,
            buffered: self.buffered.as_ref().map(|(history, _)| &**history),
        }
    }
    fn read(
        &mut self,
        id: u32,
        request: BorrowedReadRequest<'_>,
        output: &mut [u8],
    ) -> Result<usize, CallerMmsRcbServiceError> {
        let vars = explicit(request.variables)?;
        if vars.iter().any(|v| {
            resolve_read(self.binding.reference, v, self.limits.services.variables)
                == Ok(CallerMmsRcbReadTarget::Control)
        }) {
            return self.read_structured(id, request, output);
        }
        resolve(
            self.binding.reference,
            vars,
            self.workspace.attributes,
            self.limits.services.variables,
        )?;
        let count = vars.len();
        let source = Scalars {
            runtime: self.runtime,
            binding: self.binding,
            attributes: &self.workspace.attributes[..count],
            trigger_bytes: &self.trigger_bytes,
            option_bytes: &self.option_bytes,
            buffered: self.buffered.as_ref().map(|(history, _)| &**history),
        };
        for attr in source.attributes {
            source.scalar(*attr)?;
        }
        let values = BorrowedAccessResults::generated(&source, count);
        let encode = |writer: &mut writer::Writer<'_>| {
            variable_access::borrowed::encode_read_response_with::<VariableAccessError>(
                id,
                request
                    .specification_with_result
                    .then_some(request.variables),
                count,
                self.limits.services.variables,
                |writer| {
                    variable_access::borrowed::encode_access_results(
                        values,
                        self.limits.services.variables,
                        writer,
                    )
                },
                writer,
            )
        };
        preflight(output.len().min(self.limits.max_pdu_size), encode)?;
        if !self.policy.authorize_batch(self.context, false, count) {
            return Err(CallerMmsRcbServiceError::Denied(None));
        }
        for (index, attr) in source.attributes.iter().enumerate() {
            if !self
                .policy
                .authorize_attribute(self.context, index, *attr, None)
            {
                return Err(CallerMmsRcbServiceError::Denied(Some(index)));
            }
        }
        writer::encode_into(output, encode).map_err(Into::into)
    }
    fn write(
        &mut self,
        id: u32,
        request: BorrowedWriteRequest<'_>,
        output: &mut [u8],
    ) -> Result<usize, CallerMmsRcbServiceError> {
        let vars = explicit(request.variables)?;
        let count = vars.len();
        if count != request.values.len() {
            return Err(VariableAccessError::ResultCountMismatch {
                expected: count,
                actual: request.values.len(),
            }
            .into());
        }
        if self.workspace.commands.len() < count || self.workspace.results.len() < count {
            return Err(CallerMmsRcbServiceError::Workspace);
        }
        self.workspace.results[..count].fill(WriteResult::Success);
        preflight(output.len().min(self.limits.max_pdu_size), |writer| {
            variable_access::borrowed::encode_write_response(
                id,
                BorrowedWriteResults::from_slice(&self.workspace.results[..count]),
                self.limits.services.variables,
                writer,
            )
        })?;
        resolve(
            self.binding.reference,
            vars,
            self.workspace.attributes,
            self.limits.services.variables,
        )?;
        let mut buffered = self.begin_buffered()?;
        for (index, value) in request.values.iter().enumerate() {
            let attribute = self.workspace.attributes[index];
            CallerRcbValue::write(attribute, value).map_err(CallerMmsRcbServiceError::Scalar)?;
            self.workspace.commands[index] = self.stage_command(attribute, value, &mut buffered)?;
        }
        if !self.policy.authorize_batch(self.context, true, count) {
            return Err(CallerMmsRcbServiceError::Denied(None));
        }
        for (index, (attr, value)) in self.workspace.attributes[..count]
            .iter()
            .zip(request.values.iter())
            .enumerate()
        {
            if !self
                .policy
                .authorize_attribute(self.context, index, *attr, Some(value))
            {
                return Err(CallerMmsRcbServiceError::Denied(Some(index)));
            }
        }
        let prepared = self
            .runtime
            .prepare_control(
                self.context.association,
                &self.workspace.commands[..count],
                self.context.now,
                self.limits.services.variables.max_items,
            )
            .map_err(CallerMmsRcbServiceError::Runtime)?;
        if self.workspace.commands[..count]
            .iter()
            .any(|command| command.is_configuration())
            && !self.policy.authorize_configuration(self.context)
        {
            return Err(CallerMmsRcbServiceError::Quiescence);
        }
        prepared.commit();
        self.commit_buffered(buffered);
        self.refresh();
        variable_access::encode_write_response_into_with_limits(
            id,
            &self.workspace.results[..count],
            self.limits.services.variables,
            output,
        )
        .map_err(Into::into)
    }
}
// Values have passed the common caller IED scalar/writability validator before this mapper.
fn command_value(
    attribute: CallerRcbAttribute,
    value: BorrowedData<'_>,
) -> Result<CallerMmsReportCommand, CallerMmsRcbServiceError> {
    let common = match attribute {
        CallerRcbAttribute::Unbuffered(a)
        | CallerRcbAttribute::Buffered(BrcbAttribute::Common(a)) => a,
        CallerRcbAttribute::Buffered(_) => {
            return Err(CallerMmsRcbServiceError::FixedMetadata(attribute));
        }
    };
    match (common, value) {
        (A::Reserved, BorrowedData::Boolean(value)) => Ok(CallerMmsReportCommand::Reserve(value)),
        (A::ReportEnabled, BorrowedData::Boolean(true))
            if attribute.class() == ReportClass::Buffered =>
        {
            Ok(CallerMmsReportCommand::ClaimAndEnable)
        }
        (A::ReportEnabled, BorrowedData::Boolean(value)) => {
            Ok(CallerMmsReportCommand::Enable(value))
        }
        (A::GeneralInterrogation, BorrowedData::Boolean(value)) => {
            Ok(CallerMmsReportCommand::GeneralInterrogation(value))
        }
        (A::BufferTime, BorrowedData::Unsigned(value)) => Ok(CallerMmsReportCommand::BufferTime(
            u32::try_from(value).expect("validated unsigned32 BufTm"),
        )),
        (A::IntegrityPeriod, BorrowedData::Unsigned(value)) => {
            Ok(CallerMmsReportCommand::IntegrityPeriod(
                u32::try_from(value).expect("validated unsigned32 IntgPd"),
            ))
        }
        (A::TriggerOptions, BorrowedData::BitString(bits)) => {
            Ok(CallerMmsReportCommand::TriggerOptions(
                TriggerOptions::from_wire(bits.bytes[0]).expect("validated TrgOps"),
            ))
        }
        (A::OptionalFields, BorrowedData::BitString(bits)) => {
            Ok(CallerMmsReportCommand::ReportOptions(
                ReportOptions::from_wire([bits.bytes[0], bits.bytes[1]])
                    .expect("validated OptFlds"),
            ))
        }
        _ => Err(CallerMmsRcbServiceError::FixedMetadata(attribute)),
    }
}
impl<P: CallerMmsRcbAccessPolicy + ?Sized> CallerMmsServiceHandler
    for CallerMmsRcbService<'_, '_, '_, '_, '_, '_, P>
{
    type Error = CallerMmsRcbServiceError;
    fn handle_service(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
    ) -> Result<usize, Self::Error> {
        match request.value {
            BorrowedMmsRequest::Read(read) => self.read(request.invoke_id, read, output),
            BorrowedMmsRequest::Write(write) => self.write(request.invoke_id, write, output),
            other => Err(CallerMmsRcbServiceError::Unsupported(other.operation())),
        }
    }
}
fn explicit(
    access: BorrowedVariableAccess<'_>,
) -> Result<BorrowedVariables<'_>, CallerMmsRcbServiceError> {
    match access {
        BorrowedVariableAccess::ListOfVariables(vars) if !vars.is_empty() => Ok(vars),
        _ => Err(CallerMmsRcbServiceError::Access),
    }
}
fn resolve(
    reference: CallerRcbReference<'_>,
    vars: BorrowedVariables<'_>,
    output: &mut [CallerRcbAttribute],
    limits: VariableAccessLimits,
) -> Result<(), CallerMmsRcbServiceError> {
    if output.len() < vars.len() {
        return Err(CallerMmsRcbServiceError::Workspace);
    }
    for (slot, variable) in output.iter_mut().zip(vars.iter()) {
        if variable.alternate_access.is_some() {
            return Err(CallerMmsRcbServiceError::Access);
        }
        let mut matched = None;
        for attr in attributes(reference.class()) {
            let mut name = [0; 64];
            let name = reference
                .attribute_into(attr, limits.max_identifier_length, &mut name)
                .map_err(CallerMmsRcbServiceError::Scalar)?;
            if name == variable.name {
                matched = Some(attr);
                break;
            }
        }
        *slot = matched.ok_or(CallerMmsRcbServiceError::Access)?;
    }
    Ok(())
}
fn preflight(
    capacity: usize,
    encode: impl Fn(&mut writer::Writer<'_>) -> Result<(), VariableAccessError>,
) -> Result<(), CallerMmsRcbServiceError> {
    let required = writer::measured(encode)?;
    if required > capacity {
        return Err(VariableAccessError::from(
            openiec61850_ber::SliceEncodeError::BufferTooSmall { required },
        )
        .into());
    }
    Ok(())
}
#[derive(Debug)]
struct Scalars<'a, 'slots, 'name, 'memory, 'binding> {
    runtime: &'a CallerMmsReportRuntime<'slots, 'name, 'memory>,
    binding: CallerMmsRcbBinding<'binding>,
    attributes: &'a [CallerRcbAttribute],
    trigger_bytes: &'a [u8; 1],
    option_bytes: &'a [u8; 2],
    buffered: Option<&'a dyn BufferedAccess>,
}
impl<'a, 'binding: 'a> Scalars<'a, '_, '_, '_, 'binding> {
    fn scalar(
        &self,
        attr: CallerRcbAttribute,
    ) -> Result<BorrowedData<'a>, CallerMmsRcbServiceError> {
        let common = match attr {
            CallerRcbAttribute::Unbuffered(a)
            | CallerRcbAttribute::Buffered(BrcbAttribute::Common(a)) => a,
            CallerRcbAttribute::Buffered(BrcbAttribute::SequenceNumber) => {
                if let Some(history) = self.buffered {
                    return history
                        .scalar(BrcbAttribute::SequenceNumber)
                        .map_err(CallerMmsRcbServiceError::History);
                }
                A::SequenceNumber
            }
            CallerRcbAttribute::Buffered(_) => {
                if let (Some(history), CallerRcbAttribute::Buffered(attribute)) =
                    (self.buffered, attr)
                {
                    return history
                        .scalar(attribute)
                        .map_err(CallerMmsRcbServiceError::History);
                }
                return Err(CallerMmsRcbServiceError::FixedMetadata(attr));
            }
        };
        let config = self.runtime.clock().config();
        let data = match common {
            A::ReportId => BorrowedData::VisibleString(self.binding.report_id.as_bytes()),
            A::DataSet => BorrowedData::VisibleString(self.binding.data_set.as_bytes()),
            A::ReportEnabled => BorrowedData::Boolean(self.runtime.clock().is_enabled()),
            A::Reserved => BorrowedData::Boolean(self.runtime.owner().is_some()),
            A::GeneralInterrogation => BorrowedData::Boolean(false),
            A::ConfigurationRevision => {
                BorrowedData::Unsigned(u64::from(self.binding.configuration_revision))
            }
            A::BufferTime => BorrowedData::Unsigned(self.runtime.changes().buffer_time()),
            A::IntegrityPeriod => BorrowedData::Unsigned(config.integrity_period.unwrap_or(0)),
            A::SequenceNumber => BorrowedData::Unsigned(u64::from(self.runtime.clock().sequence())),
            A::TriggerOptions => BorrowedData::BitString(BitString {
                unused_bits: 2,
                bytes: self.trigger_bytes,
            }),
            A::OptionalFields => BorrowedData::BitString(BitString {
                unused_bits: 6,
                bytes: self.option_bytes,
            }),
        };
        CallerRcbValue::read(attr, data).map_err(CallerMmsRcbServiceError::Scalar)?;
        Ok(data)
    }
}
impl<'a, 'binding: 'a> GeneratedReadSource for Scalars<'a, '_, '_, '_, 'binding> {
    fn get(&self, index: usize) -> BorrowedAccessResult<'_> {
        BorrowedAccessResult::Success(
            self.scalar(self.attributes[index])
                .expect("validated immutable RCB scalar"),
        )
    }
}

mod group;
mod structures;
pub use group::{
    CallerMmsIedLogSource, CallerMmsIedSettingCoordinator, CallerMmsProducerDataWorkspace,
    CallerMmsRcbDataError, CallerMmsRcbDataFailure, CallerMmsRcbDataWorkspace,
    CallerMmsRcbGroupCandidate, CallerMmsRcbGroupService, CallerMmsRcbGroupTarget,
    CallerMmsRcbGroupWorkspace, CallerMmsSettingDataSets, CallerMmsSettingWrite,
};
pub use structures::CallerMmsRcbReadTarget;
use structures::resolve_read;

pub(in crate::server) use group::LogDataAccess;

pub(in crate::server) use group::ControlDataComposition;
pub(in crate::server) use group::SettingDataComposition;

pub(in crate::server) use group::{LegacyLogs, ScopedLogs};
