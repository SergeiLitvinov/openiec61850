//! Original retained append planning, optional caller staging and infallible commit.
use super::{
    CallerBrcbHistory, CallerBrcbHistoryError, CallerIedReport, CallerIedReportEncodeLimits,
    CallerIedReportHeader, GeneratedReportMembers, ReportClass, decode_information_report_borrowed,
    encode_generated_report_into, generated_report_size,
};
#[derive(Clone, Copy)]
pub(super) struct AppendPlan {
    pub(super) index: usize,
    size: usize,
    pub(super) serial: u64,
    next: u64,
    loss: u64,
    evict: bool,
    time: [u8; 6],
}
impl CallerBrcbHistory<'_, '_> {
    pub(super) fn plan_append(
        &self,
        header: CallerIedReportHeader<'_>,
        time: [u8; 6],
        members: &dyn GeneratedReportMembers,
        inclusion: &mut [u8],
    ) -> Result<AppendPlan, CallerBrcbHistoryError> {
        if let Some(first) = self.epoch_record() {
            let envelope = decode_information_report_borrowed(
                &first.bytes[..first.length],
                self.limits.report,
            )?;
            let original = CallerIedReport::decode(
                envelope,
                ReportClass::Buffered,
                self.limits.maximum_members,
            )
            .map_err(|_| CallerBrcbHistoryError::Members)?;
            if original.report_id != header.report_id
                || original.data_set
                    != (header.options[0] & 8 != 0)
                        .then_some(header.data_set)
                        .flatten()
                || original.configuration_revision
                    != (header.options[1] & 0x80 != 0)
                        .then_some(header.configuration_revision)
                        .flatten()
                || original.member_count != header.member_count
            {
                return Err(CallerBrcbHistoryError::Members);
            }
        }
        if header.class != ReportClass::Buffered
            || header.more_segments
            || header.subsequence.is_some_and(|n| n != 0)
            || members.count() == 0
        {
            return Err(CallerBrcbHistoryError::Members);
        }
        let next = self
            .next
            .checked_add(1)
            .ok_or(CallerBrcbHistoryError::Exhausted)?;
        let evict = self.count == self.slots.len();
        let loss = self
            .loss
            .checked_add(u64::from(evict))
            .ok_or(CallerBrcbHistoryError::Exhausted)?;
        let entry = self.next.to_be_bytes();
        let header = stored_header(header, &time, &entry);
        let index = (self.head + self.count) % self.slots.len();
        let size = generated_report_size(header, members, inclusion, self.limits)?;
        if size > self.slots[index].bytes.len() {
            return Err(CallerBrcbHistoryError::Capacity);
        }
        Ok(AppendPlan {
            index,
            size,
            serial: self.next,
            next,
            loss,
            evict,
            time,
        })
    }
    pub(super) fn finish_append(
        &mut self,
        plan: AppendPlan,
        length: usize,
        provenance: Option<crate::server::CallerMmsReportProvenance>,
    ) {
        self.slots[plan.index].length = length;
        self.slots[plan.index].serial = plan.serial;
        self.slots[plan.index].time = plan.time;
        self.slots[plan.index].provenance = provenance;
        if plan.evict {
            self.head = (self.head + 1) % self.slots.len();
        } else {
            self.count += 1;
        }
        self.next = plan.next;
        self.loss = plan.loss;
    }
}
pub(super) fn encode_plan(
    plan: AppendPlan,
    header: CallerIedReportHeader<'_>,
    members: &dyn GeneratedReportMembers,
    inclusion: &mut [u8],
    limits: CallerIedReportEncodeLimits,
    output: &mut [u8],
) -> Result<usize, CallerBrcbHistoryError> {
    let entry = plan.serial.to_be_bytes();
    let header = stored_header(header, &plan.time, &entry);
    Ok(encode_generated_report_into(
        header, members, inclusion, limits, output,
    )?)
}
/// Exclusively bound original history append, with a fully copied caller-owned staged record.
/// No current-model/report references survive; dropping changes only scratch bytes.
pub(in crate::server) struct PreparedAppend<'turn, 'slots, 'memory, 'packet> {
    history: &'turn mut CallerBrcbHistory<'slots, 'memory>,
    proof: &'turn mut Option<crate::server::CallerMmsReportProvenance>,
    proposed: Option<crate::server::CallerMmsReportProvenance>,
    plan: AppendPlan,
    bytes: &'packet [u8],
}
impl<'turn, 'slots, 'memory, 'packet> PreparedAppend<'turn, 'slots, 'memory, 'packet> {
    #[allow(
        clippy::too_many_arguments,
        reason = "Original history/proof ownership and independent caller staging are explicit"
    )]
    pub(super) fn prepare(
        history: &'turn mut CallerBrcbHistory<'slots, 'memory>,
        proof: &'turn mut Option<crate::server::CallerMmsReportProvenance>,
        proposed: Option<crate::server::CallerMmsReportProvenance>,
        header: CallerIedReportHeader<'_>,
        time: [u8; 6],
        members: &dyn GeneratedReportMembers,
        inclusion: &mut [u8],
        packet: &'packet mut [u8],
    ) -> Result<Self, CallerBrcbHistoryError> {
        let plan = history.plan_append(header, time, members, inclusion)?;
        if plan.size > packet.len() {
            return Err(CallerBrcbHistoryError::Capacity);
        }
        let length = encode_plan(plan, header, members, inclusion, history.limits, packet)?;
        Ok(Self {
            history,
            proof,
            proposed,
            plan,
            bytes: &packet[..length],
        })
    }
    pub(in crate::server) fn entry_id(&self) -> [u8; 8] {
        self.plan.serial.to_be_bytes()
    }
    pub(in crate::server) fn commit(self) -> [u8; 8] {
        self.history.slots[self.plan.index].bytes[..self.bytes.len()].copy_from_slice(self.bytes);
        self.history
            .finish_append(self.plan, self.bytes.len(), self.proposed);
        *self.proof = self.proposed;
        self.plan.serial.to_be_bytes()
    }
}

fn stored_header<'a>(
    header: CallerIedReportHeader<'a>,
    time: &'a [u8; 6],
    entry: &'a [u8; 8],
) -> CallerIedReportHeader<'a> {
    CallerIedReportHeader {
        options: [header.options[0] | 0x63, header.options[1] & !0x40],
        subsequence: None,
        sequence: Some(0),
        timestamp: Some(time),
        buffer_overflow: Some(false),
        entry_id: Some(entry),
        ..header
    }
}
