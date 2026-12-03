//! Live RCB lifecycle commands commit once before original saved-reply recovery.
use super::*;
use core::cell::Cell;
use openiec61850_mms::{
    caller_ied::{rcb::*, report::ReportClass},
    data::*,
    variable_access::*,
};
struct Permit<'a>(&'a Cell<usize>);
impl CallerMmsRcbAccessPolicy for Permit<'_> {
    fn authorize_batch(&mut self, _: CallerMmsRcbServiceContext, _: bool, _: usize) -> bool {
        self.0.set(self.0.get() + 1);
        true
    }
    fn authorize_attribute(
        &mut self,
        _: CallerMmsRcbServiceContext,
        _: usize,
        _: CallerRcbAttribute,
        _: Option<BorrowedData<'_>>,
    ) -> bool {
        self.0.set(self.0.get() + 1);
        true
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep the original complete association, RCB, policy count and saved ACK through queue pressure"
)]
fn original_rcb_write_saved_reply_does_not_repeat_control_or_policy() {
    let (mut ls, mut rs, mut lu, mut ru) =
        (Storage::new(), Storage::new(), Upper::new(), Upper::new());
    let (mut left, mut right) = (
        client(&mut ls, &mut lu, true),
        server(&mut rs, &mut ru, true),
    );
    connect(&mut left, &mut right, true);
    let reference = CallerRcbReference::new("LD", "LLN0", "r1", ReportClass::Unbuffered).unwrap();
    let mut storage = [[0; 64]; 3];
    let attributes = [
        UrcbAttribute::Reserved,
        UrcbAttribute::ReportEnabled,
        UrcbAttribute::GeneralInterrogation,
    ];
    let mut index = 0;
    let names = storage.each_mut().map(|bytes| {
        let a = attributes[index];
        index += 1;
        reference
            .attribute_into(CallerRcbAttribute::Unbuffered(a), 64, bytes)
            .unwrap()
    });
    let values = [BorrowedData::Boolean(true); 3];
    let mut request = [0; 256];
    let length = encode_write_request_into(
        7,
        BorrowedWriteRequest {
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_names(
                &names,
            )),
            values: BorrowedDataValues::from_slice(&values),
        },
        &mut request,
    )
    .unwrap();
    let decoded = decode_confirmed_request(&request[..length]).unwrap();
    left.queue_confirmed_request::<Infallible>(7, 50, decoded.service)
        .unwrap();
    let mut wire = drain(&mut left, 1);
    assert!(matches!(
        event(&mut right, &mut wire),
        BorrowedMmsEvent::Data(_)
    ));
    while right
        .acse_mut()
        .queue_data::<Infallible>(&[0xa3, 0])
        .is_ok()
    {}
    let mut value = [0; 64];
    let mut slots = [CallerMmsReportChangeSlot::new(None, &mut value)];
    let changes =
        CallerMmsReportChangeBuffer::attach(&mut slots, 1, DataLimits::default(), 1).unwrap();
    let mut runtime = CallerMmsReportRuntime::new(
        CallerMmsReportSampleConfig {
            class: ReportClass::Unbuffered,
            triggers: TriggerOptions::from_wire(0x7c).unwrap(),
            integrity_period: Some(10),
        },
        0,
        changes,
    )
    .unwrap();
    let owner = CallerMmsReportAssociation {
        id: 7,
        generation: 1,
    };
    let calls = Cell::new(0);
    let mut permit = Permit(&calls);
    let mut attrs = [CallerRcbAttribute::Unbuffered(UrcbAttribute::ReportId); 3];
    let mut commands = [CallerMmsReportCommand::Enable(false); 3];
    let mut results = [WriteResult::Success; 3];
    let mut endpoint = CallerMmsRcbService::new(
        &mut runtime,
        CallerMmsRcbBinding {
            reference,
            report_id: "r",
            data_set: "LD/set",
            options: ReportOptions::from_wire([0x40, 0]).unwrap(),
            configuration_revision: 1,
        },
        CallerMmsRcbServiceContext {
            association: owner,
            now: 1,
        },
        CallerMmsRcbServiceWorkspace {
            attributes: &mut attrs,
            commands: &mut commands,
            results: &mut results,
        },
        &mut permit,
        ServerServiceLimits::default(),
    )
    .unwrap();
    assert!(
        right
            .dispatch_received_pdu::<Infallible, _>(&mut [0; 256], &mut endpoint.adapter())
            .is_err()
    );
    assert_eq!(calls.get(), 4);
    assert_eq!(endpoint.runtime().owner(), Some(owner));
    assert!(endpoint.runtime().clock().is_enabled());
    assert_eq!(endpoint.runtime().wake_at(), Some(1));
    assert!(
        right
            .dispatch_received_pdu::<Infallible, _>(&mut [0; 256], &mut endpoint.adapter())
            .is_err()
    );
    assert_eq!(calls.get(), 4);
    drop(drain(&mut right, 1));
    right.retry_prepared_response::<Infallible>().unwrap();
    let mut wire = drain(&mut right, 1);
    let BorrowedMmsEvent::Data(ack) = event(&mut left, &mut wire) else {
        panic!()
    };
    let (id, results) = decode_write_response_borrowed(ack).unwrap();
    assert_eq!(id, 7);
    assert_eq!(
        results.iter().collect::<Vec<_>>(),
        [WriteResult::Success; 3]
    );
    assert_eq!(calls.get(), 4);
    assert_eq!(endpoint.runtime().owner(), Some(owner));
    assert_eq!(endpoint.runtime().clock().sequence(), 0);
}
