//! Pinned upstream loopback fixture: enable an integrity URCB, receive reports and conclude.
//! PROVISIONAL typed URCB attribute and MMS lifecycle diagnostic; not full subscription management.
mod common;
use common::{Result, TIMEOUT_MS};
use openiec61850_mms::{
    BitString,
    client::{
        MmsClientEvent, MmsClientState, StdMmsClient,
        rcb::{ReportOptions, TriggerOptions, UrcbAttribute as A, UrcbReference, UrcbValue as V},
    },
    connection::ClientConnectOptions,
    data::Data,
    variable_access::{
        ObjectName, VariableAccess, VariableAccessLimits, WriteResult,
        information_report::{InformationReportLimits, OwnedInformationReport},
    },
};
use openiec61850_platform::{MonotonicClock, SystemMonotonicClock};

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
fn setting(index: usize) -> Option<V> {
    match index {
        0 => Some(V::ReportEnabled(false)),
        1 => Some(V::Reserved(true)),
        2 => Some(V::OptionalFields(ReportOptions::default())),
        3 => Some(V::TriggerOptions(
            TriggerOptions::from_wire(0x08).expect("integrity trigger"),
        )),
        4 => Some(V::IntegrityPeriod(100)),
        5 => Some(V::ReportEnabled(true)),
        _ => None,
    }
}
fn validate_report(report: &OwnedInformationReport) -> Result<()> {
    use openiec61850_mms::variable_access::AccessResult;
    let borrowed = report.as_borrowed();
    if borrowed.variables != VariableAccess::VariableListName(ObjectName::VmdSpecific(b"RPT")) {
        return Err("expected upstream RPT variable list".into());
    }
    let expected = [
        AccessResult::Success(Data::VisibleString(b"Events2")),
        AccessResult::Success(Data::BitString(BitString {
            unused_bits: 6,
            bytes: &[0, 0],
        })),
        AccessResult::Success(Data::BitString(BitString {
            unused_bits: 4,
            bytes: &[0xf0],
        })),
        AccessResult::Success(Data::Boolean(false)),
        AccessResult::Success(Data::Boolean(false)),
        AccessResult::Success(Data::Boolean(false)),
        AccessResult::Success(Data::Boolean(false)),
    ];
    if borrowed.results != expected {
        return Err(format!("unexpected fixture report contents: {:?}", borrowed.results).into());
    }
    Ok(())
}
fn connect(clock: &SystemMonotonicClock) -> Result<Option<StdMmsClient>> {
    let Some(address) = common::address()? else {
        return Ok(None);
    };
    if address.port() == 0 {
        return Err("client requires nonzero port".into());
    }
    Ok(Some(StdMmsClient::connect(
        address,
        common::context(clock),
        common::initiator()?,
        ClientConnectOptions::default(),
    )?))
}
fn begin_inspection(client: &mut StdMmsClient, reference: &UrcbReference) -> Result<()> {
    client.enable_information_reports(InformationReportLimits {
        max_pdu_size: 4096,
        variables: VariableAccessLimits {
            max_items: 128,
            ..VariableAccessLimits::default()
        },
    })?;
    client.read_urcb(reference, ATTRIBUTES[0], TIMEOUT_MS)?;
    Ok(())
}
fn main() -> Result<()> {
    let clock = SystemMonotonicClock::new();
    let Some(mut client) = connect(&clock)? else {
        return Ok(());
    };
    let reference = UrcbReference::new("simpleIOGenericIO", "LLN0", "EventsIndexed01")?;
    let mut inspected = 0;
    let mut verified = 0;
    let mut written = 0;
    let mut before = 0;
    let mut during = 0;
    let mut held = None;
    loop {
        match client.poll(common::context(&clock), clock.now_ms())? {
            MmsClientEvent::Associated => {
                begin_inspection(&mut client, &reference)?;
            }
            MmsClientEvent::Write { invoke_id, results } => {
                if results != [WriteResult::Success] {
                    return Err(format!("fixture write {written}: {results:?}").into());
                }
                println!("RCB WRITE step={written} invoke={invoke_id} ok");
                let value = setting(written).expect("acknowledged setting");
                written += 1;
                client.read_urcb(&reference, value.attribute(), TIMEOUT_MS)?;
            }
            MmsClientEvent::UrcbRead {
                invoke_id,
                attribute,
                result,
            } => {
                let value = result.map_err(|code| format!("RCB read access error {code}"))?;
                println!("RCB READ invoke={invoke_id} {attribute:?}={value:?}");
                if inspected < ATTRIBUTES.len() {
                    if attribute != ATTRIBUTES[inspected] {
                        return Err("unexpected initial attribute".into());
                    }
                    inspected += 1;
                    if inspected < ATTRIBUTES.len() {
                        client.read_urcb(&reference, ATTRIBUTES[inspected], TIMEOUT_MS)?;
                    } else {
                        client.write_urcb(
                            &reference,
                            &setting(0).expect("first setting"),
                            TIMEOUT_MS,
                        )?;
                    }
                    continue;
                }
                if verified + 1 != written || Some(value) != setting(verified) {
                    return Err("RCB readback differs from acknowledged setting".into());
                }
                verified += 1;
                if let Some(value) = setting(written) {
                    client.write_urcb(&reference, &value, TIMEOUT_MS)?;
                } else {
                    client.conclude_and_close(TIMEOUT_MS)?;
                    println!(
                        "CONCLUDE START: configured fixture; report reception remains enabled"
                    );
                }
            }
            MmsClientEvent::InformationReport(report) => {
                validate_report(&report)?;
                let closing = client.state() == MmsClientState::Closing;
                if closing {
                    during += 1;
                } else {
                    before += 1;
                }
                if before + during > 16 {
                    return Err("fixture report count exceeded 16".into());
                }
                println!(
                    "REPORT closing={closing} bytes={} results={}",
                    report.encoded_len(),
                    report.as_borrowed().results.len()
                );
                // Retain only one report to verify ownership after connection destruction.
                if closing && held.is_none() {
                    held = Some(report);
                }
            }
            MmsClientEvent::Closed => break,
            MmsClientEvent::Progress => {}
            MmsClientEvent::WouldBlock => common::idle(),
            event => return Err(format!("unexpected fixture event: {event:?}").into()),
        }
    }
    if inspected != 11 || verified != 6 || written != 6 || during == 0 {
        return Err("no independently generated report during Conclude".into());
    }
    validate_report(&held.ok_or("missing held report")?)?;
    println!(
        "REPORT CLOSE COMPLETE: before={before} during={during}; held report valid; release and EOF"
    );
    Ok(())
}
