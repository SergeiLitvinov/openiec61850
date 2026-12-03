//! Fixed SCL BRCB capture continues with no socket; delivery uses the current wire generation.
use super::services;
use core::sync::atomic::{AtomicU32, Ordering};
static CAPTURED: AtomicU32 = AtomicU32::new(0);
static REFUSED: AtomicU32 = AtomicU32::new(0);
use openiec61850_mms::{
    caller_ied::report::*,
    data::BorrowedData,
    runner::BorrowedMmsRunner,
    server::*,
    variable_access::{
        BorrowedAccessResult, information_report::decode_information_report_borrowed,
    },
};
/// A fresh volatile opaque-ID range per boot; stale pre-reset EntryIDs are not intentionally reused.
/// This is a probabilistic identity seed, not persistent history or a security certification.
#[cfg(target_os = "none")]
pub fn boot_entropy(rng: stm32_eth::stm32::RNG) -> [u8; 16] {
    use stm32_eth::hal::rcc::{Enable, Reset};
    // SAFETY: the caller owns RNG, PLL48 is configured, and no interrupt accesses its RCC gate.
    unsafe {
        stm32_eth::stm32::RNG::enable_unchecked();
        stm32_eth::stm32::RNG::reset_unchecked();
    }
    rng.cr.modify(|_, w| w.rngen().set_bit());
    let word = || {
        let deadline = super::super::milliseconds()
            .checked_add(100)
            .expect("RNG clock overflow");
        loop {
            let status = rng.sr.read();
            assert!(
                !status.cecs().bit() && !status.secs().bit(),
                "RNG hardware/clock error"
            );
            if status.drdy().bit() {
                break rng.dr.read().bits();
            }
            assert!(
                super::super::milliseconds() < deadline,
                "RNG readiness timeout"
            );
        }
    };
    let mut entropy = [0; 16];
    for chunk in entropy.chunks_exact_mut(4) {
        chunk.copy_from_slice(&word().to_be_bytes());
    }
    entropy
}
fn collect(
    model: &CallerMmsModel<'_, '_, '_, '_>,
    lists: &CallerNamedListRegistry<'_, '_>,
    identity: CallerNamedListIdentity,
    wire: &mut CallerMmsInstalledReport<'_, '_, '_, '_>,
    history: &mut CallerBrcbReportRuntime<'_, '_>,
    now: u64,
) -> Result<bool, CallerMmsNamedHistoryError> {
    if wire.runtime.wake_at().is_none_or(|at| now < at) {
        return Ok(false);
    }
    let dataset = lists
        .bind(identity, 0)
        .unwrap_or_else(|_| panic!("fixed SCL BR source"));
    let variable = dataset
        .list()
        .definition
        .variables
        .iter()
        .next()
        .expect("fixed SCL BR member");
    let members = [CallerMmsSnapshotMember {
        index: 0,
        variable,
        reference: wire.runtime.changes().member_reference(0),
    }];
    let mut bytes = [0; 256];
    let mut values = [CallerMmsWriteBuffer::new(&mut bytes)];
    let mut packet = [0; 1024];
    let mut inclusion = [0];
    let permit = dataset.prepare_buffered_report_history(
        model,
        &mut wire.runtime,
        history,
        now,
        wire.binding,
        CallerMmsNamedHistoryWorkspace {
            members: &members,
            projection: Default::default(),
            values: &mut values,
            inclusion: &mut inclusion,
            time: services::time(now),
        },
        &mut packet,
    )?;
    let mut output = [CallerMmsHistoryCapture {
        kind: CallerMmsHistoryCaptureKind::Idle,
        reason: 0,
        entry_id: [0; 8],
    }];
    let count = commit_caller_buffered_history_group(&mut [Some(permit)], &mut output)
        .unwrap_or_else(|_| panic!("complete original BR capture group"));
    Ok(count != 0)
}
/// Counters cover original logical record commits/refusals, separately from wire delivery.
#[cfg(all(target_os = "none", not(feature = "grant-lab")))]
pub fn emit_status() {
    rtt_target::rprintln!(
        "BRCB_CAPTURE events={} refusals={} source_local=true",
        CAPTURED.load(Ordering::Relaxed),
        REFUSED.load(Ordering::Relaxed)
    );
}
pub fn tick(
    model: &CallerMmsModel<'_, '_, '_, '_>,
    lists: &CallerNamedListRegistry<'_, '_>,
    identity: CallerNamedListIdentity,
    wire: &mut CallerMmsInstalledReport<'_, '_, '_, '_>,
    history: &mut CallerBrcbReportRuntime<'_, '_>,
    connection: Option<(&mut BorrowedMmsRunner<'_, '_>, CallerMmsReportAssociation)>,
    now: u64,
) {
    let _ = history.expire(now);
    match collect(model, lists, identity, wire, history, now) {
        Ok(true) => {
            CAPTURED.fetch_add(1, Ordering::Relaxed);
        }
        Err(_) => {
            REFUSED.fetch_add(1, Ordering::Relaxed);
        }
        Ok(false) => (),
    }
    if let Some((runner, owner)) = connection {
        if history.enabled() {
            let mut packet = [0; 1024];
            let mut limits = CallerIedReportEncodeLimits::default();
            limits.report.max_pdu_size = runner.transmit_pdu_limit().min(packet.len());
            let receipt = {
                let mut members = [CallerReportMember {
                    index: 0,
                    reference: None,
                    value: BorrowedAccessResult::Success(BorrowedData::Boolean(false)),
                    reason: None,
                }];
                history.prepare_delivery(
                    owner,
                    wire.binding.options.wire_bytes(),
                    &mut members,
                    &mut [0],
                    limits,
                    &mut packet,
                )
            };
            if let Ok(Some(receipt)) = receipt {
                let report =
                    decode_information_report_borrowed(&packet[..receipt.length], limits.report)
                        .unwrap();
                if runner
                    .queue_information_report::<openiec61850_platform::embedded_ip::CallerIpError>(
                        report,
                        limits.report,
                    )
                    .is_ok()
                {
                    history.commit_delivery(receipt).unwrap();
                }
            }
        }
    }
}
