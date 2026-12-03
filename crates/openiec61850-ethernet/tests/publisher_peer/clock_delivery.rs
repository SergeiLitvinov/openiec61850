use super::*;
use openiec61850_ethernet::{
    apdu::SvClockAsdu,
    runtime::{EthernetRuntime, EthernetRuntimeHandler},
    sample_layout::SampleLayout,
    sampled_values::SampledValuesObservation,
};
use openiec61850_platform::{MonotonicClock, NeverCancel, OperationContext};

struct Clock;
impl MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        0
    }
}

struct OneFrame<'a>(Option<&'a [u8]>);
impl EthernetPort for OneFrame<'_> {
    type Error = Infallible;
    fn capabilities(&self) -> EthernetCapabilities {
        EthernetCapabilities::default()
    }
    fn receive<'a>(&mut self, out: &'a mut [u8]) -> Result<Option<CapturedFrame<'a>>, Self::Error> {
        Ok(self.0.take().map(|bytes| {
            out[..bytes.len()].copy_from_slice(bytes);
            CapturedFrame {
                bytes: &out[..bytes.len()],
                timestamp: None,
                interface_index: Some(7),
            }
        }))
    }
    fn transmit(&mut self, _: &[u8]) -> Result<(), Self::Error> {
        unreachable!()
    }
}

#[derive(Default)]
struct Observer(Vec<(u16, Option<[u8; 8]>)>);
impl EthernetRuntimeHandler for Observer {
    fn deliver(&mut self, _: usize, _: Delivery<'_>) -> bool {
        panic!("expected clock-aware sample delivery")
    }
    fn deliver_sample(
        &mut self,
        index: usize,
        row: SvClockAsdu<'_>,
        _: SampledValuesObservation,
    ) -> bool {
        assert_eq!(index, 0);
        self.0
            .push((row.asdu.sample_count, row.gm_identity.copied()));
        self.0.len() > 1 // Decline the first sample on poll, then accept it on replay.
    }
}

pub(super) fn check(bytes: &[u8]) {
    for data_set in [None, Some("LD/LLN0$set")] {
        let admission = Admission {
            interface: Some(7),
            destination: MacAddress::new([1, 12, 205, 4, 0, 1]),
            source: None,
            vlan: None,
            app_id: 0x4001,
        };
        let config = SampledValuesSubscriberConfig {
            configuration_revision: 1,
            sample_count_wrap: 4000,
            max_sample_octets: 4,
            accept_unsynchronized: true,
        };
        let context = || OperationContext::new(u64::MAX, &Clock, &NeverCancel);
        let encoding = SvNumericEncoding::FixedWidth;
        let mut slots = [BorrowedSubscription::empty()];
        let mut storage = [0; 1522];
        let mut borrowed =
            BorrowedEthernetRuntime::new(OneFrame(Some(bytes)), &mut slots, &mut storage, 0)
                .unwrap();
        borrowed
            .add_sample_with_encoding(
                admission.clone(),
                "meta",
                data_set,
                BorrowedSampleLayout::new(&[SampleType::I32], 4).unwrap(),
                config,
                encoding,
            )
            .unwrap();
        let mut owned = EthernetRuntime::new(OneFrame(Some(bytes)), 1, 1522, 0).unwrap();
        owned
            .add_sample_with_encoding(
                admission,
                "meta".into(),
                data_set.map(String::from),
                SampleLayout::new(&[SampleType::I32], 4).unwrap(),
                config,
                encoding,
            )
            .unwrap();

        let mut first = Observer::default();
        let mut second = Observer::default();
        assert!(
            borrowed
                .poll_with_handler(context(), 0, &mut first)
                .unwrap()
                .unwrap()
        );
        assert!(
            owned
                .poll_with_handler(context(), 0, &mut second)
                .unwrap()
                .unwrap()
        );
        for tick in [1, 2] {
            borrowed
                .replay_with_handler(bytes, Some(7), tick, &mut first)
                .unwrap();
            owned
                .replay_with_handler(bytes, Some(7), tick, &mut second)
                .unwrap();
        }
        let expected = if data_set.is_some() {
            [
                (1, Some([0; 8])),
                (1, Some([0; 8])),
                (3, Some([128, 0, 0, 0, 0, 0, 128, 255])),
            ]
        } else {
            [(0, None), (0, None), (2, None)]
        };
        assert_eq!(first.0, expected);
        assert_eq!(second.0, expected);
        for stats in [borrowed.statistics(), owned.statistics()] {
            assert_eq!((stats.delivered, stats.backpressure), (2, 1));
        }
    }
    println!("UPSTREAM SV CLOCK DELIVERY PASS");
}
