//! Allocation-free observation on the application-provided original byte driver.
use crate::{ByteStream, PeerMetadata, ReceiveStatus, ShutdownStatus, TransmitStatus};
/// Positive byte-driver observation, including progress before a later receive/backend error.
/// A positive count means lower bytes were accepted, not that the MMS PDU reached/executed remotely.
pub struct TransmitObservation<'a, S> {
    inner: &'a mut S,
    started: bool,
}
impl<'a, S> TransmitObservation<'a, S> {
    /// Borrow the existing driver without taking transport ownership.
    pub const fn new(inner: &'a mut S) -> Self {
        Self {
            inner,
            started: false,
        }
    }
    /// At least one positive underlying transmit return in this bounded turn.
    pub const fn transmit_started(&self) -> bool {
        self.started
    }
}
impl<S: ByteStream> ByteStream for TransmitObservation<'_, S> {
    type Error = S::Error;
    fn peer_metadata(&self) -> PeerMetadata {
        self.inner.peer_metadata()
    }
    fn receive(&mut self, output: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
        self.inner.receive(output)
    }
    fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, Self::Error> {
        let status = self.inner.transmit(input)?;
        if matches!(status,TransmitStatus::Data(n) if n>0) {
            self.started = true;
        }
        Ok(status)
    }
    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        self.inner.shutdown_write()
    }
    fn poll_shutdown_write(&mut self) -> Result<ShutdownStatus, Self::Error> {
        self.inner.poll_shutdown_write()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Driver {
        fail: bool,
        calls: usize,
    }
    impl ByteStream for Driver {
        type Error = std::io::Error;
        fn peer_metadata(&self) -> PeerMetadata {
            PeerMetadata {
                local_address: None,
                remote_address: None,
            }
        }
        fn receive(&mut self, _: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
            Err(std::io::Error::other("receive failed after transmit"))
        }
        fn transmit(&mut self, b: &[u8]) -> Result<TransmitStatus, Self::Error> {
            self.calls += 1;
            if self.fail {
                Err(std::io::Error::other("not accepted"))
            } else {
                Ok(TransmitStatus::Data(b.len()))
            }
        }
        fn shutdown_write(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
    }
    #[test]
    fn positive_acceptance_survives_later_receive_failure_and_next_observation_starts_empty() {
        let mut driver = Driver {
            fail: false,
            calls: 0,
        };
        {
            let mut observed = TransmitObservation::new(&mut driver);
            assert_eq!(observed.transmit(b"part").unwrap(), TransmitStatus::Data(4));
            assert!(observed.receive(&mut [0; 8]).is_err());
            assert!(observed.transmit_started());
        }
        assert_eq!(driver.calls, 1);
        driver.fail = true;
        let mut observed = TransmitObservation::new(&mut driver);
        assert!(!observed.transmit_started());
        assert!(observed.transmit(b"next").is_err());
        assert!(!observed.transmit_started());
    }
}
