//! Decode original correlated RCB attributes and compare exact expected identities.
use super::{D, Phase, R, SclReportPreflight, SclReportReference, UrcbAttribute, UrcbValue};
use crate::{
    client::MmsClientEvent,
    ied::{
        IedClient, IedError,
        brcb::{BrcbAttribute, BrcbValue},
        scl_values::ObservedReportBinding,
    },
    runner::ReadResult,
};
use openiec61850_platform::ByteStream;

impl<E> SclReportPreflight<E> {
    pub(super) fn accept_attribute<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        event: MmsClientEvent,
    ) -> Result<(), IedError<E>> {
        let attribute = match self.phase {
            Phase::Revision | Phase::RevisionAgain => UrcbAttribute::ConfigurationRevision,
            Phase::DataSet => UrcbAttribute::DataSet,
            Phase::ReportId => UrcbAttribute::ReportId,
            _ => return Err(self.record(D::new(self.stage(), R::Internal, "SCL attribute phase"))),
        };
        let value = self.decode_attribute(client, event, attribute)?;
        match (attribute, value) {
            (UrcbAttribute::ConfigurationRevision, UrcbValue::ConfigurationRevision(value)) => {
                self.compare_revision(value)
            }
            (UrcbAttribute::DataSet, UrcbValue::DataSet(value)) => {
                if value != self.plan.wire_data_set {
                    return Err(self.record(
                        D::new(
                            self.stage(),
                            R::DataSetMismatch,
                            "live RCB DatSet differs from SCL",
                        )
                        .identity_names(self.plan.data_set().as_bytes(), value.as_bytes()),
                    ));
                }
                self.observed_data_set = Some(value);
                Ok(())
            }
            (UrcbAttribute::ReportId, UrcbValue::ReportId(value)) => {
                let expected = self
                    .expected_report_id
                    .as_deref()
                    .ok_or(IedError::Invalid("SCL expected RptID missing"))?;
                if value != expected {
                    return Err(self.record(
                        D::new(
                            self.stage(),
                            R::ReportIdMismatch,
                            "live RCB RptID differs from expected identity",
                        )
                        .identity_names(expected.as_bytes(), value.as_bytes()),
                    ));
                }
                let data_set = self
                    .observed_data_set
                    .take()
                    .ok_or(IedError::Invalid("SCL observed DatSet missing"))?;
                self.binding = Some(ObservedReportBinding::new(data_set, value));
                Ok(())
            }
            _ => Err(self.record(D::new(
                self.stage(),
                R::SchemaMismatch,
                "SCL RCB attribute type",
            ))),
        }
    }
    fn compare_revision(&mut self, value: u32) -> Result<(), IedError<E>> {
        if value == self.plan.revision {
            return Ok(());
        }
        let mut diagnostic = D::new(
            self.stage(),
            R::RevisionMismatch,
            "live report ConfRev differs from SCL",
        );
        diagnostic.detail.expected_revision = Some(self.plan.revision);
        diagnostic.detail.observed_revision = Some(value);
        Err(self.record(diagnostic))
    }
    fn decode_attribute<S: ByteStream<Error = E>>(
        &mut self,
        client: &mut IedClient<S>,
        event: MmsClientEvent,
        expected: UrcbAttribute,
    ) -> Result<UrcbValue, IedError<E>> {
        match (&self.plan.reference, event) {
            (
                SclReportReference::Unbuffered(_),
                MmsClientEvent::UrcbRead {
                    invoke_id,
                    attribute,
                    result,
                },
            ) if invoke_id == self.invoke_id && attribute == expected => {
                result.map_err(IedError::Access)
            }
            (SclReportReference::Buffered(_), MmsClientEvent::Read { invoke_id, results })
                if invoke_id == self.invoke_id =>
            {
                let value = match results.as_slice() {
                    [ReadResult::Success(value)] => value.clone(),
                    [ReadResult::Failure(code)] => return Err(IedError::Access(*code)),
                    _ => {
                        client.disconnect();
                        return Err(self.record(
                            D::new(self.stage(), R::Protocol, "SCL RCB result count")
                                .counts(1, results.len()),
                        ));
                    }
                };
                match BrcbValue::from_data(BrcbAttribute::Common(expected), value) {
                    Ok(BrcbValue::Common(value)) => Ok(value),
                    _ => Err(self.record(D::new(
                        self.stage(),
                        R::SchemaMismatch,
                        "SCL RCB attribute type",
                    ))),
                }
            }
            _ => {
                client.disconnect();
                Err(self.record(D::new(
                    self.stage(),
                    R::Protocol,
                    "unexpected SCL RCB attribute response",
                )))
            }
        }
    }
}
