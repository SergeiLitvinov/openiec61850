//! Explicit virtual lab output, independent of the GOOSE-controlled physical LED.
use openiec61850_mms::{
    data::BorrowedData,
    server::{control::*, control_service::*, *},
    variable_access::ObjectName,
};

pub const OPER: ObjectName<'static> = ObjectName::DomainSpecific {
    domain_id: b"F746LD",
    item_id: b"CSWI1$CO$Pos$Oper",
};
pub const FEEDBACK: ObjectName<'static> = ObjectName::DomainSpecific {
    domain_id: b"F746LD",
    item_id: b"CSWI1$ST$Pos$stVal",
};

/// No physical interlock/synchronism simulator or UTC clock conversion is implied.
pub struct LabControlPolicy;
impl ControlServicePolicy for LabControlPolicy {
    fn authorize(&mut self, _: ControlAccessRequest<'_>) -> bool {
        true
    }
    fn authorize_ied_batch(&mut self, _: CallerMmsReportAssociation, _: bool, _: usize) -> bool {
        true
    }
    fn authorize_ied_read(
        &mut self,
        _: CallerMmsReportAssociation,
        _: usize,
        _: openiec61850_mms::variable_access::BorrowedVariableSpecification<'_>,
        _: BorrowedData<'_>,
    ) -> bool {
        true
    }
}

#[derive(Default)]
pub struct LabOutput {
    /// Last successfully applied virtual output, retained across connections.
    pub state: bool,
}
impl CallerControlGroupHandler for LabOutput {
    type Error = u16;
    fn operate(
        &mut self,
        target: ObjectName<'_>,
        operation: CallerControlOperation<'_>,
    ) -> Result<(), u16> {
        if target != OPER || operation.test || operation.checks != CheckOptions::default() {
            return Err(1);
        }
        let BorrowedData::Boolean(value) = operation.value else {
            return Err(1);
        };
        self.state = value;
        Ok(())
    }
}
