//! Exact schema/model binding; no inferred aliases or duplicate control model.
mod discovery;
mod names;
use super::{
    BorrowedData, CallerMmsModel, ControlAccess, ControlModel, ControlServiceError,
    ControlServiceLimits, ObjectName, validate_control_schema, wire,
};
/// Exact names supplied from the application's original IED model.
#[derive(Clone, Copy, Debug)]
pub struct ControlBinding<'a> {
    /// CO.Oper row.
    pub oper: ObjectName<'a>,
    /// Corresponding CF.ctlModel row (values 1 through 4).
    pub model: ObjectName<'a>,
    /// CO.SBO for normal SBO; absent for other models.
    pub sbo: Option<ObjectName<'a>>,
    /// CO.SBOw for enhanced SBO; absent for other models.
    pub sbow: Option<ObjectName<'a>>,
    /// Optional CO.Cancel row.
    pub cancel: Option<ObjectName<'a>>,
    /// Nonempty normal-SBO response token from the original configuration.
    pub selection_token: &'a [u8],
    /// Canonical domain/item Oper reference for LastApplError correlation.
    pub oper_reference: &'a str,
}
impl ControlBinding<'_> {
    pub(super) fn command(self, name: ObjectName<'_>) -> Option<ControlAccess> {
        if name == self.oper {
            Some(ControlAccess::Operate)
        } else if Some(name) == self.sbo {
            Some(ControlAccess::Select)
        } else if Some(name) == self.sbow {
            Some(ControlAccess::SelectWithValue)
        } else if Some(name) == self.cancel {
            Some(ControlAccess::Cancel)
        } else {
            None
        }
    }
    pub(super) fn validate(
        self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        mode: ControlModel,
        limits: ControlServiceLimits,
    ) -> Result<(), ControlServiceError> {
        let ObjectName::DomainSpecific { domain_id, item_id } = self.oper else {
            return Err(ControlServiceError::Schema);
        };
        let prefix = item_id
            .strip_suffix(b"$Oper")
            .ok_or(ControlServiceError::Schema)?;
        if prefix.split(|b| *b == b'$').nth(1) != Some(&b"CO"[..]) {
            return Err(ControlServiceError::Schema);
        }
        let (domain, item) = self
            .oper_reference
            .split_once('/')
            .ok_or(ControlServiceError::Schema)?;
        if domain.as_bytes() != domain_id || item.as_bytes() != item_id {
            return Err(ControlServiceError::Schema);
        }
        let ObjectName::DomainSpecific {
            domain_id: md,
            item_id: mi,
        } = self.model
        else {
            return Err(ControlServiceError::Schema);
        };
        let mp = mi
            .strip_suffix(b"$ctlModel")
            .ok_or(ControlServiceError::Schema)?;
        let mut co = prefix.split(|b| *b == b'$');
        let mut cf = mp.split(|b| *b == b'$');
        if domain_id != md
            || co.next() != cf.next()
            || co.next() != Some(b"CO")
            || cf.next() != Some(b"CF")
            || !co.eq(cf)
        {
            return Err(ControlServiceError::Schema);
        }
        let expected = match mode {
            ControlModel::Direct => 1,
            ControlModel::SelectBeforeOperate => 2,
            ControlModel::DirectEnhanced => 3,
            ControlModel::SelectBeforeOperateEnhanced => 4,
        };
        if model.writable(self.model) != Some(false)
            || model.get(self.model).and_then(|r| r.value().ok())
                != Some(BorrowedData::Integer(expected))
        {
            return Err(ControlServiceError::Schema);
        }
        if self.sbo.is_some() != (mode == ControlModel::SelectBeforeOperate)
            || self.sbow.is_some() != (mode == ControlModel::SelectBeforeOperateEnhanced)
        {
            return Err(ControlServiceError::Schema);
        }
        for (name, suffix) in [
            (Some(self.oper), &b"Oper"[..]),
            (self.sbo, b"SBO"),
            (self.sbow, b"SBOw"),
            (self.cancel, b"Cancel"),
        ] {
            let Some(name) = name else { continue };
            let ObjectName::DomainSpecific {
                domain_id: d,
                item_id: i,
            } = name
            else {
                return Err(ControlServiceError::Schema);
            };
            if d != domain_id
                || i.strip_suffix(suffix).and_then(|p| p.strip_suffix(b"$")) != Some(prefix)
                || model.writable(name) != Some(false)
            {
                return Err(ControlServiceError::Schema);
            }
            let row = model.get(name).ok_or(ControlServiceError::Schema)?;
            if Some(name) == self.sbo {
                if self.selection_token.is_empty()
                    || !matches!(row.value(), Ok(BorrowedData::VisibleString(_)))
                {
                    return Err(ControlServiceError::Schema);
                }
                row.measure_value(BorrowedData::VisibleString(self.selection_token))
                    .map_err(|_| ControlServiceError::Schema)?;
            } else {
                let schema = row.schema().ok_or(ControlServiceError::Schema)?;
                validate_control_schema(schema, limits.types, limits.write.data)
                    .map_err(|_| ControlServiceError::Schema)?;
                wire::parse(
                    row.value().map_err(|_| ControlServiceError::Schema)?,
                    schema,
                    limits.types,
                    limits.write.data,
                )?;
            }
        }
        Ok(())
    }
}
