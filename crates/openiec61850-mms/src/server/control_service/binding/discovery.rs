//! Construct exact bindings from retained original rows; only references need caller bytes.
use super::{
    BorrowedData, CallerMmsModel, ControlBinding, ControlModel, ControlServiceError,
    ControlServiceLimits, ObjectName,
};
impl<'out> ControlBinding<'out> {
    /// Resolve a registered Oper and its original CF.ctlModel and CO attributes without heap.
    /// `references` retains one canonical domain/item reference; the normal-SBO token borrows
    /// its domain/container prefix. All attribute names borrow original model registration.
    /// The returned mode is read from original ctlModel (1..4), never inferred from a CDC or
    /// current command value. Required schemas/peer-read-only flags use ordinary binding checks.
    /// No model rows, values, permissions or control state change. Reference scratch may change
    /// on late binding/schema refusal; insufficient capacity and invalid reference text do not
    /// change it. Keep the original row store and reference bytes attached to the endpoint.
    /// # Errors
    /// Oper/CF/required CO rows are missing or inconsistent, type/value/permission validation
    /// fails, reference text is invalid UTF-8, or caller reference storage is too small.
    pub fn from_model<'name: 'out>(
        model: &CallerMmsModel<'_, 'name, '_, '_>,
        oper: ObjectName<'_>,
        references: &'out mut [u8],
        limits: ControlServiceLimits,
    ) -> Result<(Self, ControlModel), ControlServiceError> {
        let oper = (0..model.len())
            .filter_map(|index| model.name_at(index))
            .find(|name| *name == oper)
            .ok_or(ControlServiceError::Schema)?;
        let ObjectName::DomainSpecific { domain_id, item_id } = oper else {
            return Err(ControlServiceError::Schema);
        };
        let prefix = item_id
            .strip_suffix(b"$Oper")
            .ok_or(ControlServiceError::Schema)?;
        let (ln, object) = path(prefix, b"CO").ok_or(ControlServiceError::Schema)?;
        if domain_id.contains(&b'/')
            || core::str::from_utf8(domain_id).is_err()
            || core::str::from_utf8(item_id).is_err()
        {
            return Err(ControlServiceError::Schema);
        }
        let mut configuration = None;
        let mut sbo = None;
        let mut sbow = None;
        let mut cancel = None;
        for index in 0..model.len() {
            let Some(
                name @ ObjectName::DomainSpecific {
                    domain_id: domain,
                    item_id: item,
                },
            ) = model.name_at(index)
            else {
                continue;
            };
            if domain != domain_id {
                continue;
            }
            if item
                .strip_suffix(b"$ctlModel")
                .and_then(|item| path(item, b"CF"))
                == Some((ln, object))
            {
                configuration = Some(name);
            }
            if let Some(suffix) = item
                .strip_prefix(prefix)
                .and_then(|tail| tail.strip_prefix(b"$"))
            {
                match suffix {
                    b"SBO" => sbo = Some(name),
                    b"SBOw" => sbow = Some(name),
                    b"Cancel" => cancel = Some(name),
                    _ => {}
                }
            }
        }
        let configuration = configuration.ok_or(ControlServiceError::Schema)?;
        let mode = match model.get(configuration).and_then(|row| row.value().ok()) {
            Some(BorrowedData::Integer(1)) => ControlModel::Direct,
            Some(BorrowedData::Integer(2)) => ControlModel::SelectBeforeOperate,
            Some(BorrowedData::Integer(3)) => ControlModel::DirectEnhanced,
            Some(BorrowedData::Integer(4)) => ControlModel::SelectBeforeOperateEnhanced,
            _ => return Err(ControlServiceError::Schema),
        };
        if (mode == ControlModel::SelectBeforeOperate && sbo.is_none())
            || (mode == ControlModel::SelectBeforeOperateEnhanced && sbow.is_none())
        {
            return Err(ControlServiceError::Schema);
        }
        let required = domain_id
            .len()
            .checked_add(1)
            .and_then(|size| size.checked_add(item_id.len()))
            .ok_or(ControlServiceError::Schema)?;
        super::super::wire::fit(required, references.len())?;
        let retained = &mut references[..required];
        retained[..domain_id.len()].copy_from_slice(domain_id);
        retained[domain_id.len()] = b'/';
        retained[domain_id.len() + 1..].copy_from_slice(item_id);
        let reference = core::str::from_utf8(retained).map_err(|_| ControlServiceError::Schema)?;
        let binding = Self {
            oper,
            model: configuration,
            sbo: if mode == ControlModel::SelectBeforeOperate {
                sbo
            } else {
                None
            },
            sbow: if mode == ControlModel::SelectBeforeOperateEnhanced {
                sbow
            } else {
                None
            },
            cancel,
            selection_token: &reference.as_bytes()[..domain_id.len() + 1 + prefix.len()],
            oper_reference: reference,
        };
        binding.validate(model, mode, limits)?;
        Ok((binding, mode))
    }
}
fn path<'a>(item: &'a [u8], fc: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    let mut parts = item.split(|byte| *byte == b'$');
    let ln = parts.next()?;
    if ln.is_empty() || parts.next()? != fc {
        return None;
    }
    let object = item.get(ln.len() + fc.len() + 2..)?;
    if object.is_empty() || object.split(|byte| *byte == b'$').any(<[u8]>::is_empty) {
        return None;
    }
    Some((ln, object))
}
