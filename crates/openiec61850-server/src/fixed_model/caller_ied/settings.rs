//! Original owned SGCB configuration snapshot, excluding private working/session state.
use super::{CallerIedPlanError as E, FixedMmsModel, add};
use alloc::vec::Vec;
use openiec61850_mms::server::setting_group::CallerSettingAttribute as A;
use openiec61850_mms::variable_access::type_description::encode_type;
#[derive(Debug)]
pub(super) struct Pair {
    pub committed: (Vec<u8>, Vec<u8>),
    pub editable: (Vec<u8>, Vec<u8>),
    pub schema: Vec<u8>,
}
#[derive(Debug)]
pub(super) struct Attribute {
    pub role: openiec61850_mms::server::setting_group::CallerSettingAttribute,
    pub name: (Vec<u8>, Vec<u8>),
    pub schema: Vec<u8>,
}
#[derive(Debug)]
pub(super) struct Settings {
    pub bindings: Vec<Pair>,
    pub attributes: Vec<Attribute>,
    pub groups: Vec<Vec<u8>>,
    pub active: u16,
    pub edit_timeout_ms: u64,
}
fn error() -> E {
    E::Service(super::super::StaticProcessError::UnsupportedConfiguration(
        "caller setting startup metadata",
    ))
}
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
pub(super) fn export(
    model: &FixedMmsModel,
    total: &mut usize,
    limits: &super::CallerIedPlanLimits,
) -> Result<Vec<Settings>, E> {
    let mut settings = Vec::new();
    for control in &model.settings {
        let c = control.configuration().ok_or_else(error)?;
        let source = &model.variables[c.field];
        let base = source.item.strip_suffix(b"$NumOfSG").ok_or_else(error)?;
        let mut bindings = Vec::new();
        for (sg, se) in c.bindings {
            let committed = &model.variables[*sg];
            let editable = &model.variables[*se];
            let kind = model.variable_types[*sg].as_ref().ok_or_else(error)?;
            if model.variable_types[*sg] != model.variable_types[*se] {
                return Err(error());
            }
            let mut schema = Vec::new();
            encode_type(kind, limits.initialization.types, &mut schema).map_err(E::Codec)?;
            for n in [
                committed.domain.len(),
                committed.item.len(),
                editable.domain.len(),
                editable.item.len(),
                schema.len(),
            ] {
                add(total, n, limits.maximum_encoded_bytes)?;
            }
            bindings.push(Pair {
                committed: (committed.domain.clone(), committed.item.clone()),
                editable: (editable.domain.clone(), editable.item.clone()),
                schema,
            });
        }
        let mut attributes = Vec::new();
        for (role, suffix) in [
            (A::Number, b"NumOfSG".as_slice()),
            (A::Active, b"ActSG"),
            (A::Edit, b"EditSG"),
            (A::Confirm, b"CnfEdit"),
            (A::LastActivation, b"LActTm"),
            (A::Reservation, b"ResvTms"),
        ] {
            let mut item = base.to_vec();
            item.push(b'$');
            item.extend_from_slice(suffix);
            let Some((i, row)) = model
                .variables
                .iter()
                .enumerate()
                .find(|(_, v)| v.domain == source.domain && v.item == item)
            else {
                if role == A::Reservation {
                    continue;
                }
                return Err(error());
            };
            let kind = model.variable_types[i].as_ref().ok_or_else(error)?;
            let mut schema = Vec::new();
            encode_type(kind, limits.initialization.types, &mut schema).map_err(E::Codec)?;
            for n in [row.domain.len(), row.item.len(), schema.len()] {
                add(total, n, limits.maximum_encoded_bytes)?;
            }
            attributes.push(Attribute {
                role,
                name: (row.domain.clone(), row.item.clone()),
                schema,
            });
        }
        let mut groups = Vec::new();
        for number in 1..=c.core.group_count() {
            let values = c.core.committed_values(number).ok_or_else(error)?;
            if values.len() != bindings.len() {
                return Err(error());
            }
            for (i, value) in values.iter().enumerate() {
                add(total, value.len(), limits.maximum_encoded_bytes)?;
                let mut bytes = value.clone();
                let schema =
                    openiec61850_mms::variable_access::type_description::decode_type_borrowed(
                        &bindings[i].schema,
                        limits.initialization.types,
                    )
                    .map_err(E::Codec)?;
                let len = bytes.len();
                openiec61850_mms::server::CallerMmsValue::attach(
                    &mut bytes,
                    len,
                    Some(schema),
                    limits.initialization.data,
                    limits.initialization.types,
                )
                .map_err(|e| E::Value(e.into_parts().1))?;
                groups.push(bytes);
            }
        }
        settings.push(Settings {
            bindings,
            attributes,
            groups,
            active: c.core.active_group(),
            edit_timeout_ms: c.core.limits().edit_timeout,
        });
    }
    Ok(settings)
}
impl FixedMmsModel {
    pub(super) fn caller_setting_value(&self, index: usize) -> Result<Option<Vec<u8>>, E> {
        use openiec61850_mms::data::{Data, encode_data};
        for control in &self.settings {
            let c = control.configuration().ok_or_else(error)?;
            if let Some(i) = c.bindings.iter().position(|(sg, _)| *sg == index) {
                return Ok(Some(
                    c.core
                        .committed_values(c.core.active_group())
                        .ok_or_else(error)?[i]
                        .clone(),
                ));
            }
            let field = &self.variables[c.field];
            let base = field.item.strip_suffix(b"$NumOfSG").ok_or_else(error)?;
            let row = &self.variables[index];
            if row.domain != field.domain || row.item.strip_prefix(base).is_none() {
                continue;
            }
            let suffix = row
                .item
                .strip_prefix(base)
                .and_then(|b| b.strip_prefix(b"$"));
            let value = match suffix {
                Some(b"NumOfSG") => Data::Unsigned(u64::from(c.core.group_count())),
                Some(b"ActSG") => Data::Unsigned(u64::from(c.core.active_group())),
                Some(b"EditSG" | b"ResvTms") => Data::Unsigned(0),
                Some(b"CnfEdit") => Data::Boolean(false),
                Some(b"LActTm") => Data::UtcTime(&[0, 0, 0, 0, 0, 0, 0, 0x60]),
                _ => continue,
            };
            let mut bytes = Vec::new();
            encode_data(&value, &mut bytes).map_err(|_| error())?;
            return Ok(Some(bytes));
        }
        Ok(None)
    }
}
