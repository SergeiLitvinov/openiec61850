//! Journal identity migration preserving retained record bytes and producer indexes.
use super::{
    Data, FixedMmsModel, FixedModelError, String, Vec, decode_data, encode_data,
    object_name_from_reference, validate,
};

struct Rename {
    index: usize,
    destination: String,
    seed: Option<String>,
    fields: Vec<(usize, Vec<u8>)>,
}
impl FixedMmsModel {
    /// Atomically rename up to 64 journals, admitting final keys together (including swaps).
    /// Every attached LogControl must be disabled. Its LogRef is staged with the new
    /// identity; dependencies on changed LogRef metadata reject the whole batch.
    /// Journal indexes/history/entry IDs, producer baselines/deadlines/settings and
    /// process values remain. Runtime LogControl journal seeds migrate with the key;
    /// application-selected variable tags and all historical record bytes stay unchanged.
    /// No callbacks, events or I/O; synchronize access and invalidate external journal
    /// names/discovery/continuation caches and authorization configuration before resuming.
    /// # Errors
    /// Missing/duplicate sources, invalid/duplicate final names, enabled producer,
    /// metadata dependencies or journal text/producer LogRef size limits.
    /// Every failure preserves all names, tags, histories and producer state.
    pub fn rename_journals(&mut self, names: &[(&str, &str)]) -> Result<(), FixedModelError> {
        if names.len() > 64 {
            return Err(FixedModelError::ResourceLimit("journal rename batch"));
        }
        let mut staged: Vec<Rename> = Vec::new();
        for (source, destination) in names {
            validate(destination.as_bytes(), 1024)?;
            match object_name_from_reference(destination)? {
                super::super::ObjectName::DomainSpecific { domain_id, item_id } => {
                    validate(domain_id, 256)?;
                    validate(item_id, 256)?;
                }
                super::super::ObjectName::AssociationSpecific(identifier)
                | super::super::ObjectName::VmdSpecific(identifier) => validate(identifier, 256)?,
            }
            let index = self
                .journals
                .iter()
                .position(|journal| journal.reference == *source)
                .ok_or(FixedModelError::InvalidIdentifier)?;
            if staged.iter().any(|rename| rename.index == index) {
                return Err(FixedModelError::DuplicateVariable);
            }
            let journal = &self.journals[index];
            let seed = if journal.log_control_owned {
                if !journal.tagged || journal.variable != *source {
                    return Err(FixedModelError::InvalidComponentSchema);
                }
                validate(destination.as_bytes(), journal.limits.max_text)?;
                Some(String::from(*destination))
            } else {
                None
            };
            let mut fields = Vec::new();
            for log in self.logs.iter().filter(|log| log.journal == Some(index)) {
                if decode_data(&self.variables[log.fields[0]].encoded_value)
                    .map_err(FixedModelError::Data)?
                    != Data::Boolean(false)
                {
                    return Err(FixedModelError::AccessDenied);
                }
                validate(destination.as_bytes(), 129)?;
                let mut bytes = Vec::new();
                encode_data(&Data::VisibleString(destination.as_bytes()), &mut bytes)
                    .map_err(FixedModelError::Data)?;
                let field = log.fields[1];
                if self.variables[field].encoded_value != bytes
                    && self.declaration_binding_matches(&self.variables[field], true)
                {
                    return Err(FixedModelError::InvalidComponentSchema);
                }
                fields.push((field, bytes));
            }
            staged.push(Rename {
                index,
                destination: String::from(*destination),
                seed,
                fields,
            });
        }
        let mut final_names = alloc::collections::BTreeSet::new();
        for (index, journal) in self.journals.iter().enumerate() {
            let reference = staged
                .iter()
                .find(|rename| rename.index == index)
                .map_or(journal.reference.as_str(), |rename| {
                    rename.destination.as_str()
                });
            if !final_names.insert(reference) {
                return Err(FixedModelError::DuplicateVariable);
            }
        }
        for rename in staged {
            self.journals[rename.index].reference = rename.destination;
            if let Some(seed) = rename.seed {
                self.journals[rename.index].variable = seed;
            }
            for (field, bytes) in rename.fields {
                self.variables[field].encoded_value = bytes;
            }
        }
        Ok(())
    }
}
