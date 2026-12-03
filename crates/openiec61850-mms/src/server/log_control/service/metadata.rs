//! Explicit LG schemas; never derive type/width from the newest journal record.
use super::{
    ATTRIBUTES, CallerMmsLcbAccessPolicy, CallerMmsLcbAttribute as A, CallerMmsLcbBinding,
    CallerMmsLcbService, CallerMmsLcbServiceError, ObjectName, preflight, writer,
};
use crate::variable_access::type_description::{
    self, BorrowedType, BorrowedTypeComponent, BorrowedTypeComponents,
    BorrowedTypeDescription as T, BorrowedVariableAttributes,
};
/// Engineering profile for opaque history IDs and four/six-octet TimeOfDay.
/// This is an explicit local profile, not a synthesized normative edition default.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerMmsLcbMetadata {
    /// Positive maximum opaque ID length, representable by a signed MMS size.
    pub maximum_entry_id: u32,
    /// True selects six-octet time with date; false selects four-octet time.
    pub includes_date: bool,
}
impl CallerMmsLcbMetadata {
    pub(super) fn types(self) -> Result<[T<'static>; 9], CallerMmsLcbServiceError> {
        if !self.accepts(&[], if self.includes_date { &[0; 6] } else { &[0; 4] }) {
            return Err(CallerMmsLcbServiceError::Binding);
        }
        let maximum =
            i32::try_from(self.maximum_entry_id).map_err(|_| CallerMmsLcbServiceError::Binding)?;
        Ok(ATTRIBUTES.map(|attribute| match attribute {
            A::Enabled => T::Boolean,
            A::DataSet | A::LogReference => T::VisibleString(-129),
            A::Triggers => T::BitString(6),
            A::Period => T::Unsigned(32),
            A::OldEntry | A::NewEntry => T::OctetString(-maximum),
            A::OldTime | A::NewTime => T::BinaryTime(self.includes_date),
        }))
    }
    /// Verify one retained/pending record against the explicitly declared schema.
    pub fn accepts(self, id: &[u8], time: &[u8]) -> bool {
        self.maximum_entry_id > 0
            && i32::try_from(self.maximum_entry_id).is_ok()
            && id.len() <= self.maximum_entry_id as usize
            && time.len() == if self.includes_date { 6 } else { 4 }
    }
}
impl<P: CallerMmsLcbAccessPolicy> CallerMmsLcbService<'_, '_, '_, '_, '_, '_, P> {
    /// Enable explicit leaf, complete LCB and LG-group schema disclosure. Every retained record
    /// must match the profile. No clock, value, history or output is changed on refusal.
    /// # Errors
    /// Invalid size or retained history inconsistent with the declared ID/time profile.
    pub fn with_metadata(
        mut self,
        profile: CallerMmsLcbMetadata,
    ) -> Result<Self, CallerMmsLcbServiceError> {
        self.configure_metadata(Some(profile))?;
        Ok(self)
    }
    /// Configure or disable explicit metadata on an exclusively held endpoint. This is a local
    /// administrative action, not a wire permission grant. Refusal preserves the previous profile.
    /// # Errors
    /// Invalid declared size or retained history incompatible with the requested profile.
    pub fn configure_metadata(
        &mut self,
        profile: Option<CallerMmsLcbMetadata>,
    ) -> Result<(), CallerMmsLcbServiceError> {
        if let (Some(destinations), Some(selected)) =
            (self.destinations, self.selected_destination.as_deref())
            && destinations[*selected].profile() != profile
        {
            return Err(CallerMmsLcbServiceError::Binding);
        }
        validate_history(profile, &self.journal)?;
        self.metadata = profile;
        Ok(())
    }
    pub(super) fn metadata_response(
        &mut self,
        id: u32,
        name: ObjectName<'_>,
        request_types: type_description::TypeLimits,
        output: &mut [u8],
    ) -> Result<usize, CallerMmsLcbServiceError> {
        self.validate_live()?;
        let profile = self.metadata.ok_or(CallerMmsLcbServiceError::Binding)?;
        let types = profile.types()?;
        let components = core::array::from_fn::<_, 9, _>(|i| BorrowedTypeComponent {
            name: Some(ATTRIBUTES[i].name().as_bytes()),
            description: BorrowedType::from_node(&types[i]),
        });
        let lcb = T::Structure(BorrowedTypeComponents::from_slice(&components));
        let member = [BorrowedTypeComponent {
            name: Some(self.binding.name.as_bytes()),
            description: BorrowedType::from_node(&lcb),
        }];
        let lg = T::Structure(BorrowedTypeComponents::from_slice(&member));
        let mut bytes = [[0; 64]; 11];
        let names = self.binding.metadata_names_into(&mut bytes)?;
        let position = names
            .iter()
            .position(|n| *n == name)
            .ok_or(CallerMmsLcbServiceError::Access)?;
        let node = match position {
            0 => &lg,
            1 => &lcb,
            i => &types[i - 2],
        };
        let attributes = BorrowedVariableAttributes {
            deletable: false,
            description: BorrowedType::from_node(node),
        };
        let encode = |w: &mut writer::Writer<'_>| {
            type_description::encode_attributes(
                id,
                attributes,
                self.limits.services.types.intersect(request_types),
                w,
            )
        };
        preflight(output.len().min(self.limits.max_pdu_size), encode)?;
        if !self.policy.authorize_metadata(self.context, name) {
            return Err(CallerMmsLcbServiceError::Denied(None));
        }
        writer::encode_into(output, encode).map_err(Into::into)
    }
}
impl CallerMmsLcbBinding<'_> {
    /// Map LG group, LCB and all nine leaf names in stable order into caller bytes. The complete
    /// binding is validated before writing; every buffer has the fixed supported 64-byte bound.
    /// # Errors
    /// Invalid engineering binding; no allocation, history observation or retained pointers.
    pub fn metadata_names_into<'a>(
        &'a self,
        bytes: &'a mut [[u8; 64]; 11],
    ) -> Result<[ObjectName<'a>; 11], CallerMmsLcbServiceError> {
        self.validate()?;
        let mut names = [ObjectName::VmdSpecific(b""); 11];
        for (i, buffer) in bytes.iter_mut().enumerate() {
            if i >= 2 {
                names[i] = self.attribute_into(ATTRIBUTES[i - 2], 64, buffer)?;
            } else {
                let parts = [
                    self.logical_node.as_bytes(),
                    b"$LG",
                    if i == 1 { b"$" } else { b"" },
                    if i == 1 { self.name.as_bytes() } else { b"" },
                ];
                let mut length = 0;
                for part in parts {
                    buffer[length..length + part.len()].copy_from_slice(part);
                    length += part.len();
                }
                names[i] = ObjectName::DomainSpecific {
                    domain_id: self.domain.as_bytes(),
                    item_id: &buffer[..length],
                };
            }
        }
        Ok(names)
    }
}

pub(super) fn validate_history(
    profile: Option<CallerMmsLcbMetadata>,
    journal: &crate::journal::CallerJournalStore<'_, '_, '_>,
) -> Result<(), CallerMmsLcbServiceError> {
    if let Some(profile) = profile
        && (!profile.accepts(
            &[],
            if profile.includes_date {
                &[0; 6]
            } else {
                &[0; 4]
            },
        ) || (0..journal.len()).any(|i| {
            journal
                .entry_at(i)
                .is_none_or(|entry| !profile.accepts(entry.cursor.entry_id, entry.cursor.time))
        }))
    {
        return Err(CallerMmsLcbServiceError::Binding);
    }
    Ok(())
}
