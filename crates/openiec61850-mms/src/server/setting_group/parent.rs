//! Composite SGCB views over exact original scalar bindings and their complete schemas.
use super::{
    CallerMmsSettingGroup, CallerSettingAttribute as A, CallerSettingGroupSeed,
    CallerSettingServiceAccess, CallerSettingServiceDispatch, CallerSettingServiceError as E,
    CallerSettingServiceLimits, CallerSettingServicePolicy, CallerSettingTarget,
};
use crate::{
    data::{BorrowedData, BorrowedDataValues},
    server::{BorrowedServerRequest, CallerMmsModel},
    variable_access::{
        AlternateAccessStep, BorrowedAlternateAccess, BorrowedVariableSpecification, ObjectName,
        type_description::{
            self, BorrowedType, BorrowedTypeComponent, BorrowedTypeComponents,
            BorrowedTypeDescription as T, BorrowedVariableAttributes, TypeLimits,
        },
    },
    writer,
};
pub(super) const ROLES: [A; 6] = [
    A::Number,
    A::Active,
    A::Edit,
    A::Confirm,
    A::LastActivation,
    A::Reservation,
];
impl A {
    /// Exact metadata component spelling; not an edition-dependent width or permission default.
    pub const fn name(self) -> &'static [u8] {
        match self {
            Self::Number => b"NumOfSG",
            Self::Active => b"ActSG",
            Self::Edit => b"EditSG",
            Self::Confirm => b"CnfEdit",
            Self::LastActivation => b"LActTm",
            Self::Reservation => b"ResvTms",
        }
    }
}
fn parts(name: ObjectName<'_>) -> (&[u8], u8, Option<&[u8]>) {
    match name {
        ObjectName::DomainSpecific { domain_id, item_id } => (item_id, 0, Some(domain_id)),
        ObjectName::VmdSpecific(item) => (item, 1, None),
        ObjectName::AssociationSpecific(item) => (item, 2, None),
    }
}
pub(super) fn parent(seed: CallerSettingGroupSeed<'_>) -> Option<ObjectName<'_>> {
    let number = seed.attribute(A::Number)?;
    let (item, scope, domain) = parts(number);
    let prefix = item.strip_suffix(A::Number.name())?.strip_suffix(b"$")?;
    let mut path = prefix.split(|b| *b == b'$');
    if path.next()?.is_empty()
        || path.next() != Some(b"SP".as_slice())
        || path.next()?.is_empty()
        || path.next().is_some()
    {
        return None;
    }
    for a in seed.attributes {
        let (item, s, d) = parts(a.name);
        if scope != s
            || domain != d
            || item
                .strip_suffix(a.role.name())
                .and_then(|n| n.strip_suffix(b"$"))
                != Some(prefix)
        {
            return None;
        }
    }
    let name = match number {
        ObjectName::DomainSpecific { domain_id, .. } => ObjectName::DomainSpecific {
            domain_id,
            item_id: prefix,
        },
        ObjectName::VmdSpecific(_) => ObjectName::VmdSpecific(prefix),
        ObjectName::AssociationSpecific(_) => ObjectName::AssociationSpecific(prefix),
    };
    (!seed
        .bindings
        .iter()
        .any(|b| b.committed == name || b.editable == name))
    .then_some(name)
}
pub(super) fn component(
    seed: CallerSettingGroupSeed<'_>,
    selection: BorrowedAlternateAccess<'_>,
) -> Result<A, E> {
    let step = match selection {
        BorrowedAlternateAccess::Selection(step) => step,
        BorrowedAlternateAccess::Path(path) if path.len() == 1 => {
            path.iter().next().ok_or(E::Target)?
        }
        _ => return Err(E::Target),
    };
    let AlternateAccessStep::Component(name) = step else {
        return Err(E::Target);
    };
    seed.attributes
        .iter()
        .find(|a| a.role.name() == name)
        .map(|a| a.role)
        .ok_or(E::Target)
}
impl CallerMmsSettingGroup<'_, '_, '_, '_> {
    pub(super) fn with_parent_schema<R>(
        &self,
        limits: TypeLimits,
        encode: impl FnOnce(BorrowedType<'_>) -> Result<R, E>,
    ) -> Result<R, E> {
        let seed = self.seed();
        let count = seed.attributes.len();
        let boolean = T::Boolean;
        let mut components = [BorrowedTypeComponent {
            name: None,
            description: BorrowedType::from_node(&boolean),
        }; 6];
        for (role, component) in ROLES.iter().zip(components.iter_mut()).take(count) {
            let attribute = seed
                .attributes
                .iter()
                .find(|a| a.role == *role)
                .ok_or(E::Target)?;
            *component = BorrowedTypeComponent {
                name: Some(role.name()),
                description: type_description::decode_type_borrowed(
                    attribute.encoded_type,
                    limits,
                )?,
            };
        }
        let node = T::Structure(BorrowedTypeComponents::from_slice(&components[..count]));
        encode(BorrowedType::from_node(&node))
    }
    pub(super) fn validate_parent(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        types: TypeLimits,
    ) -> Result<(), E> {
        let name = self.parent_name().ok_or(E::Target)?;
        if let Some(value) = model.get(name) {
            self.with_parent_schema(types, |schema| {
                if model.writable(name) != Some(false) || value.schema() != Some(schema) {
                    return Err(E::Binding(super::CallerSettingBindingError::Configuration));
                }
                Ok(())
            })?;
        }
        Ok(())
    }
    pub(super) fn encode_parent(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        now: u64,
        limits: &CallerSettingServiceLimits,
        output: &mut [u8],
    ) -> Result<usize, E> {
        let seed = self.seed();
        let count = seed.attributes.len();
        let mut values = [BorrowedData::Boolean(false); 6];
        for (role, value) in ROLES.iter().zip(values.iter_mut()).take(count) {
            *value = self.scalar(*role, now);
            model
                .get(seed.attribute(*role).ok_or(E::Target)?)
                .ok_or(E::Target)?
                .measure_value(*value)
                .map_err(|error| {
                    E::Model(crate::server::CallerMmsModelError::Value { index: 0, error })
                })?;
        }
        self.with_parent_schema(limits.types, |schema| {
            crate::server::model::encode_value_projection(
                BorrowedData::Structure(BorrowedDataValues::from_slice(&values[..count])),
                Some(schema),
                None,
                0,
                limits.read,
                output,
            )
            .map_err(E::Model)
        })
    }
    pub(super) fn authorize_member<P: CallerSettingServicePolicy + ?Sized>(
        &self,
        policy: &mut P,
        access: CallerSettingServiceAccess<'_>,
        target: CallerSettingTarget,
    ) -> Result<(), E> {
        let parent = matches!(
            target,
            CallerSettingTarget::Parent | CallerSettingTarget::ParentAttribute(_)
        );
        if parent && !policy.authorize_parent(access) {
            return Err(E::Denied);
        }
        if !policy.authorize_member(access) {
            return Err(E::Denied);
        }
        if parent {
            for role in ROLES.iter().take(self.seed().attributes.len()) {
                if matches!(target,CallerSettingTarget::ParentAttribute(selected) if selected!=*role)
                {
                    continue;
                }
                if !policy.authorize_member(CallerSettingServiceAccess {
                    variable: BorrowedVariableSpecification {
                        name: self.seed().attribute(*role).ok_or(E::Target)?,
                        alternate_access: None,
                    },
                    ..access
                }) {
                    return Err(E::Denied);
                }
            }
        }
        Ok(())
    }
    pub(super) fn metadata<P: CallerSettingServicePolicy, H>(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        request: BorrowedServerRequest<'_>,
        name: ObjectName<'_>,
        d: &mut CallerSettingServiceDispatch<'_, '_, P, H>,
        output: &mut [u8],
    ) -> Result<Option<usize>, E> {
        let target = super::service::target(self.seed(), name);
        if matches!(target, CallerSettingTarget::Unknown) {
            return Ok(None);
        }
        self.check_model(model, d.limits.types)
            .map_err(E::Binding)?;
        if matches!(target, CallerSettingTarget::Parent) {
            self.validate_parent(model, d.limits.types)?;
        }
        let limits = d.limits.services.services.types;
        writer::measured(|w| {
            type_description::encode_name_request(request.invoke_id, name, limits, w)
        })?;
        let encode = |w: &mut writer::Writer<'_>| {
            if matches!(target, CallerSettingTarget::Parent) {
                self.with_parent_schema(d.limits.types, |description| {
                    encode_attributes(request.invoke_id, description, limits, w)
                })
            } else {
                encode_attributes(
                    request.invoke_id,
                    model
                        .get(name)
                        .and_then(crate::server::CallerMmsValue::schema)
                        .ok_or(E::Target)?,
                    limits,
                    w,
                )
            }
        };
        let size = writer::measured(encode)?;
        super::service::required(output.len().min(d.limits.services.max_pdu_size), size)?;
        if !d.policy.authorize_metadata(d.context, name) {
            return Err(E::Denied);
        }
        if matches!(target, CallerSettingTarget::Parent) {
            for role in ROLES.iter().take(self.seed().attributes.len()) {
                if !d
                    .policy
                    .authorize_metadata(d.context, self.seed().attribute(*role).ok_or(E::Target)?)
                {
                    return Err(E::Denied);
                }
            }
        }
        writer::encode_into(output, encode).map(Some)
    }
}

fn encode_attributes(
    id: u32,
    description: BorrowedType<'_>,
    limits: TypeLimits,
    w: &mut writer::Writer<'_>,
) -> Result<(), E> {
    type_description::encode_attributes(
        id,
        BorrowedVariableAttributes {
            deletable: false,
            description,
        },
        limits,
        w,
    )
    .map_err(E::Wire)
}
