//! Named control fields; positions come exclusively from the actual root schema.
use super::{
    D, MulticastControlProfile, MulticastRevisionEncoding, MulticastSchemaExpectation, ObjectName,
    ObservedMulticastBinding, OwnedData, R, SchemaSnapshotLimits, Stage, String, TypeDescription,
    Vec, encode_type,
};

pub(super) fn validate(
    expected: &MulticastSchemaExpectation,
    limits: SchemaSnapshotLimits,
) -> Result<(), &'static str> {
    let supported_data_set = match expected.data_set.object_name() {
        ObjectName::DomainSpecific { domain_id, item_id } => {
            domain_id.len() + 1 + item_id.len() <= 129
        }
        _ => false,
    };
    if !limits.valid()
        || expected.identifier.is_empty()
        || expected.identifier.len() > 129
        || !expected
            .identifier
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b))
        || !supported_data_set
    {
        return Err("multicast schema expectation or limits");
    }
    Ok(())
}

pub(super) struct Fields {
    pub(super) schema: TypeDescription,
    pub(super) octets: usize,
    positions: [usize; 3],
    encoding: MulticastRevisionEncoding,
}
impl Fields {
    pub(super) fn new(
        schema: TypeDescription,
        profile: MulticastControlProfile,
        limits: SchemaSnapshotLimits,
        stage: Stage,
    ) -> Result<Self, D> {
        let fail = || {
            D::new(
                stage,
                R::Unsupported,
                "unsupported multicast control schema",
            )
        };
        let TypeDescription::Structure(fields) = &schema else {
            return Err(fail());
        };
        let identity = match profile {
            MulticastControlProfile::Goose => b"GoID".as_slice(),
            MulticastControlProfile::MulticastSampledValues
            | MulticastControlProfile::MulticastSampledValuesSignedRevision => b"MsvID".as_slice(),
        };
        let encoding = if profile == MulticastControlProfile::MulticastSampledValuesSignedRevision {
            MulticastRevisionEncoding::Signed32Bits
        } else {
            MulticastRevisionEncoding::Unsigned32
        };
        let mut positions = [0; 3];
        for (index, name) in [identity, b"DatSet", b"ConfRev"].into_iter().enumerate() {
            let mut matches = fields
                .iter()
                .enumerate()
                .filter(|(_, field)| field.name.as_deref() == Some(name));
            let (position, field) = matches.next().ok_or_else(fail)?;
            if matches.next().is_some() {
                return Err(fail().names(name, name));
            }
            let valid = if index == 2 {
                field.description
                    == match encoding {
                        MulticastRevisionEncoding::Unsigned32 => TypeDescription::Unsigned(32),
                        MulticastRevisionEncoding::Signed32Bits => TypeDescription::Integer(32),
                    }
            } else {
                matches!(field.description, TypeDescription::VisibleString(size) if size != 0 && size.unsigned_abs() <= 256)
            };
            if !valid {
                return Err(fail().names(name, &[]));
            }
            positions[index] = position;
        }
        let mut encoded = Vec::new();
        encode_type(&schema, limits.types, &mut encoded)
            .map_err(|_| D::new(stage, R::Quota, "multicast control schema limits"))?;
        if encoded.len() >= limits.max_schema_octets {
            return Err(D::new(stage, R::Quota, "multicast aggregate schema bytes"));
        }
        Ok(Self {
            schema,
            octets: encoded.len(),
            positions,
            encoding,
        })
    }
    pub(super) fn observe(
        &self,
        value: &OwnedData,
        expected: &MulticastSchemaExpectation,
        stage: Stage,
    ) -> Result<ObservedMulticastBinding, D> {
        let fail = || {
            D::new(
                stage,
                R::SchemaMismatch,
                "multicast control value shape/type",
            )
        };
        let (OwnedData::Structure(values), TypeDescription::Structure(fields)) =
            (value, &self.schema)
        else {
            return Err(fail());
        };
        if values.len() != fields.len() {
            return Err(fail().counts(fields.len(), values.len()));
        }
        let text = |position: usize| -> Result<String, D> {
            let (OwnedData::VisibleString(bytes), TypeDescription::VisibleString(size)) =
                (&values[position], &fields[position].description)
            else {
                return Err(fail());
            };
            let bound = size.unsigned_abs() as usize;
            if bytes.is_empty()
                || bytes.len() > 129
                || !bytes.iter().all(|b| (0x20..=0x7e).contains(b))
                || (*size > 0 && bytes.len() != bound)
                || (*size < 0 && bytes.len() > bound)
            {
                return Err(fail());
            }
            String::from_utf8(bytes.clone()).map_err(|_| fail())
        };
        let identifier = text(self.positions[0])?;
        let data_set = text(self.positions[1])?;
        let (revision, wire_revision) = match (self.encoding, &values[self.positions[2]]) {
            (MulticastRevisionEncoding::Unsigned32, OwnedData::Unsigned(value)) => {
                let revision = u32::try_from(*value).map_err(|_| fail())?;
                (revision, i64::from(revision))
            }
            (MulticastRevisionEncoding::Signed32Bits, OwnedData::Integer(value)) => {
                let value = i32::try_from(*value).map_err(|_| fail())?;
                (u32::from_be_bytes(value.to_be_bytes()), i64::from(value))
            }
            _ => return Err(fail()),
        };
        let ObjectName::DomainSpecific { domain_id, item_id } = expected.data_set.object_name()
        else {
            return Err(fail());
        };
        let expected_data_set = [domain_id, b"/", item_id].concat();
        if data_set.as_bytes() != expected_data_set {
            return Err(D::new(
                stage,
                R::DataSetMismatch,
                "multicast DatSet differs from expectation",
            )
            .identity_names(&expected_data_set, data_set.as_bytes()));
        }
        if identifier != expected.identifier {
            return Err(D::new(
                stage,
                R::ControlIdentityMismatch,
                "multicast identifier differs from expectation",
            )
            .identity_names(expected.identifier.as_bytes(), identifier.as_bytes()));
        }
        if revision != expected.configuration_revision {
            let mut diagnostic = D::new(
                stage,
                R::RevisionMismatch,
                "multicast ConfRev differs from expectation",
            );
            diagnostic.detail.expected_revision = Some(expected.configuration_revision);
            diagnostic.detail.observed_revision = Some(revision);
            return Err(diagnostic);
        }
        Ok(ObservedMulticastBinding {
            identifier,
            data_set,
            revision,
            encoding: self.encoding,
            wire_revision,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ied::DataSetReference;
    use crate::variable_access::type_description::TypeComponent;

    fn schema(revision: TypeDescription) -> TypeDescription {
        TypeDescription::Structure(alloc::vec![
            TypeComponent {
                name: Some(b"MsvID".to_vec()),
                description: TypeDescription::VisibleString(-129)
            },
            TypeComponent {
                name: Some(b"DatSet".to_vec()),
                description: TypeDescription::VisibleString(-129)
            },
            TypeComponent {
                name: Some(b"ConfRev".to_vec()),
                description: revision
            },
        ])
    }
    fn expected(revision: u32) -> MulticastSchemaExpectation {
        MulticastSchemaExpectation {
            data_set: DataSetReference::parse("LD/LLN0.set").unwrap(),
            identifier: "publisher".into(),
            configuration_revision: revision,
        }
    }
    fn value(revision: OwnedData) -> OwnedData {
        OwnedData::Structure(alloc::vec![
            OwnedData::VisibleString(b"publisher".to_vec()),
            OwnedData::VisibleString(b"LD/LLN0$set".to_vec()),
            revision
        ])
    }
    #[test]
    fn explicit_revision_profiles_preserve_full_width_and_actual_wire_evidence() {
        for profile in [
            MulticastControlProfile::MulticastSampledValues,
            MulticastControlProfile::MulticastSampledValuesSignedRevision,
        ] {
            let signed = profile == MulticastControlProfile::MulticastSampledValuesSignedRevision;
            let fields = Fields::new(
                schema(if signed {
                    TypeDescription::Integer(32)
                } else {
                    TypeDescription::Unsigned(32)
                }),
                profile,
                SchemaSnapshotLimits::default(),
                Stage::ControlTypeBefore,
            )
            .unwrap();
            for revision in [0, 1, 0x7fff_ffff, 0x8000_0000, 0x8000_0001, u32::MAX] {
                let wire = if signed {
                    i64::from(i32::from_be_bytes(revision.to_be_bytes()))
                } else {
                    i64::from(revision)
                };
                let data = value(if signed {
                    OwnedData::Integer(wire)
                } else {
                    OwnedData::Unsigned(u64::from(revision))
                });
                let observed = fields
                    .observe(&data, &expected(revision), Stage::ControlValuesBefore)
                    .unwrap();
                assert_eq!(observed.configuration_revision(), revision);
                assert_eq!(observed.wire_revision(), wire);
                assert_eq!(
                    observed.revision_encoding(),
                    if signed {
                        MulticastRevisionEncoding::Signed32Bits
                    } else {
                        MulticastRevisionEncoding::Unsigned32
                    }
                );
                let refusal = fields
                    .observe(
                        &data,
                        &expected(revision.wrapping_add(1)),
                        Stage::ControlValuesAfter,
                    )
                    .unwrap_err();
                assert_eq!(refusal.reason, R::RevisionMismatch);
                assert_eq!(refusal.detail.observed_revision, Some(revision));
            }
        }
    }
    #[test]
    fn unexpected_signed_schema_data_kind_and_out_of_range_values_are_not_coerced() {
        let unsigned = MulticastControlProfile::MulticastSampledValues;
        let signed = MulticastControlProfile::MulticastSampledValuesSignedRevision;
        for (profile, revision_type) in [
            (unsigned, TypeDescription::Integer(32)),
            (signed, TypeDescription::Unsigned(32)),
            (signed, TypeDescription::Integer(16)),
        ] {
            assert!(
                Fields::new(
                    schema(revision_type),
                    profile,
                    SchemaSnapshotLimits::default(),
                    Stage::ControlTypeBefore
                )
                .is_err()
            );
        }
        let signed_fields = Fields::new(
            schema(TypeDescription::Integer(32)),
            signed,
            SchemaSnapshotLimits::default(),
            Stage::ControlTypeBefore,
        )
        .unwrap();
        for data in [
            OwnedData::Integer(i64::from(i32::MIN) - 1),
            OwnedData::Integer(i64::from(i32::MAX) + 1),
            OwnedData::Unsigned(1),
        ] {
            assert_eq!(
                signed_fields
                    .observe(&value(data), &expected(1), Stage::ControlValuesBefore)
                    .unwrap_err()
                    .reason,
                R::SchemaMismatch
            );
        }
        let unsigned_fields = Fields::new(
            schema(TypeDescription::Unsigned(32)),
            unsigned,
            SchemaSnapshotLimits::default(),
            Stage::ControlTypeBefore,
        )
        .unwrap();
        for data in [
            OwnedData::Unsigned(u64::from(u32::MAX) + 1),
            OwnedData::Integer(1),
        ] {
            assert_eq!(
                unsigned_fields
                    .observe(&value(data), &expected(1), Stage::ControlValuesBefore)
                    .unwrap_err()
                    .reason,
                R::SchemaMismatch
            );
        }
    }
}
