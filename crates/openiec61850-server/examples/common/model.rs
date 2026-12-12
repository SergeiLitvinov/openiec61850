//! Bounded model loading: IEC 61850-6:2004 Ed.1, :2009 Ed.2.0,
//! :2009+A1:2018 Ed.2.1, :2009+A1:2018+A2:2024 Ed.2.2 (explicit selection);
//! IEC 61850-8-1:2011+A1:2020 Ed.2.1. Verification: PROVISIONAL.
use super::Result;
use super::server_options::ModelSource;
use openiec61850_scl::{
    instance_model,
    model::DocumentKind,
    runtime::RuntimeLimits,
    type_model::TypeModelLimits,
    version::{CompatibilityPolicy, SclEdition},
};
use openiec61850_server::{
    fixed_model::{FixedMmsModel, FixedModelLimits},
    scl_model::{SclServerSelection, fixed_model_from_instances},
};
use std::{fs::File, io::Read};

const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;

fn bounded_read(reader: impl Read, maximum: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(
            u64::try_from(maximum)?
                .checked_add(1)
                .ok_or("invalid file bound")?,
        )
        .read_to_end(&mut bytes)?;
    if bytes.len() > maximum {
        return Err("SCL file exceeds the 8 MiB example limit".into());
    }
    Ok(bytes)
}

pub fn load(source: &ModelSource) -> Result<FixedMmsModel> {
    let (bytes, kind, edition, ied, access_point) = match source {
        ModelSource::BuiltIn => (
            include_bytes!("../fixtures/demo.icd").to_vec(),
            DocumentKind::Icd,
            SclEdition::Edition2_0,
            "DemoIED",
            "AP1",
        ),
        ModelSource::File {
            path,
            kind,
            edition,
            ied,
            access_point,
        } => {
            let file = File::open(path)?;
            let metadata = file.metadata()?;
            if !metadata.is_file() || metadata.len() > u64::try_from(MAX_FILE_BYTES)? {
                return Err("expected a regular SCL file of at most 8 MiB".into());
            }
            (
                bounded_read(file, MAX_FILE_BYTES)?,
                *kind,
                *edition,
                ied.as_str(),
                access_point.as_str(),
            )
        }
    };
    materialize(&bytes, kind, edition, ied, access_point)
}

fn materialize(
    bytes: &[u8],
    kind: DocumentKind,
    edition: SclEdition,
    ied: &str,
    access_point: &str,
) -> Result<FixedMmsModel> {
    let instances = instance_model::generate(
        bytes,
        kind,
        CompatibilityPolicy::Exact(edition),
        RuntimeLimits::default(),
        TypeModelLimits::default(),
        instance_model::InstanceLimits::default(),
    )?;
    let model = fixed_model_from_instances(
        &instances,
        SclServerSelection {
            ied_name: ied,
            access_point_name: access_point,
        },
        b"open-libiec61850",
        b"scl-loopback-demo",
        env!("CARGO_PKG_VERSION").as_bytes(),
        FixedModelLimits::default(),
    )?;
    Ok(model)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn read_bound_is_enforced_even_without_metadata() {
        assert_eq!(bounded_read(&b"abc"[..], 3).unwrap(), b"abc");
        assert!(bounded_read(&b"abcd"[..], 3).is_err());
    }
    #[test]
    fn selection_and_edition_are_not_guessed() {
        let fixture = include_bytes!("../fixtures/demo.icd");
        assert!(load(&ModelSource::BuiltIn).is_ok());
        assert!(
            materialize(
                fixture,
                DocumentKind::Icd,
                SclEdition::Edition2_1,
                "DemoIED",
                "AP1"
            )
            .is_err()
        );
        assert!(
            materialize(
                fixture,
                DocumentKind::Icd,
                SclEdition::Edition2_0,
                "unknown",
                "AP1"
            )
            .is_err()
        );
        assert!(
            materialize(
                fixture,
                DocumentKind::Icd,
                SclEdition::Edition2_0,
                "DemoIED",
                "unknown"
            )
            .is_err()
        );
    }
}
