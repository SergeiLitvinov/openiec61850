//! Explicit server input selection. IEC 61850-6 editions 1/2.0/2.1/2.2;
//! IEC 61850-8-1:2011+A1:2020 Ed.2.1. Verification: PROVISIONAL.
use super::Result;
use openiec61850_scl::{model::DocumentKind, version::SclEdition};
use std::{collections::BTreeMap, ffi::OsString, net::SocketAddr, path::PathBuf};

#[derive(Debug)]
pub enum ModelSource {
    BuiltIn,
    File {
        path: PathBuf,
        kind: DocumentKind,
        edition: SclEdition,
        ied: String,
        access_point: String,
    },
}

#[derive(Debug)]
pub struct ServerOptions {
    pub address: SocketAddr,
    pub source: ModelSource,
}

pub fn options() -> Result<Option<ServerOptions>> {
    let result = parse(std::env::args_os().skip(1))?;
    if result.is_none() {
        println!(
            "Usage: [127.0.0.1:port] [--scl PATH --kind icd|cid|scd|iid|sed --edition 1|2.0|2.1|2.2 --ied NAME --ap NAME]"
        );
        println!(
            "Default: loopback port 8102, built-in demo; external files limited to 8 MiB; server accepts port 0."
        );
    }
    Ok(result)
}

fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Option<ServerOptions>> {
    let mut args = args.into_iter().peekable();
    if args.peek().is_some_and(|arg| arg == "--help") {
        args.next();
        if args.next().is_some() {
            return Err("--help must be used alone".into());
        }
        return Ok(None);
    }
    let address: SocketAddr = if args
        .peek()
        .is_some_and(|arg| !arg.to_string_lossy().starts_with("--"))
    {
        args.next()
            .ok_or("missing address")?
            .into_string()
            .map_err(|_| "address must be UTF-8")?
            .parse()?
    } else {
        "127.0.0.1:8102".parse()?
    };
    if !address.ip().is_loopback() {
        return Err("this unsecured demo only accepts loopback addresses".into());
    }
    let mut fields = BTreeMap::new();
    while let Some(flag) = args.next() {
        let flag = flag.into_string().map_err(|_| "option must be UTF-8")?;
        if !matches!(
            flag.as_str(),
            "--scl" | "--kind" | "--edition" | "--ied" | "--ap"
        ) {
            return Err(format!("unknown server option: {flag}").into());
        }
        let value = args
            .next()
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if value.is_empty() || fields.insert(flag.clone(), value).is_some() {
            return Err(format!("empty or duplicate option: {flag}").into());
        }
    }
    let source = if fields.is_empty() {
        ModelSource::BuiltIn
    } else {
        let path = PathBuf::from(
            fields
                .remove("--scl")
                .ok_or("external selection requires --scl")?,
        );
        let kind = text(&mut fields, "--kind")?;
        let kind = DocumentKind::from_extension(&kind).ok_or("unsupported SCL document kind")?;
        let edition = match text(&mut fields, "--edition")?.as_str() {
            "1" => SclEdition::Edition1,
            "2.0" => SclEdition::Edition2_0,
            "2.1" => SclEdition::Edition2_1,
            "2.2" => SclEdition::Edition2_2,
            _ => return Err("unsupported SCL edition".into()),
        };
        let ied = text(&mut fields, "--ied")?;
        let access_point = text(&mut fields, "--ap")?;
        ModelSource::File {
            path,
            kind,
            edition,
            ied,
            access_point,
        }
    };
    Ok(Some(ServerOptions { address, source }))
}

fn text(fields: &mut BTreeMap<String, OsString>, key: &str) -> Result<String> {
    fields
        .remove(key)
        .ok_or_else(|| format!("external selection requires {key}"))?
        .into_string()
        .map_err(|_| format!("{key} must be UTF-8").into())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }
    const EXTERNAL: &[&str] = &[
        "--scl",
        "модель.icd",
        "--kind",
        "icd",
        "--edition",
        "2.0",
        "--ied",
        "DemoIED",
        "--ap",
        "AP1",
    ];
    #[test]
    fn defaults_and_help() {
        let options = parse(args(&[])).unwrap().unwrap();
        assert_eq!(options.address, "127.0.0.1:8102".parse().unwrap());
        assert!(matches!(options.source, ModelSource::BuiltIn));
        assert!(parse(args(&["--help"])).unwrap().is_none());
        assert!(parse(args(&["--help", "extra"])).is_err());
        assert!(parse(args(&["0.0.0.0:8102"])).is_err());
    }
    #[test]
    fn explicit_external_selection_preserves_path_and_edition() {
        let options = parse(args(EXTERNAL)).unwrap().unwrap();
        assert!(
            matches!(options.source, ModelSource::File {path, kind: DocumentKind::Icd, edition: SclEdition::Edition2_0, ied, access_point} if path == PathBuf::from("модель.icd") && ied == "DemoIED" && access_point == "AP1")
        );
    }
    #[test]
    fn incomplete_duplicate_and_unknown_options_are_errors() {
        for index in (0..EXTERNAL.len()).step_by(2) {
            let mut values = args(EXTERNAL);
            values.drain(index..index + 2);
            assert!(parse(values).is_err());
        }
        for extra in [
            &["--ied", "other"][..],
            &["--unknown", "value"],
            &["--ap"],
            &["--ap", ""],
        ] {
            let mut values = args(EXTERNAL);
            values.extend(args(extra));
            assert!(parse(values).is_err());
        }
        let mut values = args(EXTERNAL);
        values[5] = "latest".into();
        assert!(parse(values).is_err());
    }
}
