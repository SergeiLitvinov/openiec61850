//! Bounded MMS domain or named-variable browsing without writes.
//! ISO 9506-1/-2:2003 Ed.2; IEC 61850-8-1:2011+A1:2020 Ed.2.1; PROVISIONAL.
mod common;
use common::{Result, TIMEOUT_MS};
use openiec61850_mms::{
    client::{MmsClientEvent, MmsClientState, ServiceResult, StdMmsClient},
    connection::ClientConnectOptions,
    runner::NameListPage,
    services::NameListLimits,
};
use openiec61850_platform::{MonotonicClock, SystemMonotonicClock};
use std::{collections::HashSet, net::SocketAddr};

const MAX_PAGES: usize = 64;
const MAX_NAMES: usize = 4096;

fn options(args: impl IntoIterator<Item = String>) -> Result<Option<(SocketAddr, Option<String>)>> {
    let mut args = args.into_iter();
    let address = args.next().ok_or("expected ADDRESS [DOMAIN]; use --help")?;
    if address == "--help" {
        if args.next().is_some() {
            return Err("--help must be used alone".into());
        }
        return Ok(None);
    }
    let address: SocketAddr = address.parse()?;
    if !address.ip().is_loopback() || address.port() == 0 {
        return Err("expected loopback address with nonzero port".into());
    }
    let domain = args.next();
    if args.next().is_some() {
        return Err("expected ADDRESS [DOMAIN] only".into());
    }
    if let Some(value) = &domain
        && (value.is_empty()
            || value.len() > 256
            || !value.bytes().all(|byte| (0x20..=0x7e).contains(&byte)))
    {
        return Err("domain must contain 1..=256 printable ASCII bytes".into());
    }
    Ok(Some((address, domain)))
}

fn collect_pages(
    mut fetch: impl FnMut(Option<&[u8]>) -> Result<NameListPage>,
) -> Result<Vec<Vec<u8>>> {
    let mut names = Vec::new();
    let mut marker: Option<Vec<u8>> = None;
    let mut seen = HashSet::new();
    for _ in 0..MAX_PAGES {
        let page = fetch(marker.as_deref())?;
        if page.identifiers.len() > MAX_NAMES - names.len() {
            return Err("directory exceeds 4096 names".into());
        }
        names.extend(page.identifiers);
        let Some(next) = page.continue_after else {
            return Ok(names);
        };
        if !seen.insert(next.clone()) {
            return Err("server repeated a pagination marker".into());
        }
        marker = Some(next);
    }
    Err("directory exceeds 64 pages".into())
}

fn client_event(client: &mut StdMmsClient, clock: &SystemMonotonicClock) -> Result<MmsClientEvent> {
    loop {
        match client.poll(common::context(clock), clock.now_ms())? {
            MmsClientEvent::Progress => {}
            MmsClientEvent::WouldBlock => common::idle(),
            event => return Ok(event),
        }
    }
}

fn main() -> Result<()> {
    let Some((address, domain)) = options(std::env::args().skip(1))? else {
        println!("Usage: mms_browse ADDRESS [DOMAIN] (loopback; no writes)");
        println!("Without DOMAIN: list domains. With DOMAIN: list full MMS variable names.");
        return Ok(());
    };
    let clock = SystemMonotonicClock::new();
    let mut client = StdMmsClient::connect(
        address,
        common::context(&clock),
        common::initiator()?,
        ClientConnectOptions::default(),
    )?;
    if !matches!(
        client_event(&mut client, &clock)?,
        MmsClientEvent::Associated
    ) {
        return Err("association was not accepted".into());
    }
    let limits = NameListLimits {
        max_identifiers: 256,
        max_identifier_length: 256,
    };
    let names = collect_pages(|marker| {
        if let Some(domain) = &domain {
            client.variable_names(domain.as_bytes(), marker, limits, TIMEOUT_MS)?;
        } else {
            client.logical_devices(marker, limits, TIMEOUT_MS)?;
        }
        match client_event(&mut client, &clock)? {
            MmsClientEvent::Service {
                result: ServiceResult::VariableNames(page),
                ..
            } if domain.is_some() => Ok(page),
            MmsClientEvent::Service {
                result: ServiceResult::LogicalDevices(page),
                ..
            } if domain.is_none() => Ok(page),
            other => Err(format!("unexpected directory outcome: {other:?}").into()),
        }
    });
    // Correlated service failures and whole-scan limits leave Ready, allowing normal release.
    if client.state() == MmsClientState::Ready {
        client.close(TIMEOUT_MS)?;
        if !matches!(client_event(&mut client, &clock)?, MmsClientEvent::Closed) {
            return Err("expected normal ACSE release and EOF".into());
        }
        if let Err(error) = &names {
            return Err(format!("{error} (association released)").into());
        }
    }
    let names = names?;

    for name in &names {
        println!(
            "{} {}",
            if domain.is_some() {
                "VARIABLE"
            } else {
                "DOMAIN"
            },
            String::from_utf8_lossy(name)
        );
    }
    println!(
        "BROWSE COMPLETE: {} names, no writes, release, TCP EOF",
        names.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preserves_full_names_and_passes_opaque_markers() {
        let mut page = 0;
        let names = collect_pages(|marker| {
            page += 1;
            if page == 1 {
                assert_eq!(marker, None);
                Ok(NameListPage {
                    identifiers: vec![b"LN$CF$x".to_vec()],
                    continue_after: Some(b"LN$CF$x".to_vec()),
                })
            } else {
                assert_eq!(marker, Some(b"LN$CF$x".as_slice()));
                Ok(NameListPage {
                    identifiers: vec![b"plain".to_vec()],
                    continue_after: None,
                })
            }
        })
        .unwrap();
        assert_eq!(names, [b"LN$CF$x".to_vec(), b"plain".to_vec()]);
    }
    #[test]
    fn rejects_cycles_and_total_limits() {
        assert!(
            collect_pages(|_| Ok(NameListPage {
                identifiers: vec![b"a".to_vec()],
                continue_after: Some(b"a".to_vec())
            }))
            .is_err()
        );
        assert!(
            collect_pages(|_| Ok(NameListPage {
                identifiers: vec![vec![]; MAX_NAMES + 1],
                continue_after: None
            }))
            .is_err()
        );
        let mut count: usize = 0;
        assert!(
            collect_pages(|_| {
                count += 1;
                Ok(NameListPage {
                    identifiers: vec![count.to_string().into_bytes()],
                    continue_after: Some(count.to_string().into_bytes()),
                })
            })
            .is_err()
        );
        assert_eq!(count, MAX_PAGES);
        assert!(
            collect_pages(|_| Ok(NameListPage {
                identifiers: vec![],
                continue_after: None
            }))
            .unwrap()
            .is_empty()
        );
    }
    #[test]
    fn validates_command_line_before_connecting() {
        for values in [
            &[][..],
            &["127.0.0.1:0"],
            &["0.0.0.0:8102"],
            &["127.0.0.1:8102", ""],
            &["127.0.0.1:8102", "bad\n"],
            &["127.0.0.1:8102", "LD0", "extra"],
        ] {
            assert!(options(values.iter().map(|value| (*value).to_owned())).is_err());
        }
        assert!(options(["--help".to_owned()]).unwrap().is_none());
        assert_eq!(
            options(["127.0.0.1:8102".to_owned(), "LD0".to_owned()])
                .unwrap()
                .unwrap()
                .1
                .as_deref(),
            Some("LD0")
        );
    }
}
