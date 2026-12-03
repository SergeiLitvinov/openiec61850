//! Explicit loopback application IED client. PROVISIONAL; this example does not run by default.
use openiec61850_mms::{
    IedClient,
    client::{
        discovery::DiscoveryLimits,
        rcb::{ReportOptions, TriggerOptions, UrcbReference},
    },
    data::Data,
    data_reference::DataReference,
    ied::{
        DataSelection, DataSetReference, IedClientConfig,
        blocking::BlockingIedClient,
        brcb::BrcbReference,
        control::{ControlChecks, ControlCommand, ControlModel, ControlOrigin},
        files::{DirectoryLimits, FileTransferLimits, RemoteFilePath},
        logs::LogQueryLimits,
        report_data::ReportClass,
        report_monitor::ReportMonitorConfig,
        reports::UrcbSubscriptionConfig,
    },
    journal::JournalCursor,
};
use openiec61850_platform::{NeverCancel, OperationContext, StdTcpStream, SystemMonotonicClock};
use std::{net::SocketAddr, path::Path};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn argument(args: &[String], index: usize) -> Result<&str> {
    args.get(index)
        .map(String::as_str)
        .ok_or_else(|| "missing argument; use --help".into())
}
fn reference(args: &[String], offset: usize) -> Result<DataReference> {
    Ok(DataReference::parse(
        argument(args, offset)?,
        argument(args, offset + 1)?.parse()?,
        256,
    )?)
}
fn hex(value: &str) -> Result<Vec<u8>> {
    if !value.len().is_multiple_of(2) || !value.is_ascii() {
        return Err("expected even-length hex".into());
    }
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).map_err(Into::into))
        .collect()
}
fn main() -> Result<()> {
    let mut args: Vec<_> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" {
        println!(
            "Usage: ied_application 127.0.0.1:8102 [--tpdu-exponent 7..11] [--mms-pdu BYTES] [--timeout-ms MS] COMMAND ARGS
identify | discover | read REF FC | write-bool REF FC true/false
dataset NAME REF FC (create, directory, read, delete)
files [REMOTE_DIRECTORY] | download REMOTE LOCAL [--sync-directory] | upload LOCAL REMOTE
rename SOURCE DESTINATION | delete REMOTE
log-after LOG TIME6_HEX ENTRY_ID_HEX
control REF true/false UTC8_HEX
urcb DOMAIN LN RCB DATASET MEMBERS | brcb DOMAIN LN RCB DATASET MEMBERS
Mutations occur only for the explicitly selected command. No automatic retries."
        );
        return Ok(());
    }
    let address: SocketAddr = argument(&args, 0)?.parse()?;
    if !address.ip().is_loopback() {
        return Err("unsecured example requires loopback".into());
    }
    let mut config = IedClientConfig::default();
    let mut timeout_ms = 30_000;
    while let Some(option) = args.get(1).filter(|arg| arg.starts_with("--")) {
        match option.as_str() {
            "--tpdu-exponent" => {
                let exponent = argument(&args, 2)?.parse::<u8>()?;
                if !(7..=11).contains(&exponent) {
                    return Err("TPDU exponent must be 7..11".into());
                }
                config.connection.tpdu_size_exponent = Some(exponent);
            }
            "--timeout-ms" => {
                timeout_ms = argument(&args, 2)?.parse()?;
                if timeout_ms == 0 {
                    return Err("timeout must be nonzero".into());
                }
            }
            "--mms-pdu" => config.stack.mms.max_pdu_size = argument(&args, 2)?.parse()?,
            _ => return Err("unknown connection option".into()),
        }
        args.drain(1..3);
    }
    let command = argument(&args, 1)?;
    let clock = SystemMonotonicClock::new();
    let context = OperationContext::new(timeout_ms, &clock, &NeverCancel);
    let mut client = IedClient::connect_unsecured_blocking(address, config, context)?;
    let result = run(&mut client.blocking(), command, &args[2..], context);
    if result.is_ok() {
        client.blocking().close(context)?;
    } else {
        client.disconnect();
    }
    result
}
#[allow(
    clippy::too_many_lines,
    reason = "explicit independent CLI command examples share one dispatch table"
)]
fn run(
    client: &mut BlockingIedClient<'_, StdTcpStream>,
    command: &str,
    args: &[String],
    context: OperationContext<'_>,
) -> Result<()> {
    match command {
        "identify" => println!("{:?}", client.identify(context)?),
        "discover" => {
            let model = client.discover(DiscoveryLimits::default(), context)?;
            for domain in model.domains() {
                println!(
                    "{}: {} variables",
                    String::from_utf8_lossy(domain.name()),
                    domain.variables().len()
                );
            }
        }
        "read" => println!("{:?}", client.read_value(&reference(args, 0)?, context)?),
        "write-bool" => client.write_value(
            &reference(args, 0)?,
            Data::Boolean(argument(args, 2)?.parse()?),
            context,
        )?,
        "dataset" => {
            let name = DataSetReference::parse(argument(args, 0)?)?;
            let members = [DataSelection::new(reference(args, 1)?)];
            client.create_data_set(&name, &members, context)?;
            let result = (|| -> Result<()> {
                println!("{:?}", client.data_set_directory(&name, context)?);
                println!("{:?}", client.read_data_set(&name, context)?);
                Ok(())
            })();
            let cleanup = client.delete_data_set(&name, context);
            result?;
            cleanup?;
        }
        "files" => {
            let path = args.first().map(|v| RemoteFilePath::parse(v)).transpose()?;
            println!(
                "{:?}",
                client.file_directory(path.as_ref(), DirectoryLimits::default(), context)?
            );
        }
        "download" => {
            use openiec61850_mms::caller_ied::files::StdFileDownloadDurability;
            let durability = match args.get(2..) {
                Some([]) => StdFileDownloadDurability::File,
                Some([flag]) if flag == "--sync-directory" => {
                    StdFileDownloadDurability::FileAndDirectory
                }
                _ => return Err("expected download REMOTE LOCAL [--sync-directory]".into()),
            };
            let result = client.download_atomic_with_durability(
                &RemoteFilePath::parse(argument(args, 0)?)?,
                Path::new(argument(args, 1)?),
                FileTransferLimits::default(),
                context,
                |done, size| println!("{done}/{size}"),
                durability,
            );
            if let Err(openiec61850_mms::ied::blocking::IedError::Io(error)) = &result {
                if durability == StdFileDownloadDurability::FileAndDirectory
                    && error.kind() == std::io::ErrorKind::Unsupported
                    && !cfg!(unix)
                {
                    return Err("directory synchronization unsupported on this platform".into());
                }
                if error.get_ref().is_some_and(|cause| {
                    cause.is::<openiec61850_mms::ied::files::DownloadDirectorySyncError>()
                }) {
                    return Err("download published; directory synchronization failed".into());
                }
            }
            result?;
        }
        "upload" => {
            client.upload_file(
                Path::new(argument(args, 0)?),
                &RemoteFilePath::parse("application-source")?,
                &RemoteFilePath::parse(argument(args, 1)?)?,
                FileTransferLimits::default(),
                context,
                |done, size| println!("{done}/{size}"),
            )?;
        }
        "rename" => client.rename_file(
            &RemoteFilePath::parse(argument(args, 0)?)?,
            &RemoteFilePath::parse(argument(args, 1)?)?,
            context,
        )?,
        "delete" => client.delete_file(&RemoteFilePath::parse(argument(args, 0)?)?, context)?,
        "log-after" => {
            let cursor = JournalCursor {
                time: hex(argument(args, 1)?)?,
                entry_id: hex(argument(args, 2)?)?,
            };
            println!(
                "{:?}",
                client.query_log_after_entry(
                    &DataSetReference::parse(argument(args, 0)?)?,
                    &cursor,
                    LogQueryLimits::default(),
                    context
                )?
            );
        }
        "control" => {
            client.on_report(openiec61850_mms::variable_access::information_report::InformationReportLimits::default(), |report| {
                println!("unrelated report: {} bytes", report.encoded_len());
            })?;
            let mut control = client.control(argument(args, 0)?, context)?;
            let timestamp: [u8; 8] = hex(argument(args, 2)?)?
                .try_into()
                .map_err(|_| "UTC timestamp must be eight bytes")?;
            let command = ControlCommand {
                value: Data::Boolean(argument(args, 1)?.parse()?),
                origin: ControlOrigin {
                    category: 3,
                    identifier: b"ied_application",
                },
                timestamp,
                operate_at: None,
                test: false,
                checks: ControlChecks::default(),
            };
            if matches!(
                control.model(),
                ControlModel::SboNormal | ControlModel::SboEnhanced
            ) {
                control.select(&command, context)?;
            }
            control.operate(&command, context)?;
            if matches!(
                control.model(),
                ControlModel::DirectEnhanced | ControlModel::SboEnhanced
            ) {
                println!("{:?}", control.wait_termination(context)?);
            }
        }
        "urcb" | "brcb" => {
            let buffered = command == "brcb";
            let report_id = format!("application-{}", argument(args, 2)?);
            let data_set = argument(args, 3)?.to_owned();
            let members: usize = argument(args, 4)?.parse()?;
            let class = if buffered {
                ReportClass::Buffered
            } else {
                ReportClass::Unbuffered
            };
            let monitor = client.monitor_reports(
                ReportMonitorConfig {
                    report_id: report_id.clone(),
                    data_set: data_set.clone(),
                    class,
                    members,
                    max_segments: 256,
                    max_bytes: 1024 * 1024,
                    max_recoveries: 3,
                },
                openiec61850_mms::variable_access::information_report::InformationReportLimits::default(),
            )?;
            let config = UrcbSubscriptionConfig {
                data_set,
                report_id,
                optional_fields: ReportOptions::default(),
                trigger_options: TriggerOptions::default(),
                buffer_time_ms: 0,
                integrity_period_ms: 1000,
            }
            .managed(buffered);
            if buffered {
                let reference =
                    BrcbReference::new(argument(args, 0)?, argument(args, 1)?, argument(args, 2)?)?;
                let mut subscription =
                    client.subscribe_brcb(&reference, config, Some(30), None, context)?;
                println!("{:?}", subscription.next_report(&monitor, context)?);
                subscription.unsubscribe(context)?;
            } else {
                let reference =
                    UrcbReference::new(argument(args, 0)?, argument(args, 1)?, argument(args, 2)?)?;
                let mut subscription = client.subscribe_urcb(&reference, config, context)?;
                println!("{:?}", subscription.next_report(&monitor, context)?);
                subscription.unsubscribe(context)?;
            }
        }
        _ => return Err("unknown command; use --help".into()),
    }
    Ok(())
}
