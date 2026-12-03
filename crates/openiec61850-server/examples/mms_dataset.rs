//! Explicit loopback data-set Define/attributes/Read/Delete/release demonstration.
//! ISO 9506-1/-2:2003 Ed.2; IEC 61850-8-1:2011+A1:2020 Ed.2.1; PROVISIONAL.
mod common;

use common::{Result, TIMEOUT_MS};
use openiec61850_mms::connection::StdMmsConnection;
use openiec61850_mms::runner::{MmsEvent, ReadResult};
use openiec61850_mms::variable_access::{
    AlternateAccess, DeleteNamedVariableListRequest, DeleteNamedVariableListResponse,
    NamedVariableListWithAccess, ObjectName, ReadRequest, VariableAccess, VariableAccessLimits,
    VariableSpecification, encode_define_named_variable_list_request_with_access,
};
use openiec61850_platform::{MonotonicClock, SystemMonotonicClock, TcpError};
use std::net::SocketAddr;

const MAX_MEMBERS: usize = 64;

#[derive(Debug, PartialEq, Eq)]
struct Member {
    domain: String,
    item: String,
    index: Option<u32>,
}

#[derive(Debug)]
enum Scope {
    Association,
    Domain(String),
    Vmd,
}

#[derive(Debug)]
struct Target {
    address: SocketAddr,
    list: String,
    scope: Scope,
    members: Vec<Member>,
}
impl Target {
    fn name(&self) -> ObjectName<'_> {
        match &self.scope {
            Scope::Association => ObjectName::AssociationSpecific(self.list.as_bytes()),
            Scope::Domain(domain) => ObjectName::DomainSpecific {
                domain_id: domain.as_bytes(),
                item_id: self.list.as_bytes(),
            },
            Scope::Vmd => ObjectName::VmdSpecific(self.list.as_bytes()),
        }
    }
    fn definition(&self) -> NamedVariableListWithAccess<'_> {
        NamedVariableListWithAccess {
            name: self.name(),
            variables: self
                .members
                .iter()
                .map(|member| VariableSpecification {
                    name: ObjectName::DomainSpecific {
                        domain_id: member.domain.as_bytes(),
                        item_id: member.item.as_bytes(),
                    },
                    alternate_access: member.index.map(AlternateAccess::Index),
                })
                .collect(),
        }
    }
}

fn parse(args: impl IntoIterator<Item = String>) -> Result<Option<Target>> {
    let mut args = args.into_iter().peekable();
    let address = args
        .next()
        .ok_or("expected ADDRESS DATA_SET DOMAIN ITEM [INDEX]; use --help")?;
    if address == "--help" {
        if args.next().is_some() {
            return Err("--help must be used alone".into());
        }
        return Ok(None);
    }
    let address: SocketAddr = address.parse()?;
    if !address.ip().is_loopback() || address.port() == 0 {
        return Err("this unsecured example requires a loopback address and nonzero port".into());
    }
    let mut target = Target {
        address,
        list: args.next().ok_or("missing data-set name")?,
        scope: Scope::Association,
        members: Vec::new(),
    };
    // Scope is a single optional prefix, never inferred from the list/member name.
    if args.peek().is_some_and(|value| value == "--scope") {
        args.next();
        target.scope = match args.next().as_deref() {
            Some("association") => Scope::Association,
            Some("vmd") => Scope::Vmd,
            Some("domain") => {
                let domain = args.next().ok_or("missing data-set scope domain")?;
                if domain.is_empty() || domain.starts_with("--") {
                    return Err("expected nonempty data-set scope domain".into());
                }
                Scope::Domain(domain)
            }
            _ => return Err("expected --scope association|vmd|domain DOMAIN".into()),
        };
    }
    if args
        .peek()
        .is_some_and(|value| value.starts_with("--") && value != "--member")
    {
        return Err("unexpected option before members".into());
    }
    // Keep the legacy form; repeated members must all use explicit markers.
    let repeated = args.peek().is_some_and(|value| value == "--member");
    loop {
        if target.members.len() == MAX_MEMBERS {
            return Err("at most 64 members are allowed".into());
        }
        if repeated && args.next().as_deref() != Some("--member") {
            return Err("expected --member DOMAIN ITEM [INDEX]".into());
        }
        let domain = args.next().ok_or("missing MMS domain")?;
        let item = args.next().ok_or("missing MMS item")?;
        if domain.is_empty()
            || item.is_empty()
            || domain.starts_with("--")
            || item.starts_with("--")
        {
            return Err("member requires nonempty DOMAIN and ITEM without an option prefix".into());
        }
        let index = if args.peek().is_some_and(|value| value != "--member") {
            let value = args.next().expect("peeked index");
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err("INDEX must be a decimal u32".into());
            }
            Some(value.parse::<u32>()?)
        } else {
            None
        };
        let member = Member {
            domain,
            item,
            index,
        };
        if target.members.contains(&member) {
            return Err("duplicate data-set member and selection".into());
        }
        target.members.push(member);
        if args.peek().is_none() {
            break;
        }
        if !repeated {
            return Err("use --member for every member of a multi-member set".into());
        }
    }
    if target.list.is_empty() {
        return Err("data-set name must be nonempty".into());
    }
    // Validate the complete definition before any connection or peer mutation.
    encode_define_named_variable_list_request_with_access(
        1,
        &target.definition(),
        &mut Vec::new(),
    )?;
    Ok(Some(target))
}

fn inspect(
    connection: &mut StdMmsConnection,
    clock: &SystemMonotonicClock,
    target: &Target,
) -> Result<Vec<ReadResult>> {
    connection
        .runner_mut()
        .queue_data_set_attributes::<TcpError>(2, TIMEOUT_MS, target.name())?;
    let data = common::response(connection, clock)?;
    let attributes = connection
        .runner_mut()
        .accept_data_set_attributes::<TcpError>(&data, clock.now_ms())?;
    if !attributes.deletable || attributes.variables != target.definition().variables {
        return Err("data-set attributes differ from the created definition".into());
    }
    println!("ATTRIBUTES VERIFIED: members and AlternateAccess preserved");
    connection.runner_mut().queue_read::<TcpError>(
        3,
        TIMEOUT_MS,
        &ReadRequest {
            specification_with_result: false,
            variables: VariableAccess::VariableListName(target.name()),
        },
        VariableAccessLimits::default(),
    )?;
    let data = common::response(connection, clock)?;
    let results = connection.runner_mut().accept_read_response::<TcpError>(
        &data,
        clock.now_ms(),
        VariableAccessLimits::default(),
    )?;
    if results.len() != target.members.len() {
        return Err("named-list Read result count differs from member count".into());
    }
    Ok(results)
}

fn delete(
    connection: &mut StdMmsConnection,
    clock: &SystemMonotonicClock,
    target: &Target,
) -> Result<()> {
    connection.runner_mut().queue_delete_data_sets::<TcpError>(
        4,
        TIMEOUT_MS,
        &DeleteNamedVariableListRequest {
            names: vec![target.name()],
            ..DeleteNamedVariableListRequest::default()
        },
    )?;
    let data = common::response(connection, clock)?;
    let counts = connection
        .runner_mut()
        .accept_delete_data_sets::<TcpError>(&data, clock.now_ms())?;
    if counts
        != (DeleteNamedVariableListResponse {
            number_matched: 1,
            number_deleted: 1,
        })
    {
        return Err(format!("unexpected Delete counters: {counts:?}").into());
    }
    println!("DELETED {}", target.list);
    Ok(())
}

fn release(connection: &mut StdMmsConnection, clock: &SystemMonotonicClock) -> Result<()> {
    connection.runner_mut().begin_release::<TcpError>(None)?;
    if !matches!(common::event(connection, clock)?, MmsEvent::Released) {
        return Err("expected normal ACSE release".into());
    }
    common::finish(connection, clock)
}

fn main() -> Result<()> {
    let Some(target) = parse(std::env::args().skip(1))? else {
        println!("Usage: mms_dataset ADDRESS DATA_SET DOMAIN ITEM [INDEX]");
        println!("Creates a set, verifies attributes, reads, deletes and releases.");
        println!(
            "   or: mms_dataset ADDRESS DATA_SET --member DOMAIN ITEM [INDEX] [--member DOMAIN ITEM [INDEX]]... (max 64)"
        );
        println!("After DATA_SET: [--scope association|vmd|domain DOMAIN] (default association).");
        println!("Loopback only; INDEX is zero-based. No process-value Write requests are sent.");
        return Ok(());
    };
    let clock = SystemMonotonicClock::new();
    let mut runner = common::initiator()?;
    runner.begin::<TcpError>(None, None, Some(8))?;
    let mut connection =
        StdMmsConnection::connect(target.address, common::context(&clock), runner)?;
    if !matches!(
        common::event(&mut connection, &clock)?,
        MmsEvent::Associated(_)
    ) {
        return Err("association was not accepted".into());
    }
    connection.runner_mut().queue_define_data_set::<TcpError>(
        1,
        TIMEOUT_MS,
        &target.definition(),
    )?;
    let data = common::response(&mut connection, &clock)?;
    connection
        .runner_mut()
        .accept_define_data_set::<TcpError>(&data, clock.now_ms())?;
    println!("DEFINED {}", target.list);

    let inspected = inspect(&mut connection, &clock, &target);
    // Only delete after a successful Define acknowledgement; never delete on an
    // uncertain/failed creation. Attempt both cleanup steps without replaying mutations.
    let deleted = delete(&mut connection, &clock, &target);
    let released = release(&mut connection, &clock);
    let mut errors = Vec::new();
    match inspected {
        Ok(results) => {
            for (position, result) in results.into_iter().enumerate() {
                match result {
                    ReadResult::Success(value) => {
                        println!("READ {} member {} = {value:?}", target.list, position + 1);
                    }
                    ReadResult::Failure(code) => errors.push(format!(
                        "member {}: MMS Read access error {code}",
                        position + 1
                    )),
                }
            }
        }
        Err(error) => errors.push(format!("inspect: {error}")),
    }
    if let Err(error) = deleted {
        errors.push(format!("delete: {error}"));
    }
    if let Err(error) = released {
        errors.push(format!("release: {error}"));
    }
    if !errors.is_empty() {
        return Err(errors.join("; ").into());
    }
    println!("DATA SET COMPLETE: Define, attributes, Read, Delete, ACSE release, TCP EOF");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn validates_scalar_index_and_full_u32_before_connecting() {
        for index in [None, Some("0"), Some("4294967295")] {
            let mut input = args(&["127.0.0.1:8102", "temporary", "LD0", "LLN0$MX$values"]);
            if let Some(index) = index {
                input.push(index.into());
            }
            let target = parse(input).unwrap().unwrap();
            let mut wire = Vec::new();
            encode_define_named_variable_list_request_with_access(
                1,
                &target.definition(),
                &mut wire,
            )
            .unwrap();
            assert_eq!(openiec61850_mms::variable_access::decode_define_named_variable_list_request_with_access(&wire).unwrap().1, target.definition());
        }
        assert!(parse(args(&["--help"])).unwrap().is_none());
    }

    #[test]
    fn rejects_bad_addresses_names_counts_and_indices() {
        for input in [
            vec![],
            args(&["--help", "extra"]),
            args(&["0.0.0.0:8102", "set", "LD0", "x"]),
            args(&["127.0.0.1:0", "set", "LD0", "x"]),
            args(&["127.0.0.1:8102", "", "LD0", "x"]),
            args(&["127.0.0.1:8102", "set", "", "x"]),
            args(&["127.0.0.1:8102", "set", "LD0", ""]),
            args(&["127.0.0.1:8102", "set", "LD0", "x", "-1"]),
            args(&["127.0.0.1:8102", "set", "LD0", "x", "+1"]),
            args(&["127.0.0.1:8102", "set", "LD0", "x", "4294967296"]),
            args(&["127.0.0.1:8102", "set", "LD0", "x", "0", "extra"]),
            args(&["127.0.0.1:8102", "bad\nname", "LD0", "x"]),
            vec![
                "127.0.0.1:8102".into(),
                "x".repeat(257),
                "LD0".into(),
                "x".into(),
            ],
        ] {
            assert!(parse(input).is_err());
        }
    }
    #[test]
    fn repeated_members_preserve_order_and_distinct_selections() {
        let target = parse(args(&[
            "127.0.0.1:8102",
            "set",
            "--member",
            "LD0",
            "values",
            "1",
            "--member",
            "LD0",
            "values",
            "--member",
            "LD1",
            "other",
            "0",
        ]))
        .unwrap()
        .unwrap();
        let definition = target.definition();
        assert_eq!(definition.variables.len(), 3);
        assert_eq!(
            definition.variables[0].alternate_access,
            Some(AlternateAccess::Index(1))
        );
        assert_eq!(definition.variables[1].alternate_access, None);
        assert_eq!(
            definition.variables[2].name,
            ObjectName::DomainSpecific {
                domain_id: b"LD1",
                item_id: b"other"
            }
        );
        let mut wire = Vec::new();
        encode_define_named_variable_list_request_with_access(1, &definition, &mut wire).unwrap();
        assert_eq!(openiec61850_mms::variable_access::decode_define_named_variable_list_request_with_access(&wire).unwrap().1, definition);
    }

    #[test]
    fn repeated_members_reject_duplicates_incomplete_and_mixed_forms() {
        for tail in [
            vec!["--member"],
            vec!["--member", "LD0"],
            vec!["--member", "LD0", "--member", "LD0", "x"],
            vec!["--member", "LD0", "x", "--member"],
            vec!["--member", "LD0", "x", "--member", "LD0", "x"],
            vec!["--member", "LD0", "x", "01", "--member", "LD0", "x", "1"],
            vec!["LD0", "x", "--member", "LD0", "y"],
            vec!["--member", "LD0", "x", "0", "LD0", "y"],
            vec!["--member", "LD0", "x", "--member", "LD0", "bad\nname"],
        ] {
            let mut input = args(&["127.0.0.1:8102", "set"]);
            input.extend(args(&tail));
            assert!(parse(input).is_err(), "accepted {tail:?}");
        }
    }

    #[test]
    fn member_limit_is_checked_before_connecting() {
        let mut input = args(&["127.0.0.1:8102", "set"]);
        for index in 0..MAX_MEMBERS {
            input.extend(args(&["--member", "LD0", "values"]));
            input.push(index.to_string());
        }
        assert_eq!(
            parse(input.clone()).unwrap().unwrap().members.len(),
            MAX_MEMBERS
        );
        input.extend(args(&["--member", "LD0", "extra"]));
        assert!(parse(input).is_err());
    }
    #[test]
    fn scope_names_round_trip_with_positional_and_repeated_members() {
        for (scope_args, expected) in [
            (vec![], ObjectName::AssociationSpecific(b"set")),
            (
                vec!["--scope", "association"],
                ObjectName::AssociationSpecific(b"set"),
            ),
            (vec!["--scope", "vmd"], ObjectName::VmdSpecific(b"set")),
            (
                vec!["--scope", "domain", "ListDomain"],
                ObjectName::DomainSpecific {
                    domain_id: b"ListDomain",
                    item_id: b"set",
                },
            ),
        ] {
            for marked in [false, true] {
                let mut input = args(&["127.0.0.1:8102", "set"]);
                input.extend(args(&scope_args));
                if marked {
                    input.push("--member".into());
                }
                input.extend(args(&["MemberDomain", "values", "1"]));
                let target = parse(input).unwrap().unwrap();
                assert_eq!(target.name(), expected);
                let definition = target.definition();
                assert_eq!(
                    definition.variables[0].name,
                    ObjectName::DomainSpecific {
                        domain_id: b"MemberDomain",
                        item_id: b"values",
                    }
                );
                let mut wire = Vec::new();
                encode_define_named_variable_list_request_with_access(1, &definition, &mut wire)
                    .unwrap();
                assert_eq!(openiec61850_mms::variable_access::decode_define_named_variable_list_request_with_access(&wire).unwrap().1, definition);
            }
        }
    }

    #[test]
    fn malformed_scope_options_fail_before_connecting() {
        for tail in [
            vec!["--scope"],
            vec!["--scope", "unknown", "LD0", "x"],
            vec!["--scope", "domain"],
            vec!["--scope", "domain", "", "LD0", "x"],
            vec!["--scope", "domain", "bad\nname", "LD0", "x"],
            vec!["--scope", "domain", "--member", "LD0", "x"],
            vec!["--scope", "vmd", "--scope", "association", "LD0", "x"],
            vec!["--scope", "association", "--unknown", "x"],
            vec!["LD0", "x", "--scope", "vmd"],
            vec!["--member", "LD0", "x", "--member", "--scope", "vmd"],
        ] {
            let mut input = args(&["127.0.0.1:8102", "set"]);
            input.extend(args(&tail));
            assert!(parse(input).is_err(), "accepted {tail:?}");
        }
        let mut input = args(&["127.0.0.1:8102", "set", "--scope", "domain"]);
        input.push("x".repeat(257));
        input.extend(args(&["LD0", "x"]));
        assert!(parse(input).is_err());
    }
}
