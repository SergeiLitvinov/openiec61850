//! Verify shared clock continuity and failure across independent client processes.
#![cfg(feature = "std")]
use openiec61850_platform::{
    ClockReading, ContinuityClock, MonotonicClock, NeverCancel, OperationContext, OperationStop,
    SystemMonotonicClock,
};
use std::{
    env,
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
};

#[test]
fn clock_loss_retires_the_context() {
    let first = ClockReading {
        domain: [1; 16],
        milliseconds: 30,
    };
    for bad in [
        None,
        Some(ClockReading {
            domain: [2; 16],
            ..first
        }),
        Some(ClockReading {
            milliseconds: 29,
            ..first
        }),
    ] {
        let mut readings = [Some(first), bad, Some(first)].into_iter();
        let clock = ContinuityClock::connect(|| readings.next().flatten(), Some(first)).unwrap();
        assert_eq!(clock.try_now_ms(), None);
        assert_eq!(clock.reading(), None);
        assert_eq!(
            OperationContext::new(u64::MAX, &clock, &NeverCancel).remaining_ms(),
            Err(OperationStop::DeadlineElapsed)
        );
        assert!(ContinuityClock::connect(|| bad, Some(first)).is_none());
    }
}

#[test]
fn replacing_client_process_preserves_the_supervisors_clock() {
    const DOMAIN: [u8; 16] = [7; 16];
    if let Ok(mode) = env::var("OPENIEC_CLOCK_WORKER") {
        // The parent owns the clock for both clients. Inherited pipes identify the
        // trusted provider; each sample is taken after this client's request.
        let mut lines = std::io::stdin().lock().lines();
        let sample = || {
            println!("CLOCK_SAMPLE");
            std::io::stdout().flush().unwrap();
            let line = lines.next()?.ok()?;
            let (domain, millis) = line.split_once(' ')?;
            Some(ClockReading {
                domain: [domain.parse().ok()?; 16],
                milliseconds: millis.parse().ok()?,
            })
        };
        let saved = env::var("OPENIEC_CLOCK_FLOOR").ok().map(|s| ClockReading {
            domain: DOMAIN,
            milliseconds: s.parse().unwrap(),
        });
        if mode == "provider_restart" {
            assert!(ContinuityClock::connect(sample, saved).is_none());
            return;
        }
        let clock = ContinuityClock::connect(sample, saved).unwrap();
        let observed = clock.reading().unwrap().milliseconds;
        if mode == "save" {
            println!("CLOCK_SAVED {observed}");
        } else {
            let deadline = env::var("OPENIEC_CLOCK_DEADLINE").unwrap().parse().unwrap();
            let context = OperationContext::new(deadline, &clock, &NeverCancel);
            if mode == "expire" {
                assert_eq!(context.remaining_ms(), Err(OperationStop::DeadlineElapsed));
            } else {
                let remaining = context.remaining_ms().unwrap();
                assert!(remaining <= deadline - observed);
                assert!(observed > saved.unwrap().milliseconds);
            }
        }
        return;
    }
    let supervisor = SystemMonotonicClock::new();
    let run = |mode: &str, floor: Option<u64>, deadline: u64, domain: u8| {
        let mut command = Command::new(env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "replacing_client_process_preserves_the_supervisors_clock",
                "--nocapture",
            ])
            .env("OPENIEC_CLOCK_WORKER", mode)
            .env("OPENIEC_CLOCK_DEADLINE", deadline.to_string())
            .env_remove("OPENIEC_CLOCK_FLOOR")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        if let Some(floor) = floor {
            command.env("OPENIEC_CLOCK_FLOOR", floor.to_string());
        }
        let mut child = command.spawn().unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut saved = None;
        for line in BufReader::new(child.stdout.take().unwrap()).lines() {
            let line = line.unwrap();
            if line.ends_with("CLOCK_SAMPLE") {
                writeln!(input, "{domain} {}", supervisor.now_ms()).unwrap();
                input.flush().unwrap();
            } else if let Some((_, value)) = line.split_once("CLOCK_SAVED ") {
                saved = Some(value.parse::<u64>().unwrap());
            }
        }
        assert!(child.wait().unwrap().success());
        saved
    };
    let floor = run("save", None, 0, 7).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    run("resume", Some(floor), floor + 60_000, 7);
    run("expire", Some(floor), floor + 1, 7);
    run("provider_restart", Some(floor), floor + 60_000, 8);
}
