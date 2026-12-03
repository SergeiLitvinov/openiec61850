//! Executor-neutral Future example using the explicitly selected standard timer adapter.
use openiec61850_mms::{
    IedClient,
    ied::{IedClientConfig, runtime::StdIedWake},
};
use openiec61850_platform::{NeverCancel, OperationContext, SystemMonotonicClock};
use std::{
    future::Future,
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
};
struct TaskWake(std::thread::Thread);
impl Wake for TaskWake {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}
fn block_on<F: Future>(future: F) -> F::Output {
    let waker = Waker::from(Arc::new(TaskWake(std::thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        match future.as_mut().poll(&mut context) {
            Poll::Ready(value) => return value,
            Poll::Pending => std::thread::park(),
        }
    }
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let address = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:8102".into());
    if address == "--help" {
        println!("Usage: ied_async [127.0.0.1:8102]");
        return Ok(());
    }
    let address: std::net::SocketAddr = address.parse()?;
    if !address.ip().is_loopback() {
        return Err("unsecured example requires loopback".into());
    }
    let clock = SystemMonotonicClock::new();
    let mut wake = StdIedWake::new(clock.clone())?;
    let context = OperationContext::new(30_000, &clock, &NeverCancel);
    block_on(async {
        let mut client = IedClient::connect_unsecured_async(
            address,
            IedClientConfig::default(),
            context,
            &mut wake,
        )
        .await?;
        let mut client = client.asynchronous(&mut wake);
        println!("{:?}", client.identify(context).await?);
        client.close(context).await
    })?;
    Ok(())
}
