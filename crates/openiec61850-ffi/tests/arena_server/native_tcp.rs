//! Shared project-authored loopback adapter for native public-ABI peer profiles.
use super::*;
use std::{
    io::{Read, Write},
    net::TcpStream,
    process::Child,
};
pub(crate) struct Peer(pub(crate) Child);
impl Drop for Peer {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}
pub(crate) struct Io {
    pub(crate) socket: TcpStream,
    pub(crate) fragmented: bool,
    pub(crate) sends: usize,
    pub(crate) written: usize,
    pub(crate) eof: bool,
}
pub(crate) unsafe extern "C" fn receive(
    context: *mut c_void,
    output: *mut u8,
    size: usize,
) -> isize {
    let io = unsafe { &mut *context.cast::<Io>() };
    let size = if io.fragmented { size.min(3) } else { size };
    match io
        .socket
        .read(unsafe { core::slice::from_raw_parts_mut(output, size) })
    {
        Ok(0) => {
            io.eof = true;
            0
        }
        Ok(n) => isize::try_from(n).unwrap(),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => -1,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
            ) =>
        {
            io.eof = true;
            -2
        }
        Err(_) => -2,
    }
}
pub(crate) unsafe extern "C" fn transmit(
    context: *mut c_void,
    input: *const u8,
    size: usize,
) -> isize {
    let io = unsafe { &mut *context.cast::<Io>() };
    io.sends += 1;
    if io.fragmented && io.sends.is_multiple_of(5) {
        return -1;
    }
    let size = if io.fragmented { size.min(2) } else { size };
    match io
        .socket
        .write(unsafe { core::slice::from_raw_parts(input, size) })
    {
        Ok(n) => {
            io.written += n;
            isize::try_from(n).unwrap()
        }
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => -1,
        Err(_) => -2,
    }
}
pub(crate) fn associate(server: *mut c_void, length: usize, now: u64) {
    let aare = [
        0x61, 0x15, 0xa1, 7, 6, 5, 0x28, 0xca, 0x22, 2, 3, 0xa2, 3, 2, 1, 0, 0xa3, 5, 0xa1, 3, 2,
        1, 0,
    ];
    let results = [OpenIec61850ArenaServerContextResult {
        result: 0,
        has_provider_reason: 0,
        provider_reason: 0,
        transfer_syntax: span(&[0x51, 1]),
    }; 2];
    assert_eq!(
        no_alloc(|| unsafe {
            openiec61850_arena_server_associate(
                server,
                length,
                now,
                span(&aare),
                results.as_ptr(),
                2,
                span(&[]),
                span(&[]),
            )
        }),
        0
    );
}
