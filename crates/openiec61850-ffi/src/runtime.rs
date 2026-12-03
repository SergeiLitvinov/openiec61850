//! Bare-metal C staticlib panic handoff. No message formatting, OS call or allocation.
unsafe extern "C" {
    /// Supplied by the C application: reset, watchdog or terminal fault policy; never return.
    fn openiec61850_panic_abort() -> !;
}
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    // SAFETY: c-runtime requires the final application to provide this non-returning hook.
    unsafe { openiec61850_panic_abort() }
}
