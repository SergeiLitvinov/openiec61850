// SPDX-License-Identifier: MIT OR Apache-2.0
//! Test-only allocator instrumentation and failure injection; never a production dependency.
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    time::Instant,
};
thread_local! {
    static COUNTS: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
    static ALLOCATIONS_LEFT: Cell<Option<usize>> = const { Cell::new(None) };
}
/// System allocator with opt-in thread-local allocation/reallocation accounting.
pub struct CountingAllocator;
fn count(bytes: usize) {
    let _ = COUNTS.try_with(|c| {
        if let Some((n, b)) = c.get() {
            c.set(Some((n.saturating_add(1), b.saturating_add(bytes))));
        }
    });
}
// SAFETY: successful operations forward unchanged pointers/layouts to System.
// TLS uses const Cell initializers; counting and refusal do not allocate or unwind.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if refuse() {
            return std::ptr::null_mut();
        }
        count(layout.size());
        // SAFETY: caller's GlobalAlloc layout contract is forwarded unchanged.
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if refuse() {
            return std::ptr::null_mut();
        }
        count(layout.size());
        // SAFETY: caller's GlobalAlloc layout contract is forwarded unchanged.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        // SAFETY: caller's matching System pointer/layout contract is forwarded unchanged.
        unsafe {
            System.dealloc(p, layout);
        }
    }
    unsafe fn realloc(&self, p: *mut u8, layout: Layout, n: usize) -> *mut u8 {
        if refuse() {
            return std::ptr::null_mut();
        }
        count(n);
        // SAFETY: caller's matching pointer/layout/nonzero size contract is unchanged.
        unsafe { System.realloc(p, layout, n) }
    }
}

fn refuse() -> bool {
    ALLOCATIONS_LEFT
        .try_with(|remaining| match remaining.get() {
            Some(0) => true,
            Some(count) => {
                remaining.set(Some(count - 1));
                false
            }
            None => false,
        })
        .unwrap_or(false)
}

/// Refuse allocations on the current thread after `allowed` requests.
/// Install `CountingAllocator` as the global allocator. The closure must use
/// fallible allocation APIs and must not panic while refusal is enabled.
pub fn fail_after<T>(allowed: usize, f: impl FnOnce() -> T) -> T {
    struct ResetRefusal;
    impl Drop for ResetRefusal {
        fn drop(&mut self) {
            ALLOCATIONS_LEFT.with(|remaining| remaining.set(None));
        }
    }
    ALLOCATIONS_LEFT.with(|remaining| {
        assert!(remaining.get().is_none(), "nested allocation refusal");
        remaining.set(Some(allowed));
    });
    let _reset = ResetRefusal;
    f()
}
struct Reset;
impl Drop for Reset {
    fn drop(&mut self) {
        COUNTS.with(|c| c.set(None));
    }
}
/// Measure one synchronous turn. Returns value, nanoseconds, allocation/reallocation calls
/// and cumulative requested bytes (not peak/live bytes). Deallocation is not counted.
/// Panics restore disabled counting. Nested measurements are rejected. Install
/// CountingAllocator as the executable's global allocator before using this helper.
pub fn measure<T>(f: impl FnOnce() -> T) -> (T, u128, usize, usize) {
    COUNTS.with(|c| {
        assert!(c.get().is_none(), "nested allocation profile");
        c.set(Some((0, 0)));
    });
    let reset = Reset;
    let start = Instant::now();
    let result = f();
    let elapsed = start.elapsed().as_nanos();
    let (calls, bytes) = COUNTS.with(|c| c.replace(None).unwrap());
    drop(reset);
    (result, elapsed, calls, bytes)
}
