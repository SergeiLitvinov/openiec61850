/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#ifndef OPENIEC61850_DRIVER_H
#define OPENIEC61850_DRIVER_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

/* Connected reliable byte stream, not Ethernet datagrams.
 * Callbacks must return promptly. A nested poll of the same driver returns
 * OPENIEC_DRIVER_STATE without I/O. Other same-driver reentry is unsupported.
 * Do not retain buffers or write beyond capacity. read: >0 count, 0 EOF, -1 would-block, <-1 fatal.
 * write: >0 accepted count, 0/-1 would-block, <-1 fatal.
 * shutdown: 0 complete, 1 pending, other fatal (must drain buffered TLS records).
 * All storage and the backend remain owned by the application. No allocation,
 * threads, socket APIs or implicit close/destroy. Serialize calls, including ISR
 * access. Use a monotonic 64-bit millisecond clock (extend hardware wraparound).
 */
typedef struct {
    void *context;
    ptrdiff_t (*read)(void *, uint8_t *, size_t);
    ptrdiff_t (*write)(void *, const uint8_t *, size_t);
    int32_t (*shutdown)(void *);
    uint64_t (*now_ms)(void *);
    int32_t (*cancelled)(void *); /* optional: nonzero requests permanent stop */
} OpenIec61850DriverIo;

typedef enum {
    OPENIEC_DRIVER_IDLE = 0,
    OPENIEC_DRIVER_PROGRESS = 1,
    OPENIEC_DRIVER_CLOSED = 2,
    OPENIEC_DRIVER_ARGUMENT = -1,
    OPENIEC_DRIVER_CANCELLED = -2,
    OPENIEC_DRIVER_DEADLINE = -3,
    OPENIEC_DRIVER_IO = -4,
    OPENIEC_DRIVER_CONTRACT = -5,
    OPENIEC_DRIVER_STATE = -6,
    OPENIEC_DRIVER_CAPACITY = -7,
    OPENIEC_DRIVER_CLOCK = -8
} OpenIec61850DriverResult;

/* Caller-owned, naturally aligned storage. Fields are private to the driver;
 * do not mutate/copy a live instance. Windows/Linux GNU x64 layout is recorded in the SDK ABI baseline.
 * rx/tx/state must be disjoint, writable and alive until use ends.
 */
typedef struct {
    OpenIec61850DriverIo io;
    uint8_t *rx;
    uint8_t *tx;
    size_t rx_capacity, tx_capacity;
    size_t rx_begin, rx_end, tx_begin, tx_end;
    uint64_t deadline_ms, last_now_ms;
    int32_t terminal;
    uint32_t flags, initialized;
} OpenIec61850Driver;

/* Pure recovery metadata. Unsent bytes are not proof of remote non-execution.
 * No callbacks, clock refresh, allocation or implicit replay. */
typedef struct {
    uint64_t deadline_ms, last_now_ms;
    size_t received_bytes, pending_bytes;
    int32_t terminal;
    uint32_t receive_eof, closing, transmit_closed, have_clock;
} OpenIec61850DriverStatus;

/* Output must be disjoint from state and both buffers. Invalid arguments leave
 * output intact. terminal is IDLE while active, CLOSED after orderly completion,
 * or the original permanent stop reason. */
OpenIec61850DriverResult openiec61850_driver_status(
    const OpenIec61850Driver *d, OpenIec61850DriverStatus *out);

/* Each buffer is nonempty and <= PTRDIFF_MAX. Invalid arguments leave d intact.
 * deadline is absolute in io.now_ms's clock domain, never extended by progress.
 * Reinitialization is allowed only after the application closes the old backend.
 */
OpenIec61850DriverResult openiec61850_driver_init(
    OpenIec61850Driver *d, const OpenIec61850DriverIo *io,
    uint8_t *rx, size_t rx_capacity, uint8_t *tx, size_t tx_capacity,
    uint64_t deadline_ms);

/* All-or-nothing copy. Input must not overlap state or either buffer.
 * Capacity refusal does not discard already queued bytes. */
OpenIec61850DriverResult openiec61850_driver_queue(
    OpenIec61850Driver *d, const uint8_t *data, size_t length);

/* At most one backend write, one shutdown and one read per call.
 * Checkpoints bracket each callback. Accepted bytes are committed even if a
 * following checkpoint fails; errors/stops are terminal, preventing replay.
 * Full RX applies backpressure; call consume before polling to receive more.
 * CLOSED is permanent too: subsequent calls do not run any callbacks.
 */
OpenIec61850DriverResult openiec61850_driver_poll(OpenIec61850Driver *d);

/* Borrowed receive bytes, valid until next mutating driver call. NULL for invalid
 * state; empty valid buffers may return non-NULL. length must be aligned,
 * writable and disjoint from state and both buffers. Overlap leaves it intact. */
const uint8_t *openiec61850_driver_received(
    const OpenIec61850Driver *d, size_t *length);
OpenIec61850DriverResult openiec61850_driver_consume(
    OpenIec61850Driver *d, size_t length);
size_t openiec61850_driver_pending(const OpenIec61850Driver *d);
int32_t openiec61850_driver_eof(const OpenIec61850Driver *d);
/* Stops new queueing; poll drains accepted TX then completes half-close. */
OpenIec61850DriverResult openiec61850_driver_close(OpenIec61850Driver *d);

/* Optional bridge: signatures match OpenIec61850Transport in openiec61850.h.
 * Set its context=d and these callbacks; destroy is a borrowed-context no-op.
 * Keep d/buffers/backend alive through client destruction, then close backend.
 * Bridge calls poll itself. A write after close is refused without polling.
 * Full C IED APIs still use std/heap; the separate
 * start_transport/begin/poll_event API supports caller-driven operations.
 * The bridge does not make the full IED stack bare-metal ready.
 */
ptrdiff_t openiec61850_driver_transport_read(void *, uint8_t *, size_t);
ptrdiff_t openiec61850_driver_transport_write(void *, const uint8_t *, size_t);
int32_t openiec61850_driver_transport_shutdown(void *);
void openiec61850_driver_transport_destroy(void *);

#ifdef __cplusplus
}
#endif
#endif
