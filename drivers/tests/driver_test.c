/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#include "openiec61850_driver.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    OpenIec61850Driver *nested_poll;
    uint64_t now, advance;
    int32_t cancel, shutdown_pending;
    size_t reads, writes, shutdowns, sent_length, received, clocks, cancellations;
    ptrdiff_t read_mode, write_limit;
    uint8_t sent[64];
} Backend;
static void check_nested_poll(Backend *b)
{
    if (b->nested_poll != NULL)
        assert(openiec61850_driver_poll(b->nested_poll) == OPENIEC_DRIVER_STATE);
}
static ptrdiff_t receive(void *context, uint8_t *buffer, size_t capacity)
{
    Backend *b = context;
    size_t count;
    check_nested_poll(b);
    ++b->reads;
    b->now += b->advance;
    if (b->read_mode <= 0)
        return b->read_mode;
    if (b->read_mode == 99)
        return (ptrdiff_t)capacity + 1;
    count = (size_t)b->read_mode;
    if (count > capacity)
        count = capacity;
    memset(buffer, (int)('a' + b->received), count);
    b->received += count;
    return (ptrdiff_t)count;
}
static ptrdiff_t transmit(void *context, const uint8_t *data, size_t length)
{
    Backend *b = context;
    size_t count;
    check_nested_poll(b);
    ++b->writes;
    b->now += b->advance;
    if (b->write_limit <= 0)
        return b->write_limit;
    if (b->write_limit == 99)
        return (ptrdiff_t)length + 1;
    count = (size_t)b->write_limit;
    if (count > length)
        count = length;
    assert(count <= sizeof(b->sent) - b->sent_length);
    memcpy(b->sent + b->sent_length, data, count);
    b->sent_length += count;
    return (ptrdiff_t)count;
}
static int32_t shutdown_write(void *context)
{
    Backend *b = context;
    check_nested_poll(b);
    ++b->shutdowns;
    b->now += b->advance;
    return b->shutdown_pending;
}
static uint64_t now_ms(void *context)
{
    Backend *b = context;
    check_nested_poll(b);
    ++b->clocks;
    return b->now;
}
static int32_t cancelled(void *context)
{
    Backend *b = context;
    check_nested_poll(b);
    ++b->cancellations;
    return b->cancel;
}
static void initialize(OpenIec61850Driver *d, Backend *b, uint8_t *rx, uint8_t *tx)
{
    const OpenIec61850DriverIo io = {
        b, receive, transmit, shutdown_write, now_ms, cancelled
    };
    memset(b, 0, sizeof(*b));
    b->read_mode = -1;
    b->write_limit = 2;
    assert(openiec61850_driver_init(d, &io, rx, 4, tx, 4, 100) == OPENIEC_DRIVER_IDLE);
}
static void partial_and_backpressure(void)
{
    OpenIec61850Driver d;
    Backend b;
    uint8_t rx[4], tx[4];
    const uint8_t bytes[] = {1, 2, 3, 4, 5, 6};
    initialize(&d, &b, rx, tx);
    assert(openiec61850_driver_queue(&d, bytes, 4) == OPENIEC_DRIVER_PROGRESS);
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_PROGRESS);
    assert(openiec61850_driver_pending(&d) == 2);
    assert(openiec61850_driver_queue(&d, bytes, 3) == OPENIEC_DRIVER_CAPACITY);
    assert(openiec61850_driver_queue(&d, bytes + 4, 2) == OPENIEC_DRIVER_PROGRESS);
    b.write_limit = -1;
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_IDLE);
    b.write_limit = 2;
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_PROGRESS);
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_PROGRESS);
    assert(b.sent_length == 6 && memcmp(b.sent, bytes, 6) == 0);
    assert(openiec61850_driver_pending(&d) == 0);
}
static void receive_pressure_and_half_close(void)
{
    OpenIec61850Driver d;
    Backend b;
    uint8_t rx[4], tx[4];
    size_t length, reads;
    const uint8_t *data;
    initialize(&d, &b, rx, tx);
    b.read_mode = 4;
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_PROGRESS);
    reads = b.reads;
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_IDLE && reads == b.reads);
    assert(openiec61850_driver_consume(&d, 5) == OPENIEC_DRIVER_ARGUMENT);
    assert(openiec61850_driver_consume(&d, 2) == OPENIEC_DRIVER_IDLE);
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_PROGRESS);
    data = openiec61850_driver_received(&d, &length);
    assert(length == 4 && memcmp(data, "aaee", 4) == 0);
    assert(openiec61850_driver_consume(&d, 4) == OPENIEC_DRIVER_IDLE);
    b.read_mode = 0;
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_PROGRESS);
    assert(openiec61850_driver_eof(&d) == 1);
    assert(openiec61850_driver_queue(&d, (const uint8_t *)"abc", 3) == OPENIEC_DRIVER_PROGRESS);
    assert(openiec61850_driver_close(&d) == OPENIEC_DRIVER_IDLE);
    assert(openiec61850_driver_queue(&d, (const uint8_t *)"z", 1) == OPENIEC_DRIVER_STATE);
    const size_t clocks = b.clocks, writes = b.writes, reads_before = b.reads;
    const size_t cancellations = b.cancellations;
    assert(openiec61850_driver_transport_write(&d, (const uint8_t *)"z", 1) == -2);
    assert(openiec61850_driver_pending(&d) == 3);
    assert(b.clocks == clocks && b.writes == writes && b.shutdowns == 0);
    assert(b.reads == reads_before && b.cancellations == cancellations);
    b.shutdown_pending = 1;
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_PROGRESS && b.shutdowns == 0);
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_PROGRESS && b.shutdowns == 1);
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_IDLE && b.shutdowns == 2);
    b.shutdown_pending = 0;
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_CLOSED);
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_CLOSED && b.shutdowns == 3);
    assert(memcmp(b.sent, "abc", 3) == 0);
}
static void stops_and_failures(void)
{
    OpenIec61850Driver d;
    Backend b;
    uint8_t rx[4], tx[4];
    size_t length;
    initialize(&d, &b, rx, tx);
    b.cancel = 1;
    b.now = 100;
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_CANCELLED);
    b.cancel = 0; b.now = 0;
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_CANCELLED && b.reads == 0);
    initialize(&d, &b, rx, tx);
    b.now = 100;
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_DEADLINE && b.reads == 0);
    initialize(&d, &b, rx, tx);
    assert(openiec61850_driver_queue(&d, (const uint8_t *)"abcd", 4) == OPENIEC_DRIVER_PROGRESS);
    b.advance = 100;
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_DEADLINE);
    assert(openiec61850_driver_pending(&d) == 2 && b.sent_length == 2 && b.reads == 0);
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_DEADLINE && b.writes == 1);
    initialize(&d, &b, rx, tx);
    b.advance = 100; b.read_mode = 2;
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_DEADLINE);
    assert(openiec61850_driver_received(&d, &length) != NULL && length == 2);
    initialize(&d, &b, rx, tx);
    b.now = 10;
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_IDLE);
    b.now = 9;
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_CLOCK && b.reads == 1);
    initialize(&d, &b, rx, tx);
    b.read_mode = 99;
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_CONTRACT);
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_CONTRACT && b.reads == 1);
    initialize(&d, &b, rx, tx);
    b.write_limit = 99;
    assert(openiec61850_driver_queue(&d, (const uint8_t *)"ab", 2) == OPENIEC_DRIVER_PROGRESS);
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_CONTRACT && b.reads == 0);
    initialize(&d, &b, rx, tx);
    b.read_mode = -2;
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_IO);
    initialize(&d, &b, rx, tx);
    b.shutdown_pending = -1;
    assert(openiec61850_driver_close(&d) == OPENIEC_DRIVER_IDLE);
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_IO);
}
static void arguments_and_bridge(void)
{
    OpenIec61850Driver d, before;
    Backend b;
    uint8_t rx[4], tx[4], out[8];
    OpenIec61850DriverIo io;
    initialize(&d, &b, rx, tx);
    before = d;
    io = d.io;
    assert(openiec61850_driver_init(&d, &io, rx, 4, rx, 4, 100) == OPENIEC_DRIVER_ARGUMENT);
    assert(memcmp(&d, &before, sizeof(d)) == 0);
    assert(openiec61850_driver_init(&d, &io, (uint8_t *)&d, 4, tx, 4, 100) == OPENIEC_DRIVER_ARGUMENT);
    assert(openiec61850_driver_init(&d, &io, rx, 0, tx, 4, 100) == OPENIEC_DRIVER_ARGUMENT);
    io.read = NULL;
    assert(openiec61850_driver_init(&d, &io, rx, 4, tx, 4, 100) == OPENIEC_DRIVER_ARGUMENT);
    assert(openiec61850_driver_queue(&d, tx, 1) == OPENIEC_DRIVER_ARGUMENT);
    assert(openiec61850_driver_transport_write(&d, tx, 1) == -2 && b.reads == 0);
    assert(openiec61850_driver_transport_read(&d, rx, 4) == -2 && b.reads == 0);
    assert(openiec61850_driver_transport_write(&d, (const uint8_t *)"abcdef", 6) == 4);
    assert(openiec61850_driver_transport_read(&d, out, 8) == -1);
    b.read_mode = 2;
    assert(openiec61850_driver_transport_read(&d, out, 8) == 2);
    assert(memcmp(out, "aa", 2) == 0 && memcmp(b.sent, "abcd", 4) == 0);
    b.read_mode = 0;
    assert(openiec61850_driver_transport_read(&d, out, 8) == 0);
    assert(openiec61850_driver_transport_shutdown(&d) == 0);
    openiec61850_driver_transport_destroy(&d);
    assert(b.shutdowns == 1); /* destroy does not own/close backend */
    d.rx_end = 5;
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_ARGUMENT);
}
static void recovery_and_permanent_close(void)
{
    OpenIec61850Driver d, saved;
    OpenIec61850DriverStatus status, before;
    Backend b;
    uint8_t rx[4], tx[4];
    size_t clocks, cancellations, reads, writes, shutdowns;
    initialize(&d, &b, rx, tx);
    memset(&status, 0xa5, sizeof(status));
    before = status;
    assert(openiec61850_driver_status(NULL, &status) == OPENIEC_DRIVER_ARGUMENT);
    assert(memcmp(&status, &before, sizeof(status)) == 0);
    saved = d;
    assert(openiec61850_driver_status(&d, NULL) == OPENIEC_DRIVER_ARGUMENT);
    assert(openiec61850_driver_status(&d, (OpenIec61850DriverStatus *)&d) == OPENIEC_DRIVER_ARGUMENT);
    assert(openiec61850_driver_status(&d, (OpenIec61850DriverStatus *)rx) == OPENIEC_DRIVER_ARGUMENT);
    assert(memcmp(&saved, &d, sizeof(d)) == 0);
    assert(openiec61850_driver_status(&d, &status) == OPENIEC_DRIVER_IDLE);
    assert(status.deadline_ms == 100 && status.have_clock == 0 && status.terminal == 0);
    assert(b.clocks == 0 && b.cancellations == 0 && b.reads == 0);
    assert(openiec61850_driver_queue(&d, (const uint8_t *)"abcd", 4) == OPENIEC_DRIVER_PROGRESS);
    b.advance = 100;
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_DEADLINE);
    clocks = b.clocks; cancellations = b.cancellations;
    assert(openiec61850_driver_status(&d, &status) == OPENIEC_DRIVER_IDLE);
    assert(status.terminal == OPENIEC_DRIVER_DEADLINE && status.pending_bytes == 2);
    assert(status.have_clock == 1 && status.last_now_ms == 100 && status.received_bytes == 0);
    assert(b.clocks == clocks && b.cancellations == cancellations && b.writes == 1);
    initialize(&d, &b, rx, tx);
    b.read_mode = 0;
    assert(openiec61850_driver_close(&d) == OPENIEC_DRIVER_IDLE);
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_CLOSED);
    clocks = b.clocks; cancellations = b.cancellations;
    reads = b.reads; writes = b.writes; shutdowns = b.shutdowns;
    b.now = 200; b.cancel = 1;
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_CLOSED);
    assert(openiec61850_driver_close(&d) == OPENIEC_DRIVER_CLOSED);
    assert(openiec61850_driver_queue(&d, (const uint8_t *)"a", 1) == OPENIEC_DRIVER_CLOSED);
    assert(openiec61850_driver_transport_read(&d, rx + 1, 1) == -2);
    assert(openiec61850_driver_transport_shutdown(&d) == 0);
    assert(openiec61850_driver_status(&d, &status) == OPENIEC_DRIVER_IDLE);
    assert(status.terminal == OPENIEC_DRIVER_CLOSED && status.receive_eof == 1);
    assert(status.closing == 1 && status.transmit_closed == 1 && status.pending_bytes == 0);
    assert(b.clocks == clocks && b.cancellations == cancellations && b.reads == reads);
    assert(b.writes == writes && b.shutdowns == shutdowns);
}
static void received_length_cannot_overwrite_owned_regions(void)
{
    OpenIec61850Driver d;
    Backend b;
    size_t rx[4] = {0}, tx[4] = {0}, length = 99;
    const uint8_t *data;
    initialize(&d, &b, (uint8_t *)&rx, (uint8_t *)&tx);
    b.read_mode = 2;
    assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_PROGRESS);
    assert(openiec61850_driver_queue(&d, (const uint8_t *)"ab", 2) == OPENIEC_DRIVER_PROGRESS);
    const size_t before_rx = rx[0], before_tx = tx[0];
    assert(openiec61850_driver_received(&d, &d.rx_end) == NULL && d.rx_end == 2);
    assert(openiec61850_driver_received(&d, rx) == NULL && rx[0] == before_rx);
    assert(openiec61850_driver_received(&d, tx) == NULL && tx[0] == before_tx);
    data = openiec61850_driver_received(&d, &length);
    assert(length == 2 && data != NULL && memcmp(data, "aa", 2) == 0);
    assert(openiec61850_driver_pending(&d) == 2 && b.reads == 1 && b.writes == 0);
}
static void callback_contract_failure_preserves_partial_progress(void)
{
    for (int fail_read = 0; fail_read <= 1; ++fail_read) {
        OpenIec61850Driver d;
        OpenIec61850DriverStatus status;
        Backend b;
        uint8_t rx[4], tx[4];
        size_t length;
        initialize(&d, &b, rx, tx);
        b.read_mode = 4;
        assert(openiec61850_driver_queue(&d, (const uint8_t *)"abcd", 4) == OPENIEC_DRIVER_PROGRESS);
        assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_PROGRESS);
        assert(openiec61850_driver_consume(&d, 2) == OPENIEC_DRIVER_IDLE);

        /* The failing read follows another accepted write and RX compaction. */
        b.read_mode = fail_read ? 99 : 1;
        b.write_limit = fail_read ? 1 : 99;
        assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_CONTRACT);
        assert(openiec61850_driver_status(&d, &status) == OPENIEC_DRIVER_IDLE);
        assert(status.terminal == OPENIEC_DRIVER_CONTRACT && status.received_bytes == 2);
        assert(status.pending_bytes == (fail_read ? 1u : 2u));
        assert(b.sent_length == (fail_read ? 3u : 2u));
        assert(memcmp(b.sent, "abcd", b.sent_length) == 0);
        const uint8_t *received = openiec61850_driver_received(&d, &length);
        assert(received != NULL && length == 2 && memcmp(received, "aa", length) == 0);
        assert(b.reads == (fail_read ? 2u : 1u) && b.writes == 2);

        b.read_mode = 1;
        b.write_limit = 1;
        assert(openiec61850_driver_poll(&d) == OPENIEC_DRIVER_CONTRACT);
        assert(b.reads == (fail_read ? 2u : 1u) && b.writes == 2);
        assert(openiec61850_driver_pending(&d) == status.pending_bytes);
    }
}
static void nested_poll_leaves_outer_transfer_intact(void)
{
    OpenIec61850Driver driver;
    Backend backend;
    uint8_t rx[4], tx[4];
    initialize(&driver, &backend, rx, tx);
    backend.nested_poll = &driver;
    backend.read_mode = 1;
    assert(openiec61850_driver_queue(&driver, (const uint8_t *)"ab", 2) == OPENIEC_DRIVER_PROGRESS);
    assert(openiec61850_driver_close(&driver) == OPENIEC_DRIVER_IDLE);
    assert(openiec61850_driver_poll(&driver) == OPENIEC_DRIVER_PROGRESS);
    assert(backend.reads == 1 && backend.writes == 1 && backend.shutdowns == 1);
    assert(backend.clocks == 4 && backend.cancellations == 4);
    assert(backend.sent_length == 2 && !memcmp(backend.sent, "ab", 2));
    size_t count;
    const uint8_t *received = openiec61850_driver_received(&driver, &count);
    assert(count == 1 && received[0] == 'a');
    assert(openiec61850_driver_consume(&driver, 1) == OPENIEC_DRIVER_IDLE);
    backend.read_mode = 0;
    assert(openiec61850_driver_poll(&driver) == OPENIEC_DRIVER_CLOSED);
    assert(openiec61850_driver_poll(&driver) == OPENIEC_DRIVER_CLOSED);
    assert(backend.reads == 2 && backend.writes == 1 && backend.shutdowns == 1);
}
int main(void)
{
    nested_poll_leaves_outer_transfer_intact();
    partial_and_backpressure();
    receive_pressure_and_half_close();
    stops_and_failures();
    arguments_and_bridge();
    recovery_and_permanent_close();
    received_length_cannot_overwrite_owned_regions();
    callback_contract_failure_preserves_partial_progress();
    puts("portable driver: partial I/O, backpressure, shutdown, stops, contracts and bridge passed");
    return 0;
}
