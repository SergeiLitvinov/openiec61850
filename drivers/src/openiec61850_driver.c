/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#include "openiec61850_driver.h"
#include <string.h>

#define DRIVER_MAGIC UINT32_C(0x61850d01)
#define RX_EOF UINT32_C(1)
#define CLOSING UINT32_C(2)
#define TX_CLOSED UINT32_C(4)
#define HAVE_CLOCK UINT32_C(8)
#define POLLING UINT32_C(16)

static int range_valid(const void *p, size_t n)
{
    return p != NULL && n != 0 && n <= (size_t)PTRDIFF_MAX &&
           (uintptr_t)p <= UINTPTR_MAX - n;
}
static int overlaps(const void *a, size_t an, const void *b, size_t bn)
{
    return (uintptr_t)a < (uintptr_t)b + bn &&
           (uintptr_t)b < (uintptr_t)a + an;
}
static int valid(const OpenIec61850Driver *d)
{
    return d != NULL && d->initialized == DRIVER_MAGIC &&
           d->io.read != NULL && d->io.write != NULL &&
           d->io.shutdown != NULL && d->io.now_ms != NULL &&
           range_valid(d->rx, d->rx_capacity) &&
           range_valid(d->tx, d->tx_capacity) &&
           d->rx_begin <= d->rx_end && d->rx_end <= d->rx_capacity &&
           d->tx_begin <= d->tx_end && d->tx_end <= d->tx_capacity &&
           (d->flags & ~(RX_EOF | CLOSING | TX_CLOSED | HAVE_CLOCK | POLLING)) == 0;
}
static OpenIec61850DriverResult stop(OpenIec61850Driver *d,
                                     OpenIec61850DriverResult result)
{
    d->terminal = (int32_t)result;
    return result;
}
static OpenIec61850DriverResult checkpoint(OpenIec61850Driver *d)
{
    uint64_t now;
    if (d->terminal != 0)
        return (OpenIec61850DriverResult)d->terminal;
    if (d->io.cancelled != NULL && d->io.cancelled(d->io.context) != 0)
        return stop(d, OPENIEC_DRIVER_CANCELLED);
    now = d->io.now_ms(d->io.context);
    if ((d->flags & HAVE_CLOCK) != 0 && now < d->last_now_ms)
        return stop(d, OPENIEC_DRIVER_CLOCK);
    d->last_now_ms = now;
    d->flags |= HAVE_CLOCK;
    if (now >= d->deadline_ms)
        return stop(d, OPENIEC_DRIVER_DEADLINE);
    return OPENIEC_DRIVER_IDLE;
}

OpenIec61850DriverResult openiec61850_driver_init(
    OpenIec61850Driver *d, const OpenIec61850DriverIo *io,
    uint8_t *rx, size_t rx_capacity, uint8_t *tx, size_t tx_capacity,
    uint64_t deadline_ms)
{
    OpenIec61850Driver initial = {0};
    if (d == NULL || io == NULL || io->read == NULL || io->write == NULL ||
        io->shutdown == NULL || io->now_ms == NULL ||
        !range_valid(rx, rx_capacity) || !range_valid(tx, tx_capacity) ||
        !range_valid(d, sizeof(*d)) ||
        overlaps(rx, rx_capacity, tx, tx_capacity) ||
        overlaps(d, sizeof(*d), rx, rx_capacity) ||
        overlaps(d, sizeof(*d), tx, tx_capacity))
        return OPENIEC_DRIVER_ARGUMENT;
    initial.io = *io;
    initial.rx = rx;
    initial.tx = tx;
    initial.rx_capacity = rx_capacity;
    initial.tx_capacity = tx_capacity;
    initial.deadline_ms = deadline_ms;
    initial.initialized = DRIVER_MAGIC;
    *d = initial;
    return OPENIEC_DRIVER_IDLE;
}
OpenIec61850DriverResult openiec61850_driver_queue(
    OpenIec61850Driver *d, const uint8_t *data, size_t length)
{
    size_t pending;
    if (!valid(d))
        return OPENIEC_DRIVER_ARGUMENT;
    if (d->terminal != 0)
        return (OpenIec61850DriverResult)d->terminal;
    if ((d->flags & CLOSING) != 0)
        return OPENIEC_DRIVER_STATE;
    if (length == 0)
        return OPENIEC_DRIVER_IDLE;
    if (!range_valid(data, length) ||
        overlaps(data, length, d, sizeof(*d)) ||
        overlaps(data, length, d->rx, d->rx_capacity) ||
        overlaps(data, length, d->tx, d->tx_capacity))
        return OPENIEC_DRIVER_ARGUMENT;
    pending = d->tx_end - d->tx_begin;
    if (length > d->tx_capacity - pending)
        return OPENIEC_DRIVER_CAPACITY;
    if (d->tx_begin != 0 && pending != 0)
        memmove(d->tx, d->tx + d->tx_begin, pending);
    memcpy(d->tx + pending, data, length);
    d->tx_begin = 0;
    d->tx_end = pending + length;
    return OPENIEC_DRIVER_PROGRESS;
}

static OpenIec61850DriverResult poll_once(OpenIec61850Driver *d)
{
    OpenIec61850DriverResult result;
    int progress = 0;
    ptrdiff_t count;
    size_t capacity;
    int32_t shutdown;
    result = checkpoint(d);
    if (result < 0)
        return result;
    if (d->tx_begin != d->tx_end) {
        capacity = d->tx_end - d->tx_begin;
        count = d->io.write(d->io.context, d->tx + d->tx_begin, capacity);
        if (count < -1)
            return stop(d, OPENIEC_DRIVER_IO);
        if (count > 0) {
            if ((size_t)count > capacity)
                return stop(d, OPENIEC_DRIVER_CONTRACT);
            d->tx_begin += (size_t)count;
            progress = 1;
            if (d->tx_begin == d->tx_end)
                d->tx_begin = d->tx_end = 0;
        }
        result = checkpoint(d);
        if (result < 0)
            return result;
    }
    if ((d->flags & (CLOSING | TX_CLOSED)) == CLOSING &&
        d->tx_begin == d->tx_end) {
        shutdown = d->io.shutdown(d->io.context);
        if (shutdown == 0) {
            d->flags |= TX_CLOSED;
            progress = 1;
        } else if (shutdown != 1) {
            return stop(d, OPENIEC_DRIVER_IO);
        }
        result = checkpoint(d);
        if (result < 0)
            return result;
    }
    if ((d->flags & RX_EOF) == 0 &&
        d->rx_end - d->rx_begin < d->rx_capacity) {
        if (d->rx_begin != 0) {
            memmove(d->rx, d->rx + d->rx_begin, d->rx_end - d->rx_begin);
            d->rx_end -= d->rx_begin;
            d->rx_begin = 0;
        }
        capacity = d->rx_capacity - d->rx_end;
        count = d->io.read(d->io.context, d->rx + d->rx_end, capacity);
        if (count < -1)
            return stop(d, OPENIEC_DRIVER_IO);
        if (count == 0) {
            d->flags |= RX_EOF;
            progress = 1;
        } else if (count > 0) {
            if ((size_t)count > capacity)
                return stop(d, OPENIEC_DRIVER_CONTRACT);
            d->rx_end += (size_t)count;
            progress = 1;
        }
        result = checkpoint(d);
        if (result < 0)
            return result;
    }
    if ((d->flags & (RX_EOF | TX_CLOSED)) == (RX_EOF | TX_CLOSED) &&
        d->rx_begin == d->rx_end)
        return stop(d, OPENIEC_DRIVER_CLOSED);
    return progress != 0 ? OPENIEC_DRIVER_PROGRESS : OPENIEC_DRIVER_IDLE;
}

OpenIec61850DriverResult openiec61850_driver_poll(OpenIec61850Driver *d)
{
    if (!valid(d))
        return OPENIEC_DRIVER_ARGUMENT;
    if ((d->flags & POLLING) != 0)
        return OPENIEC_DRIVER_STATE;
    if (d->terminal != 0)
        return (OpenIec61850DriverResult)d->terminal;
    d->flags |= POLLING;
    OpenIec61850DriverResult result = poll_once(d);
    d->flags &= ~POLLING;
    return result;
}

OpenIec61850DriverResult openiec61850_driver_status(
    const OpenIec61850Driver *d, OpenIec61850DriverStatus *out)
{
    OpenIec61850DriverStatus status = {0};
    if (!valid(d) || !range_valid(out, sizeof(*out)) ||
        overlaps(out, sizeof(*out), d, sizeof(*d)) ||
        overlaps(out, sizeof(*out), d->rx, d->rx_capacity) ||
        overlaps(out, sizeof(*out), d->tx, d->tx_capacity))
        return OPENIEC_DRIVER_ARGUMENT;
    status.deadline_ms = d->deadline_ms;
    status.last_now_ms = d->last_now_ms;
    status.received_bytes = d->rx_end - d->rx_begin;
    status.pending_bytes = d->tx_end - d->tx_begin;
    status.terminal = d->terminal;
    status.receive_eof = (d->flags & RX_EOF) != 0;
    status.closing = (d->flags & CLOSING) != 0;
    status.transmit_closed = (d->flags & TX_CLOSED) != 0;
    status.have_clock = (d->flags & HAVE_CLOCK) != 0;
    *out = status;
    return OPENIEC_DRIVER_IDLE;
}

const uint8_t *openiec61850_driver_received(
    const OpenIec61850Driver *d, size_t *length)
{
    if (!range_valid(length, sizeof(*length)) ||
        (uintptr_t)length % _Alignof(size_t) != 0 ||
        (d != NULL && overlaps(length, sizeof(*length), d, sizeof(*d))))
        return NULL;
    if (!valid(d)) {
        *length = 0;
        return NULL;
    }
    if (overlaps(length, sizeof(*length), d->rx, d->rx_capacity) ||
        overlaps(length, sizeof(*length), d->tx, d->tx_capacity))
        return NULL;
    *length = d->rx_end - d->rx_begin;
    return d->rx + d->rx_begin;
}
OpenIec61850DriverResult openiec61850_driver_consume(
    OpenIec61850Driver *d, size_t length)
{
    if (!valid(d) || length > d->rx_end - d->rx_begin)
        return OPENIEC_DRIVER_ARGUMENT;
    d->rx_begin += length;
    if (d->rx_begin == d->rx_end)
        d->rx_begin = d->rx_end = 0;
    return OPENIEC_DRIVER_IDLE;
}
size_t openiec61850_driver_pending(const OpenIec61850Driver *d)
{
    return valid(d) ? d->tx_end - d->tx_begin : 0;
}
int32_t openiec61850_driver_eof(const OpenIec61850Driver *d)
{
    return valid(d) && (d->flags & RX_EOF) != 0 ? 1 : 0;
}
OpenIec61850DriverResult openiec61850_driver_close(OpenIec61850Driver *d)
{
    if (!valid(d))
        return OPENIEC_DRIVER_ARGUMENT;
    if (d->terminal != 0)
        return (OpenIec61850DriverResult)d->terminal;
    d->flags |= CLOSING;
    return OPENIEC_DRIVER_IDLE;
}

ptrdiff_t openiec61850_driver_transport_read(void *context, uint8_t *out, size_t cap)
{
    OpenIec61850Driver *d = context;
    size_t length;
    const uint8_t *data;
    if (!valid(d) || !range_valid(out, cap) ||
        overlaps(out, cap, d, sizeof(*d)) ||
        overlaps(out, cap, d->rx, d->rx_capacity) ||
        overlaps(out, cap, d->tx, d->tx_capacity))
        return -2;
    if (openiec61850_driver_poll(d) < 0)
        return -2;
    data = openiec61850_driver_received(d, &length);
    if (data == NULL)
        return -2;
    if (length == 0)
        return openiec61850_driver_eof(d) != 0 ? 0 : -1;
    if (length > cap)
        length = cap;
    memcpy(out, data, length);
    (void)openiec61850_driver_consume(d, length);
    return (ptrdiff_t)length;
}
ptrdiff_t openiec61850_driver_transport_write(void *context,
                                            const uint8_t *data, size_t length)
{
    OpenIec61850Driver *d = context;
    size_t available;
    /* Validate before poll so bad arguments cannot cause I/O. */
    if (!valid(d) || (length != 0 &&
        (!range_valid(data, length) || overlaps(data, length, d, sizeof(*d)) ||
         overlaps(data, length, d->rx, d->rx_capacity) ||
         overlaps(data, length, d->tx, d->tx_capacity))))
        return -2;
    if ((d->flags & CLOSING) != 0 || openiec61850_driver_poll(d) < 0)
        return -2;
    available = d->tx_capacity - openiec61850_driver_pending(d);
    if (length > available)
        length = available;
    if (length == 0)
        return -1;
    if (openiec61850_driver_queue(d, data, length) < 0)
        return -2;
    return (ptrdiff_t)length;
}
int32_t openiec61850_driver_transport_shutdown(void *context)
{
    OpenIec61850Driver *d = context;
    if (openiec61850_driver_close(d) < 0 || openiec61850_driver_poll(d) < 0)
        return -1;
    return (d->flags & TX_CLOSED) != 0 ? 0 : 1;
}
void openiec61850_driver_transport_destroy(void *context)
{
    (void)context; /* borrowed; caller closes backend after client destruction */
}
