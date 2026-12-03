/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#include "openiec61850.h"
#include <assert.h>
#include <string.h>

static const OpenIec61850XmlLimits limits = {256, 4, 3, 16, 32, 4};

static void reader_lifetime(void)
{
    uint8_t source[] = "<root a='one' b='two'/>";
    OpenIec61850XmlReader *reader = NULL;
    OpenIec61850XmlDiagnostic error;
    assert(openiec61850_xml_reader_create(source, sizeof source - 1, limits, &reader, &error) == 0);
    OpenIec61850XmlEvent event;
    OpenIec61850XmlAttribute attrs[3];
    memset(attrs, 0x5a, sizeof attrs);
    unsigned char before[sizeof attrs];
    memcpy(before, attrs, sizeof attrs);
    for (size_t capacity = 0; capacity < 2; ++capacity) {
        assert(openiec61850_xml_reader_next(reader, capacity ? attrs : NULL, capacity, &event, &error)
               == OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
        assert(event.attribute_count == 2 && event.kind == 2 && error.code == 0);
        assert(memcmp(before, attrs, sizeof attrs) == 0);
    }
    /* A diagnostic in the unused tail still overlaps the declared array. */
    error.code = 123;
    event.kind = 987;
    assert(openiec61850_xml_reader_next(reader, attrs, 3, &event, (void *)&attrs[2])
           == OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(event.kind == 987 && memcmp(before, attrs, sizeof attrs) == 0);
    assert(openiec61850_xml_reader_next(reader, attrs, SIZE_MAX, &event, &error)
           == OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(error.code == 123 && event.kind == 987 && memcmp(before, attrs, sizeof attrs) == 0);
    assert(openiec61850_xml_reader_next(reader, attrs, 3, &event, &error) == 0);
    assert(event.kind == 2 && event.attribute_count == 2 && error.code == 0);
    assert(memcmp(&attrs[2], before + 2 * sizeof *attrs, sizeof *attrs) == 0);
    openiec61850_xml_reader_destroy(reader);
    assert(attrs[1].value.length == 3 && attrs[1].value.offset <= sizeof source - 4);
    assert(memcmp(source + attrs[1].value.offset, "two", 3) == 0);
    /* The caller can now change the borrowed input and start a fresh reader. */
    memcpy(source + attrs[1].value.offset, "new", 3);
    reader = NULL;
    assert(openiec61850_xml_reader_create(source, sizeof source - 1, limits, &reader, &error) == 0);
    assert(openiec61850_xml_reader_next(reader, NULL, 0, &event, &error)
           == OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
    openiec61850_xml_reader_destroy(reader); /* Discard a pending event. */
    openiec61850_xml_reader_destroy(NULL);
}

static void failed_event_is_atomic(void)
{
    const uint8_t source[] = "<root></wrong>";
    OpenIec61850XmlReader *reader = NULL;
    OpenIec61850XmlDiagnostic error;
    OpenIec61850XmlEvent event;
    OpenIec61850XmlAttribute attr;
    assert(openiec61850_xml_reader_create(source, sizeof source - 1, limits, &reader, &error) == 0);
    assert(openiec61850_xml_reader_next(reader, &attr, 1, &event, &error) == 0 && event.kind == 1);
    unsigned char event_before[sizeof event], attr_before[sizeof attr];
    memset(&attr, 0xa5, sizeof attr);
    memcpy(event_before, &event, sizeof event);
    memcpy(attr_before, &attr, sizeof attr);
    size_t first_offset = 0;
    for (unsigned attempt = 0; attempt < 2; ++attempt) {
        assert(openiec61850_xml_reader_next(reader, &attr, 1, &event, &error)
               == OPENIEC61850_STATUS_MALFORMED_INPUT);
        assert(error.code == 4 && error.offset <= sizeof source - 1);
        if (attempt == 0) first_offset = error.offset;
        else assert(error.offset == first_offset);
        assert(memcmp(event_before, &event, sizeof event) == 0);
        assert(memcmp(attr_before, &attr, sizeof attr) == 0);
    }
    openiec61850_xml_reader_destroy(reader);
}

static ptrdiff_t idle_read(void *context, uint8_t *data, size_t capacity)
{
    (void)context; (void)data; (void)capacity;
    return -1;
}
static ptrdiff_t idle_write(void *context, const uint8_t *data, size_t length)
{
    (void)context; (void)data; (void)length;
    return -1;
}
static int32_t shutdown_transport(void *context) { (void)context; return 0; }
static uint64_t now(void *context) { (void)context; return 10; }
static void drop_transport(void *context) { ++*(unsigned *)context; }

static void transferred_transport(void)
{
    unsigned drops = 0;
    const OpenIec61850Transport transport = {&drops, idle_read, idle_write, shutdown_transport, drop_transport};
    const OpenIec61850Clock clock = {NULL, now};
    OpenIec61850IedClient *client = NULL;
    OpenIec61850Cancellation *token = NULL;
    assert(openiec61850_cancellation_create(&token) == 0);
    assert(openiec61850_ied_client_start_transport(transport, clock, 0, token, &client)
           == OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(client == NULL && drops == 0);
    assert(openiec61850_cancellation_request(token) == 0);
    assert(openiec61850_ied_client_start_transport(transport, clock, 100, token, &client)
           == OPENIEC61850_STATUS_CANCELLED);
    assert(client == NULL && drops == 1);
    openiec61850_cancellation_destroy(token);
    assert(openiec61850_ied_client_start_transport(transport, clock, 100, NULL, &client) == 0);
    assert(client != NULL && drops == 1);
    openiec61850_ied_client_destroy(client);
    assert(drops == 2);
}

int main(void)
{
    transferred_transport();
    reader_lifetime();
    failed_event_is_atomic();
    return 0;
}
