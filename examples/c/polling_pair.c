/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Complete IED client/server driven by one application loop, without sockets,
 * threads or sleeps. Transport storage is caller-owned; full IED handles allocate.
 * Replace memory callbacks and the synthetic clock with your device adapter. */
#include "openiec61850.h"
#include <stdio.h>
#include <string.h>

typedef struct Port Port;
struct Port {
    Port *peer;
    uint8_t bytes[4096];
    size_t length;
    int eof;
    unsigned drops;
};
typedef struct { Port *port; int accepted; unsigned drops; } ListenerState;
static uint64_t now_ms;
static int management_authorized;
static int directory_authorized;
static uint64_t clock_now(void *context) { (void)context; return now_ms; }
static OpenIec61850Bytes span(const char *text)
{
    OpenIec61850Bytes result = {(const uint8_t *)text, strlen(text)};
    return result;
}
static ptrdiff_t receive(void *context, uint8_t *out, size_t capacity)
{
    Port *port = context;
    size_t count = port->length < capacity ? port->length : capacity;
    if (count > 13) count = 13;
    if (count == 0) return port->eof ? 0 : -1;
    memcpy(out, port->bytes, count);
    port->length -= count;
    memmove(port->bytes, port->bytes + count, port->length);
    return (ptrdiff_t)count;
}
static ptrdiff_t transmit(void *context, const uint8_t *data, size_t length)
{
    Port *peer = ((Port *)context)->peer;
    size_t count = sizeof(peer->bytes) - peer->length;
    if (count > length) count = length;
    if (count > 17) count = 17;
    if (count == 0) return -1;
    memcpy(peer->bytes + peer->length, data, count);
    peer->length += count;
    return (ptrdiff_t)count;
}
static int32_t shutdown_write(void *context)
{
    ((Port *)context)->peer->eof = 1;
    return 0;
}
static void destroy_port(void *context)
{
    Port *port = context;
    ++port->drops;
    port->peer->eof = 1;
}
static OpenIec61850Transport transport(Port *port)
{
    OpenIec61850Transport result = {
        port, receive, transmit, shutdown_write, destroy_port
    };
    return result;
}
static int32_t accept_port(void *context, OpenIec61850Transport *out)
{
    ListenerState *listener = context;
    if (listener->accepted) return 0;
    *out = transport(listener->port);
    listener->accepted = 1;
    return 1;
}
static void destroy_listener(void *context) { ++((ListenerState *)context)->drops; }
static uint8_t admit(void *context, const uint8_t *peer, size_t length)
{
    (void)context; (void)peer;
    /* Only the private in-memory pair is admitted, with explicit anonymous policy. */
    return (uint8_t)(length == 0);
}
static uint8_t authorize(void *context, uint64_t association, uint32_t service,
                         const uint8_t *name, size_t length)
{
    (void)context; (void)association;
    if (service == 1 && length == sizeof("$MMS/GetNameList") - 1 &&
        memcmp(name, "$MMS/GetNameList", length) == 0) return (uint8_t)directory_authorized;
    /* Admit the Write on this example's list. Its members keep their own write policy. */
    if (service == 2 && length == sizeof("$AA/__polling_copy") - 1 &&
        memcmp(name, "$AA/__polling_copy", length) == 0) return (uint8_t)management_authorized;
    return (uint8_t)(service == 0 || service == 1 || (service == 3 && management_authorized));
}
/* This example copies the first unselected member. Full paths/branches use the same
 * definition tables exposed by the library; inputs need only live during begin. */
static int32_t create_copy(OpenIec61850IedClient *client, OpenIec61850DataSetAttributes *metadata, const char *name)
{
    OpenIec61850DataSetMember member = {0};
    OpenIec61850DataSetDefinitionMember definition = {0};
    int32_t status = openiec61850_data_set_attributes_member(metadata, 0, &member);
    if (status != 0) return status;
    if (member.access_kind != 0) return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    definition.scope = member.scope; definition.domain = member.domain; definition.item = member.item;
    return openiec61850_ied_client_begin_create_data_set(client, span(name), &definition, 1, 5000);
}
int main(int argc, char **argv)
{
    static uint8_t xml[65537]; /* example SCL input budget; not the internal model budget */
    Port client_port = {0}, server_port = {0};
    ListenerState listener_state = {&server_port, 0, 0};
    OpenIec61850Listener listener = {&listener_state, accept_port, destroy_listener};
    OpenIec61850Clock clock = {NULL, clock_now};
    OpenIec61850ServerCallbacks policy = {NULL, admit, authorize};
    OpenIec61850IedServer *server = NULL;
    OpenIec61850IedClient *client = NULL;
    int32_t status;
    int done = 0, dataset_read = 0, missing_probe = 0, management_stage = 0, created_sets = 0, directory_round = 0, directory_probe = 0, duplicate_probe = 0, scan_probe = 0;
    OpenIec61850DataSetResult *baseline = NULL;
    OpenIec61850DataSetAttributes *metadata = NULL;
    OpenIec61850DataSetDirectoryPage *directory_first = NULL;
    OpenIec61850DataSetDirectoryPage *directory_scan = NULL;
    OpenIec61850DataSetNameScanLimits scan_limits = {1, 16, 4096, 1, 256};
    OpenIec61850DataSetDirectoryRequest directory = {3, {NULL, 0}, 0, {NULL, 0}, 1, 256};
    FILE *file;
    size_t size;
    if (argc != 6 && argc != 7) {
        fprintf(stderr, "usage: polling_pair model.cid IED AP IEC-reference FC [DataSet-reference] (Ed.2.1)\n");
        return 2;
    }
    file = fopen(argv[1], "rb");
    if (file == NULL) return 1;
    size = fread(xml, 1, sizeof(xml), file);
    status = ferror(file);
    fclose(file);
    if (status != 0 || size == sizeof(xml)) return 1;
    client_port.peer = &server_port;
    server_port.peer = &client_port;
    {
        OpenIec61850ModelInput model = {{xml, size}, span("cid"), 21, span(argv[2]), span(argv[3])};
        status = openiec61850_ied_server_create_transport(model, listener, clock, 1, policy, &server);
    }
    if (status == 0 && openiec61850_ied_server_set_name_list_page_size(server, 0) != OPENIEC61850_STATUS_INVALID_ARGUMENT) status = OPENIEC61850_STATUS_INVALID_STATE;
    if (status == 0) status = openiec61850_ied_server_set_name_list_page_size(server, 1);
    if (status == 0)
        status = openiec61850_ied_client_start_transport(transport(&client_port), clock, 5000, NULL, &client);
    for (now_ms = 0; status == 0 && !done && now_ms < 10000; ++now_ms) {
        uint32_t server_event;
        OpenIec61850ClientEvent event = {0};
        status = openiec61850_ied_server_poll(server, &server_event);
        if (status == 0) status = openiec61850_ied_client_poll_event(client, &event);
        if (status != 0 || event.kind != 2) continue;
        status = event.status;
        if (event.operation == 24 && scan_probe == 1) {
            OpenIec61850DataSetDirectoryPage *absent = NULL;
            if (status != OPENIEC61850_STATUS_OPERATION_FAILED ||
                openiec61850_ied_client_take_data_set_directory(client, &absent) != OPENIEC61850_STATUS_INVALID_STATE || absent != NULL) {
                status = OPENIEC61850_STATUS_INVALID_STATE; break;
            }
            scan_probe = 2; scan_limits.maximum_pages = 4;
            status = openiec61850_ied_client_begin_data_set_name_scan(client, 3, span(""), scan_limits, 5000);
            continue;
        }
        if (missing_probe != 0) {
            OpenIec61850DataSetResult *snapshot = NULL;
            if (status != OPENIEC61850_STATUS_REMOTE_ERROR ||
                event.operation != (missing_probe == 1 ? 18u : (missing_probe == 2 ? 19u : 20u)) ||
                openiec61850_ied_client_take_data_set_result(client, &snapshot) != OPENIEC61850_STATUS_INVALID_STATE || snapshot != NULL) {
                status = OPENIEC61850_STATUS_INVALID_STATE; break;
            }
            if (missing_probe == 1) {
                static const uint8_t boolean[] = {0x83, 0x01, 0x00};
                OpenIec61850Bytes value = {boolean, sizeof(boolean)};
                missing_probe = 2;
                status = openiec61850_ied_client_begin_write_data_set(client, span("@__missing_probe"), &value, 1, 5000);
            } else if (missing_probe == 2) {
                missing_probe = 3;
                status = openiec61850_ied_client_begin_data_set_attributes(client, span("@__missing_probe"), 5000);
            } else {
                OpenIec61850DataSetAttributes *unexpected = NULL;
                if (openiec61850_ied_client_take_data_set_attributes(client, &unexpected) != OPENIEC61850_STATUS_INVALID_STATE || unexpected != NULL) {
                    status = OPENIEC61850_STATUS_INVALID_STATE; break;
                }
                missing_probe = 0;
                status = openiec61850_ied_client_begin_data_set_attributes(client, span(argv[6]), 5000);
            }
            continue;
        }
        if (duplicate_probe) {
            OpenIec61850ClientError error = {0};
            if (status != OPENIEC61850_STATUS_REMOTE_ERROR || event.operation != 21 ||
                openiec61850_ied_client_error(client, &error) != 0 || error.kind != 2 || error.category != 2 || error.code != 5) {
                status = OPENIEC61850_STATUS_INVALID_STATE; break;
            }
            duplicate_probe = 0; directory_probe = 1;
            status = openiec61850_ied_client_begin_data_set_directory(client, directory, 5000);
            continue;
        }
        if (directory_probe) {
            OpenIec61850DataSetDirectoryPage *absent = NULL;
            if (status != OPENIEC61850_STATUS_REMOTE_ERROR || event.operation != 23 ||
                openiec61850_ied_client_take_data_set_directory(client, &absent) != OPENIEC61850_STATUS_INVALID_STATE || absent != NULL) {
                status = OPENIEC61850_STATUS_INVALID_STATE; break;
            }
            directory_probe = 0; directory_authorized = 1;
            status = openiec61850_ied_client_begin_data_set_directory(client, directory, 5000);
            continue;
        }
        if (management_stage < 0) {
            if (status != OPENIEC61850_STATUS_REMOTE_ERROR || event.operation != (management_stage == -1 ? 21u : 22u)) {
                status = OPENIEC61850_STATUS_INVALID_STATE; break;
            }
            management_authorized = 1;
            if (management_stage == -1) {
                management_stage = 0;
                status = create_copy(client, metadata, "@__polling_copy");
            } else {
                OpenIec61850DataSetDeleteResult absent = {77, 88};
                if (openiec61850_ied_client_take_data_set_delete_result(client, &absent) != OPENIEC61850_STATUS_INVALID_STATE || absent.matched != 77 || absent.deleted != 88) {
                    status = OPENIEC61850_STATUS_INVALID_STATE; break;
                }
                management_stage = 1;
                status = openiec61850_ied_client_begin_delete_data_set(client, span("@__polling_copy"), 5000);
            }
            continue;
        }
        if (status != 0) break;
        switch (event.operation) {
        case 1:
            status = openiec61850_ied_client_begin_read(client, span(argv[4]), span(argv[5]), 5000);
            break;
        case 2: {
            uint8_t result[1024];
            size_t length = 0, i;
            status = openiec61850_ied_client_result(client, result, sizeof(result), &length);
            if (status != 0) break;
            for (i = 0; i < length; ++i) printf("%02x", (unsigned)result[i]);
            puts("");
            if (argc == 7) {
                missing_probe = 1;
                status = openiec61850_ied_client_begin_read_data_set(client, span("@__missing_probe"), 5000);
            } else status = openiec61850_ied_client_begin_close(client, 5000);
            break;
        }
        case 20: {
            OpenIec61850DataSetAttributesInfo info = {0};
            OpenIec61850DataSetAttributes *snapshot = NULL;
            OpenIec61850DataSetMember member = {0};
            size_t i;
            if (openiec61850_ied_client_begin_data_set_attributes(client, span("!"), 5000) != OPENIEC61850_STATUS_INVALID_ARGUMENT ||
                openiec61850_ied_client_take_data_set_attributes(client, NULL) != OPENIEC61850_STATUS_INVALID_ARGUMENT) {
                status = OPENIEC61850_STATUS_INVALID_STATE; break;
            }
            status = openiec61850_ied_client_take_data_set_attributes(client, &snapshot);
            if (status == 0) status = openiec61850_data_set_attributes_info(snapshot, &info);
            if (status == 0 && (info.members == 0 || info.members > 64)) status = OPENIEC61850_STATUS_INVALID_STATE;
            for (i = 0; status == 0 && i < info.members; ++i) {
                status = openiec61850_data_set_attributes_member(snapshot, i, &member);
                if (status == 0 && (member.scope < 1 || member.scope > 3 || member.item.length == 0)) status = OPENIEC61850_STATUS_INVALID_STATE;
            }
            if (status == 0 && openiec61850_data_set_attributes_member(snapshot, info.members, &member) != OPENIEC61850_STATUS_INVALID_ARGUMENT) status = OPENIEC61850_STATUS_INVALID_STATE;
            if (status == 0) {
                OpenIec61850DataSetAttributes *again = NULL;
                if (openiec61850_ied_client_take_data_set_attributes(client, &again) != OPENIEC61850_STATUS_INVALID_STATE || again != NULL) status = OPENIEC61850_STATUS_INVALID_STATE;
            }
            if (status == 0 && management_stage == 0) {
                metadata = snapshot; snapshot = NULL;
                management_stage = -1;
                status = create_copy(client, metadata, "@__polling_copy");
            } else if (status == 0 && management_stage == 1) {
                if (info.members != 1 || info.deletable != 1) status = OPENIEC61850_STATUS_INVALID_STATE;
                if (status == 0) status = openiec61850_ied_client_begin_read_data_set(client, span("@__polling_copy"), 5000);
            } else if (status == 0 && management_stage == 3) {
                OpenIec61850DataSetAttributesInfo original = {0};
                status = openiec61850_data_set_attributes_info(metadata, &original);
                if (status == 0 && original.members != info.members) status = OPENIEC61850_STATUS_INVALID_STATE;
                directory_round = 2;
                directory.has_continue_after = 0; directory.continue_after = span("");
                if (status == 0) status = openiec61850_ied_client_begin_data_set_directory(client, directory, 5000);
            } else if (status == 0) status = OPENIEC61850_STATUS_INVALID_STATE;
            openiec61850_data_set_attributes_destroy(snapshot);
            break;
        }
        case 21:
            management_stage = 1;
            ++created_sets;
            if (created_sets == 1) status = create_copy(client, metadata, "@__polling_copy2");
            else {
                duplicate_probe = 1;
                status = create_copy(client, metadata, "@__polling_copy");
            }
            break;
        case 23: {
            OpenIec61850DataSetDirectoryPage *page = NULL;
            OpenIec61850DataSetDirectoryInfo info = {0};
            OpenIec61850Bytes identifier = {0};
            {
                OpenIec61850DataSetDirectoryRequest invalid = directory;
                invalid.scope = 0;
                if (openiec61850_ied_client_begin_data_set_directory(client, invalid, 5000) != OPENIEC61850_STATUS_INVALID_ARGUMENT ||
                    openiec61850_ied_server_set_name_list_page_size(server, 2) != OPENIEC61850_STATUS_INVALID_STATE) {
                    status = OPENIEC61850_STATUS_INVALID_STATE; break;
                }
            }
            if (openiec61850_ied_client_take_data_set_directory(client, NULL) != OPENIEC61850_STATUS_INVALID_ARGUMENT) {
                status = OPENIEC61850_STATUS_INVALID_STATE; break;
            }
            status = openiec61850_ied_client_take_data_set_directory(client, &page);
            if (status == 0) status = openiec61850_data_set_directory_info(page, &info);
            if (status == 0 && directory_round < 2) {
                const char *expected = directory_round == 0 ? "__polling_copy" : "__polling_copy2";
                if (info.identifiers != 1 || info.has_continue_after != (directory_round == 0 ? 1u : 0u)) status = OPENIEC61850_STATUS_INVALID_STATE;
                if (status == 0) status = openiec61850_data_set_directory_identifier(page, 0, &identifier);
                if (status == 0 && (identifier.length != strlen(expected) || memcmp(identifier.data, expected, identifier.length) != 0)) status = OPENIEC61850_STATUS_INVALID_STATE;
                if (status == 0 && directory_round == 0) {
                    directory_first = page; page = NULL;
                    directory.has_continue_after = info.has_continue_after; directory.continue_after = info.continue_after;
                    directory_round = 1;
                    status = openiec61850_ied_client_begin_data_set_directory(client, directory, 5000);
                } else if (status == 0) {
                    scan_probe = 1;
                    status = openiec61850_ied_client_begin_data_set_name_scan(client, 3, span(""), scan_limits, 5000);
                }
            } else if (status == 0) {
                if (info.identifiers != 0 || info.has_continue_after != 0) status = OPENIEC61850_STATUS_INVALID_STATE;
                if (status == 0) status = openiec61850_ied_client_begin_close(client, 5000);
            }
            openiec61850_data_set_directory_destroy(page);
            break;
        }
        case 24: {
            OpenIec61850DataSetDirectoryInfo info = {0};
            OpenIec61850Bytes identifier = {0};
            OpenIec61850DataSetDirectoryPage *unexpected = NULL;
            OpenIec61850DataSetNameScanLimits invalid = scan_limits;
            invalid.maximum_pages = 0;
            if (openiec61850_ied_client_begin_data_set_name_scan(client, 3, span(""), invalid, 5000) != OPENIEC61850_STATUS_INVALID_ARGUMENT ||
                openiec61850_ied_client_take_data_set_directory(client, NULL) != OPENIEC61850_STATUS_INVALID_ARGUMENT) {
                status = OPENIEC61850_STATUS_INVALID_STATE; break;
            }
            status = openiec61850_ied_client_take_data_set_directory(client, &directory_scan);
            if (status == 0) status = openiec61850_data_set_directory_info(directory_scan, &info);
            if (status == 0 && (info.identifiers != 2 || info.has_continue_after != 0)) status = OPENIEC61850_STATUS_INVALID_STATE;
            if (status == 0) status = openiec61850_data_set_directory_identifier(directory_scan, 1, &identifier);
            if (status == 0 && (identifier.length != strlen("__polling_copy2") || memcmp(identifier.data, "__polling_copy2", identifier.length) != 0)) status = OPENIEC61850_STATUS_INVALID_STATE;
            if (status == 0 && (openiec61850_ied_client_take_data_set_directory(client, &unexpected) != OPENIEC61850_STATUS_INVALID_STATE || unexpected != NULL)) status = OPENIEC61850_STATUS_INVALID_STATE;
            if (status == 0) status = openiec61850_ied_client_begin_data_set_attributes(client, span("@__polling_copy"), 5000);
            break;
        }
        case 22: {
            OpenIec61850DataSetDeleteResult result = {99, 99};
            if (openiec61850_ied_client_take_data_set_delete_result(client, NULL) != OPENIEC61850_STATUS_INVALID_ARGUMENT) {
                status = OPENIEC61850_STATUS_INVALID_STATE; break;
            }
            status = openiec61850_ied_client_take_data_set_delete_result(client, &result);
            if (status == 0 && (result.matched != (management_stage == 2 ? 0u : 1u) || result.deleted != result.matched)) status = OPENIEC61850_STATUS_INVALID_STATE;
            if (status == 0 && openiec61850_ied_client_take_data_set_delete_result(client, &result) != OPENIEC61850_STATUS_INVALID_STATE) status = OPENIEC61850_STATUS_INVALID_STATE;
            if (status == 0 && management_stage == 1) {
                management_stage = 2;
                status = openiec61850_ied_client_begin_delete_data_set(client, span("@__polling_copy"), 5000);
            } else if (status == 0 && management_stage == 2) {
                management_stage = 4;
                status = openiec61850_ied_client_begin_delete_data_set(client, span("@__polling_copy2"), 5000);
            } else if (status == 0) {
                management_stage = 3;
                status = openiec61850_ied_client_begin_data_set_attributes(client, span(argv[6]), 5000);
            }
            break;
        }
        case 18: {
            OpenIec61850DataSetResult *snapshot = NULL;
            OpenIec61850DataSetResultInfo info = {0};
            OpenIec61850Bytes values[64];
            size_t i;
            {
                static const uint8_t malformed[] = {0xff};
                OpenIec61850Bytes invalid = {malformed, sizeof(malformed)};
                if (openiec61850_ied_client_begin_read_data_set(client, span("!"), 5000) != OPENIEC61850_STATUS_INVALID_ARGUMENT ||
                    openiec61850_ied_client_begin_write_data_set(client, span(argv[6]), &invalid, 1, 5000) != OPENIEC61850_STATUS_MALFORMED_INPUT ||
                    openiec61850_ied_client_take_data_set_result(client, NULL) != OPENIEC61850_STATUS_INVALID_ARGUMENT) {
                    status = OPENIEC61850_STATUS_INVALID_STATE; break;
                }
            }
            status = openiec61850_ied_client_take_data_set_result(client, &snapshot);
            if (status == 0) {
                OpenIec61850DataSetResult *again = NULL;
                if (openiec61850_ied_client_take_data_set_result(client, &again) != OPENIEC61850_STATUS_INVALID_STATE || again != NULL)
                    status = OPENIEC61850_STATUS_INVALID_STATE;
            }
            if (status == 0) status = openiec61850_data_set_result_info(snapshot, &info);
            if (status == 0 && (info.kind != 1 || info.members == 0 || info.members > 64)) status = OPENIEC61850_STATUS_INVALID_STATE;
            if (status == 0 && dataset_read) {
                OpenIec61850DataSetResultInfo previous = {0};
                status = openiec61850_data_set_result_info(baseline, &previous);
                if (status == 0 && previous.members != info.members) status = OPENIEC61850_STATUS_INVALID_STATE;
            }
            for (i = 0; status == 0 && i < info.members; ++i) {
                OpenIec61850DataSetResultEntry entry;
                status = openiec61850_data_set_result_entry(snapshot, i, &entry);
                if (status == 0 && !entry.success) status = OPENIEC61850_STATUS_REMOTE_ERROR;
                if (status != 0) break;
                values[i] = entry.value;
                if (dataset_read) {
                    OpenIec61850DataSetResultEntry previous;
                    status = openiec61850_data_set_result_entry(baseline, i, &previous);
                    if (status == 0 && (previous.value.length != entry.value.length ||
                        memcmp(previous.value.data, entry.value.data, entry.value.length) != 0)) status = OPENIEC61850_STATUS_INVALID_STATE;
                }
            }
            if (status == 0 && !dataset_read) {
                baseline = snapshot; snapshot = NULL; dataset_read = 1;
                status = openiec61850_ied_client_begin_write_data_set(client, span("@__polling_copy"), values, info.members, 5000);
            } else if (status == 0) {
                management_authorized = 0; management_stage = -2;
                status = openiec61850_ied_client_begin_delete_data_set(client, span("@__polling_copy"), 5000);
            }
            openiec61850_data_set_result_destroy(snapshot);
            break;
        }
        case 19: {
            OpenIec61850DataSetResult *snapshot = NULL;
            OpenIec61850DataSetResultInfo info = {0}, original = {0};
            size_t i;
            status = openiec61850_ied_client_take_data_set_result(client, &snapshot);
            if (status == 0) status = openiec61850_data_set_result_info(snapshot, &info);
            if (status == 0) status = openiec61850_data_set_result_info(baseline, &original);
            if (status == 0 && (info.kind != 2 || info.members != original.members)) status = OPENIEC61850_STATUS_INVALID_STATE;
            for (i = 0; status == 0 && i < info.members; ++i) {
                OpenIec61850DataSetResultEntry entry;
                status = openiec61850_data_set_result_entry(snapshot, i, &entry);
                if (status == 0 && (entry.value.length != 0 || entry.value.data != NULL)) status = OPENIEC61850_STATUS_INVALID_STATE;
                /* The sample policy denies every individual member write (object-access-denied). */
                if (status == 0 && (entry.success || entry.access_error != 3)) status = OPENIEC61850_STATUS_INVALID_STATE;
                if (status == 0) printf("DataSet member %zu access error %lld\n", i, (long long)entry.access_error);
            }
            openiec61850_data_set_result_destroy(snapshot);
            if (status == 0) status = openiec61850_ied_client_begin_read_data_set(client, span("@__polling_copy"), 5000);
            break;
        }
        case 4: done = 1; break;
        default: status = OPENIEC61850_STATUS_INVALID_STATE; break;
        }
    }
    openiec61850_ied_client_destroy(client);
    if (directory_first != NULL) {
        OpenIec61850DataSetDirectoryInfo info = {0};
        if (openiec61850_data_set_directory_info(directory_first, &info) != 0 || info.identifiers != 1 || info.has_continue_after != 1) status = OPENIEC61850_STATUS_INVALID_STATE;
        if (status == 0 && directory_scan != NULL) {
        OpenIec61850DataSetDirectoryInfo info = {0};
        status = openiec61850_data_set_directory_info(directory_scan, &info);
        if (status == 0 && (info.identifiers != 2 || info.has_continue_after != 0)) status = OPENIEC61850_STATUS_INVALID_STATE;
    }
    openiec61850_data_set_directory_destroy(directory_scan);
    openiec61850_data_set_directory_destroy(directory_first);
    }
    if (metadata != NULL) {
        OpenIec61850DataSetAttributesInfo info = {0};
        if (openiec61850_data_set_attributes_info(metadata, &info) != 0 || info.members == 0) status = OPENIEC61850_STATUS_INVALID_STATE;
        openiec61850_data_set_attributes_destroy(metadata);
    }
    if (baseline != NULL) {
        OpenIec61850DataSetResultInfo info = {0};
        if (openiec61850_data_set_result_info(baseline, &info) != 0 || info.members == 0) status = OPENIEC61850_STATUS_INVALID_STATE;
        openiec61850_data_set_result_destroy(baseline);
    }
    openiec61850_ied_server_destroy(server);
    if (status != 0 || !done || client_port.drops != 1 ||
        server_port.drops != 1 || listener_state.drops != 1) {
        fprintf(stderr, "polling pair failed: %ld\n", (long)status);
        return 1;
    }
    return 0;
}
