/* Project-authored loopback test using the external upstream public MMS API. */
#include "mms_client_connection.h"
#include "mms_type_spec.h"
#include "hal_thread.h"
#include "hal_time.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void state_changed(MmsConnection connection, void *parameter, MmsConnectionState state)
{
    (void) connection;
    if (state == MMS_CONNECTION_STATE_CLOSED) atomic_store((atomic_bool *) parameter, true);
}
struct conclude_result {
    atomic_bool completed;
    atomic_bool success;
    atomic_int error;
    atomic_uint calls;
};

static void conclude_finished(void *parameter, MmsError error, bool success)
{
    struct conclude_result *result = parameter;
    atomic_store(&result->error, error);
    atomic_store(&result->success, success);
    atomic_fetch_add(&result->calls, 1);
    atomic_store(&result->completed, true);
}

/* The callback only publishes atomics. Service calls run on this main thread. */
static int conclude_async(MmsConnection connection, struct conclude_result *result,
    MmsError *error, bool expected_success)
{
    unsigned previous_calls = atomic_load(&result->calls);
    atomic_store(&result->completed, false);
    atomic_store(&result->error, MMS_ERROR_NONE);
    atomic_store(&result->success, false);
    uint64_t started = Hal_getMonotonicTimeInMs();
    MmsConnection_concludeAsync(connection, error, conclude_finished, result);
    if (*error != MMS_ERROR_NONE) return 0;
    while (!atomic_load(&result->completed) && Hal_getMonotonicTimeInMs() - started < 6000) Thread_sleep(1);
    printf("CONCLUDE CALLBACK completed=%d error=%d success=%d calls=%u elapsed_ms=%llu\n",
        atomic_load(&result->completed), atomic_load(&result->error), atomic_load(&result->success),
        atomic_load(&result->calls), (unsigned long long) (Hal_getMonotonicTimeInMs() - started));
    if (!atomic_load(&result->completed)) return 0;
    *error = atomic_load(&result->error);
    return atomic_load(&result->success) == expected_success &&
        atomic_load(&result->calls) == previous_calls + 1;
}

static int read_boolean(MmsConnection connection, int expected)
{
    MmsError error;
    MmsValue *value = MmsConnection_readVariable(connection, &error, "DemoIEDLD0", "LLN0$CF$Cfg$setVal");
    int ok = error == MMS_ERROR_NONE && value &&
        MmsValue_getType(value) == MMS_BOOLEAN && MmsValue_getBoolean(value) == expected;
    printf("READ expected=%d error=%d ok=%d\n", expected, error, ok);
    if (value) MmsValue_delete(value);
    return ok;
}

static int specification_matches(MmsVariableSpecification *spec, MmsType type, int size)
{
    return spec && MmsVariableSpecification_getType(spec) == type &&
        MmsVariableSpecification_getSize(spec) == size;
}

static int scalar_type(MmsConnection connection, const char *item, MmsType type, int size)
{
    MmsError error;
    MmsVariableSpecification *spec = MmsConnection_getVariableAccessAttributes(connection,
        &error, "TypesIEDLD0", item);
    int valid = error == MMS_ERROR_NONE && specification_matches(spec, type, size);
    printf("TYPE %s error=%d size=%d expected=%d ok=%d\n", item, error,
        spec ? MmsVariableSpecification_getSize(spec) : -999, size, valid);
    if (spec) MmsVariableSpecification_destroy(spec);
    return valid;
}

static int type_scenario(MmsConnection connection)
{
    if (!scalar_type(connection, "LLN0$CF$Cfg$number", MMS_INTEGER, 16) ||
        !scalar_type(connection, "LLN0$CF$Cfg$text", MMS_VISIBLE_STRING, -64) ||
        !scalar_type(connection, "LLN0$CF$Cfg$mode", MMS_INTEGER, 16)) return 0;
    MmsError error;
    MmsVariableSpecification *root = MmsConnection_getVariableAccessAttributes(connection,
        &error, "TypesIEDLD0", "LLN0$CF$Cfg$samples");
    int valid = error == MMS_ERROR_NONE && specification_matches(root, MMS_ARRAY, 2);
    MmsVariableSpecification *element = valid ? MmsVariableSpecification_getArrayElementSpecification(root) : NULL;
    valid = valid && specification_matches(element, MMS_STRUCTURE, 3);
    const char *names[] = {"level", "flags", "label"};
    for (int index = 0; valid && index < 3; index++) {
        MmsVariableSpecification *child = MmsVariableSpecification_getChildSpecificationByIndex(element, index);
        const char *name = child ? MmsVariableSpecification_getName(child) : NULL;
        valid = name && strcmp(name, names[index]) == 0;
        if (valid && index == 0) valid = specification_matches(child, MMS_INTEGER, 16);
        if (valid && index == 1) {
            valid = specification_matches(child, MMS_ARRAY, 3);
            if (valid) valid = specification_matches(MmsVariableSpecification_getArrayElementSpecification(child), MMS_UNSIGNED, 8);
        }
        if (valid && index == 2) valid = specification_matches(child, MMS_VISIBLE_STRING, -64);
    }
    printf("NESTED ARRAY error=%d ordered components and element schemas ok=%d\n", error, valid);
    if (root) MmsVariableSpecification_destroy(root);
    if (!valid) return 0;

    MmsValue *value = MmsValue_newIntegerFromInt32(32767);
    if (!value) return 0;
    MmsDataAccessError access = MmsConnection_writeVariable(connection, &error,
        "TypesIEDLD0", "LLN0$CF$Cfg$number", value);
    MmsValue_delete(value);
    valid = error == MMS_ERROR_NONE && access == DATA_ACCESS_ERROR_SUCCESS;
    printf("WRITE boundary error=%d access=%d ok=%d\n", error, access, valid);
    if (!valid) return 0;
    value = MmsValue_newIntegerFromInt32(32768);
    if (!value) return 0;
    access = MmsConnection_writeVariable(connection, &error, "TypesIEDLD0", "LLN0$CF$Cfg$number", value);
    MmsValue_delete(value);
    valid = error == MMS_ERROR_DEFINITION_TYPE_INCONSISTENT && access == DATA_ACCESS_ERROR_TYPE_INCONSISTENT;
    printf("WRITE overflow error=%d access=%d ok=%d\n", error, access, valid);
    if (!valid) return 0;
    value = MmsConnection_readVariable(connection, &error, "TypesIEDLD0", "LLN0$CF$Cfg$number");
    valid = error == MMS_ERROR_NONE && value && MmsValue_getType(value) == MMS_INTEGER &&
        MmsValue_toInt32(value) == 32767;
    printf("READ preserved error=%d ok=%d\n", error, valid);
    if (value) MmsValue_delete(value);
    if (!valid) return 0;

    root = MmsConnection_getVariableAccessAttributes(connection, &error, "TypesIEDLD0", "missing");
    valid = !root && error == MMS_ERROR_ACCESS_OBJECT_NON_EXISTENT;
    printf("MISSING TYPE error=%d ok=%d\n", error, valid);
    if (root) MmsVariableSpecification_destroy(root);
    return valid && scalar_type(connection, "LLN0$CF$Cfg$number", MMS_INTEGER, 16);
}

#include "upstream_float_checks.h"
#include "upstream_octet_checks.h"
#include "upstream_file_checks.h"

int main(int argc, char **argv)
{
    if (argc != 2 && (argc != 3 || (strcmp(argv[2], "files") != 0 && strcmp(argv[2], "files-large-pdu") != 0 && strcmp(argv[2], "types") != 0 && strcmp(argv[2], "floats") != 0 && strcmp(argv[2], "octets") != 0 && strcmp(argv[2], "conclude-refusal") != 0 && strcmp(argv[2], "conclude-refusal-async") != 0))) return 2;
    char *end = NULL;
    long port = strtol(argv[1], &end, 10);
    if (end == argv[1] || *end != '\0' || port < 1024 || port > 65535) return 2;
    setvbuf(stdout, NULL, _IONBF, 0);
    MmsConnection connection = MmsConnection_create();
    if (!connection) return 3;
    atomic_bool closed = false;
    struct conclude_result refusal = {false, false, MMS_ERROR_NONE, 0};
    MmsConnection_setConnectionStateChangedHandler(connection, state_changed, &closed);
    MmsConnection_setConnectTimeout(connection, 5000);
    MmsConnection_setRequestTimeout(connection, 5000);
    MmsError error;
    int result = 1;
    if (argc == 3 && strcmp(argv[2], "files-large-pdu") == 0) MmsConnection_setLocalDetail(connection, 65535);
    MmsConnection_connect(connection, &error, "127.0.0.1", (int) port);
    printf("CONNECT error=%d\n", error);
    if (error != MMS_ERROR_NONE) goto cleanup;

    if (argc == 3 && (strcmp(argv[2], "files") == 0 || strcmp(argv[2], "files-large-pdu") == 0)) {
        file_probe(connection);
        result = 0;
        goto cleanup;
    }

    if (argc == 3 && (strcmp(argv[2], "conclude-refusal") == 0 || strcmp(argv[2], "conclude-refusal-async") == 0)) {
        if (!read_boolean(connection, 0)) goto cleanup;
        if (strcmp(argv[2], "conclude-refusal-async") == 0) {
            if (!conclude_async(connection, &refusal, &error, false)) goto cleanup;
        } else {
            MmsConnection_conclude(connection, &error);
        }
        printf("CONCLUDE REFUSED error=%d open=%d\n", error, !atomic_load(&closed));
        if (error != MMS_ERROR_CONCLUDE_REJECTED || atomic_load(&closed) || !read_boolean(connection, 0)) goto cleanup;
        goto conclude;
    }
    if (argc == 3) {
        if (strcmp(argv[2], "octets") == 0) {
            if (!octet_scenario(connection)) goto cleanup;
        } else if (strcmp(argv[2], "floats") == 0) {
            if (!float_scenario(connection)) goto cleanup;
        } else if (!type_scenario(connection)) goto cleanup;
        goto conclude;
    }
    MmsServerIdentity *identity = MmsConnection_identify(connection, &error);
    int valid = error == MMS_ERROR_NONE && identity && identity->vendorName &&
        strcmp(identity->vendorName, "open-libiec61850") == 0;
    printf("IDENTIFY error=%d ok=%d\n", error, valid);
    if (identity) MmsServerIdentity_destroy(identity);
    if (!valid) goto cleanup;

    LinkedList domains = MmsConnection_getDomainNames(connection, &error);
    valid = error == MMS_ERROR_NONE && domains && LinkedList_size(domains) == 1 &&
        strcmp((char *) LinkedList_getData(LinkedList_getNext(domains)), "DemoIEDLD0") == 0;
    printf("DOMAINS error=%d ok=%d\n", error, valid);
    if (domains) LinkedList_destroy(domains);
    if (!valid || !read_boolean(connection, 0)) goto cleanup;

    MmsValue *value = MmsValue_newBoolean(true);
    if (!value) goto cleanup;
    MmsDataAccessError access = MmsConnection_writeVariable(connection, &error,
        "DemoIEDLD0", "LLN0$CF$Cfg$setVal", value);
    MmsValue_delete(value);
    printf("WRITE error=%d access=%d\n", error, access);
    if (error != MMS_ERROR_NONE || access != DATA_ACCESS_ERROR_SUCCESS ||
        !read_boolean(connection, 1)) goto cleanup;

    value = MmsConnection_readVariable(connection, &error, "DemoIEDLD0", "LLN0$CF$missing$setVal");
    valid = error == MMS_ERROR_NONE && value && MmsValue_getType(value) == MMS_DATA_ACCESS_ERROR &&
        MmsValue_getDataAccessError(value) == DATA_ACCESS_ERROR_OBJECT_NONE_EXISTENT;
    printf("MISSING error=%d ok=%d\n", error, valid);
    if (value) MmsValue_delete(value);
    if (!valid) goto cleanup;

conclude:
    if (argc == 3 && strcmp(argv[2], "conclude-refusal-async") == 0) {
        if (!conclude_async(connection, &refusal, &error, true)) goto cleanup;
    } else {
        MmsConnection_conclude(connection, &error);
    }
    printf("CONCLUDE error=%d\n", error);
    if (error != MMS_ERROR_NONE) goto cleanup;
    uint64_t deadline = Hal_getMonotonicTimeInMs() + 5000;
    while (!atomic_load(&closed) && Hal_getMonotonicTimeInMs() < deadline) Thread_sleep(1);
    if (!atomic_load(&closed)) { puts("RELEASE timeout"); goto cleanup; }
    puts("UPSTREAM CLIENT COMPLETE: conclude and connection closed");
    result = 0;
cleanup:
    MmsConnection_close(connection);
    MmsConnection_destroy(connection);
    return result;
}
