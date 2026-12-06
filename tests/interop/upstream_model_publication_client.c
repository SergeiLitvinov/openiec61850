/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original comparison client: public upstream API only, separately linked. */
#include "upstream_publication_profile.h"
#include "iec61850_client.h"
#include "mms_client_connection.h"
#include "mms_type_spec.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int contains(LinkedList list, const char *name)
{
    for (LinkedList node = LinkedList_getNext(list); node; node = LinkedList_getNext(node))
        if (!strcmp((const char *)LinkedList_getData(node), name)) return 1;
    return 0;
}
static void value(MmsValue *v, unsigned phase)
{
    assert(v);
    if (phase == 1 || phase == 3) {
        assert(MmsValue_getType(v) == MMS_BOOLEAN && MmsValue_getBoolean(v) == (phase == 1));
    } else {
        assert(MmsValue_getType(v) == MMS_INTEGER && MmsValue_toInt32(v) == (phase == 2 ? 7 : -9));
    }
}
static void refused_mutations(IedConnection connection)
{
    MmsConnection mms = IedConnection_getMmsConnection(connection);
    MmsError error = MMS_ERROR_NONE;
    MmsValue *candidate = MmsValue_newIntegerFromInt32(99);
    assert(candidate);
    MmsConnection_writeVariable(mms, &error, "LD", "GGIO1$ST$value", candidate);
    MmsValue_delete(candidate);
    assert(error == MMS_ERROR_ACCESS_OBJECT_ACCESS_DENIED);

    IedClientError ied = IED_ERROR_OK;
    LinkedList members = LinkedList_create();
    assert(members);
    LinkedList_add(members, (void *)"LD/GGIO1.value[ST]");
    IedConnection_createDataSet(connection, &ied, "LD/LLN0.denied", members);
    LinkedList_destroyStatic(members);
    assert(ied == IED_ERROR_ACCESS_DENIED);
    assert(!IedConnection_deleteDataSet(connection, &ied, "LD/LLN0.set"));
    assert(ied == IED_ERROR_ACCESS_DENIED);

    LinkedList names = MmsConnection_getDomainVariableListNames(mms, &error, "LD");
    assert(error == MMS_ERROR_NONE && names && LinkedList_size(names) == 2 && contains(names, "LLN0$live"));
    assert(contains(names, "LLN0$set"));
    LinkedList_destroy(names);
}
static void check_array(MmsConnection connection, const char *item, int first, int last)
{
    MmsError error = MMS_ERROR_NONE;
    MmsValue *array = MmsConnection_readVariable(connection, &error, "LD", item);
    assert(error == MMS_ERROR_NONE && array && MmsValue_getType(array) == MMS_ARRAY && MmsValue_getArraySize(array) == 3);
    assert(MmsValue_toInt32(MmsValue_getElement(array, 0)) == first);
    assert(MmsValue_toInt32(MmsValue_getElement(array, 1)) == 2);
    assert(MmsValue_toInt32(MmsValue_getElement(array, 2)) == last);
    MmsValue_delete(array);
}
static MmsError define_selection(MmsConnection connection, const char *name, char *item, bool overlap, bool branch)
{
    MmsError error = MMS_ERROR_NONE;
    LinkedList members = LinkedList_create();
    assert(members);
    MmsVariableAccessSpecification *first =
        MmsVariableAccessSpecification_createAlternateAccess("LD", item, 2, NULL);
    MmsVariableAccessSpecification *second =
        MmsVariableAccessSpecification_createAlternateAccess("LD", item, overlap ? 2 : 0, NULL);
    assert(first && second);
    LinkedList_add(members, first);
    if (!branch) LinkedList_add(members, second);
    MmsConnection_defineNamedVariableList(connection, &error, "LD", name, members);
    /* The public create API borrows these literal strings. */
    free(first);
    free(second);
    LinkedList_destroyStatic(members);
    return error;
}
static void submit_selection(MmsConnection connection, const char *name, LinkedList values, bool allowed, int count)
{
    MmsError error = MMS_ERROR_NONE;
    LinkedList results = NULL;
    MmsConnection_writeNamedVariableList(connection, &error, false, "LD", name, values, &results);
    if (!allowed) {
        assert(error == MMS_ERROR_ACCESS_OBJECT_ACCESS_DENIED && results == NULL);
    } else {
        assert(error == MMS_ERROR_NONE && results && LinkedList_size(results) == count);
        for (LinkedList node = LinkedList_getNext(results); node; node = LinkedList_getNext(node))
            assert(MmsValue_getDataAccessError(LinkedList_getData(node)) == DATA_ACCESS_ERROR_SUCCESS);
        LinkedList_destroyDeep(results, (LinkedListValueDeleteFunction)MmsValue_delete);
    }
    LinkedList_destroyDeep(values, (LinkedListValueDeleteFunction)MmsValue_delete);
}
static void write_selected_elements(MmsConnection connection, bool overlap, bool branch, bool enabled)
{
    const char *name = "LLN0$selected";
    if (branch) name = overlap ? "LLN0$branchOverlap" : "LLN0$branch";
    MmsError error = define_selection(connection, name, "GGIO1$ST$array", overlap, branch);
    if (branch && !enabled) {
        assert(error == MMS_ERROR_ACCESS_OBJECT_ACCESS_DENIED);
        check_array(connection, "GGIO1$ST$array", 1, 3);
        return;
    }
    assert(error == MMS_ERROR_NONE);
    LinkedList values = LinkedList_create();
    assert(values);
    if (branch) {
        MmsValue *structure = MmsValue_createEmptyStructure(2);
        assert(structure);
        MmsValue_setElement(structure, 0, MmsValue_newIntegerFromInt32(overlap ? 33 : 32));
        MmsValue_setElement(structure, 1, MmsValue_newIntegerFromInt32(overlap ? 13 : 12));
        LinkedList_add(values, structure);
    } else {
        LinkedList_add(values, MmsValue_newIntegerFromInt32(overlap ? 31 : 30));
        LinkedList_add(values, MmsValue_newIntegerFromInt32(overlap ? 11 : 10));
    }
    submit_selection(connection, name, values, enabled && !overlap, branch ? 1 : 2);
    check_array(connection, "GGIO1$ST$array", enabled ? (branch ? 12 : 10) : 1,
                enabled ? (branch ? 32 : 30) : 3);
    assert(MmsConnection_deleteNamedVariableList(connection, &error, "LD", name));
    assert(error == MMS_ERROR_NONE);
}
static void inspect(IedConnection connection, unsigned phase)
{
    MmsConnection mms = IedConnection_getMmsConnection(connection);
    MmsError error = MMS_ERROR_NONE;
    MmsVariableSpecification *schema = MmsConnection_getVariableAccessAttributes(mms, &error, "LD", "GGIO1$ST$value");
    assert(error == MMS_ERROR_NONE && schema);
    if (phase == 1 || phase == 3) assert(MmsVariableSpecification_getType(schema) == MMS_BOOLEAN);
    else assert(MmsVariableSpecification_getType(schema) == MMS_INTEGER &&
        MmsVariableSpecification_getSize(schema) == (phase == 2 ? 16 : 32));
    MmsVariableSpecification_destroy(schema);
    IedClientError ied = IED_ERROR_OK;
    MmsValue *v = IedConnection_readObject(connection, &ied, "LD/GGIO1.value", IEC61850_FC_ST);
    assert(ied == IED_ERROR_OK); value(v, phase); MmsValue_delete(v);
    LinkedList domains = MmsConnection_getDomainNames(mms, &error);
    assert(error == MMS_ERROR_NONE && domains && LinkedList_size(domains) == (phase == 4 ? 2 : 1));
    assert(contains(domains, "LD") && (phase != 4 || contains(domains, "LD2")));
    LinkedList_destroy(domains);
    LinkedList names = MmsConnection_getDomainVariableNames(mms, &error, "LD");
    assert(error == MMS_ERROR_NONE && names && LinkedList_size(names) == (phase <= 2 ? 3 : 2));
    assert(contains(names, "GGIO1$ST$value"));
    assert(contains(names, "GGIO1$ST$extra") == (phase == 2));
    LinkedList_destroy(names);
    bool deletable = false;
    LinkedList directory = IedConnection_getDataSetDirectory(connection, &ied, "LD/LLN0.set", &deletable);
    assert(ied == IED_ERROR_OK && directory && LinkedList_size(directory) == 1 && deletable);
    assert(contains(directory, "LD/GGIO1.value[ST]"));
    LinkedList_destroy(directory);
    MmsValue *data = MmsConnection_readNamedVariableListValues(mms, &error, "LD", "LLN0$set", true);
    assert(error == MMS_ERROR_NONE && data && MmsValue_getType(data) == MMS_ARRAY && MmsValue_getArraySize(data) == 1);
    value(MmsValue_getElement(data, 0), phase); MmsValue_delete(data);
    printf("CLIENT PHASE %u PASS domains=%u variables=%u\n", phase, phase == 4 ? 2 : 1, phase <= 2 ? 3 : 2);
    fflush(stdout);
}
int main(int argc, char **argv)
{
    if (argc != 2 && (argc != 3 || strcmp(argv[2], "--default-selection"))) return 2;
    const bool enable_selection = argc == 2;
    char *end = NULL;
    long port = strtol(argv[1], &end, 10);
    if (*end || port < 1024 || port > 65535) return 2;
    IedConnection connection = IedConnection_create();
    IedClientError error = IED_ERROR_OK;
    IedConnection_connect(connection, &error, "127.0.0.1", (int)port);
    check_publication_profile(connection,0);
    assert(error == IED_ERROR_OK);
    LinkedList members = LinkedList_create();
    assert(members); LinkedList_add(members, (void *)"LD/GGIO1.value[ST]");
    IedConnection_createDataSet(connection, &error, "LD/LLN0.set", members);
    LinkedList_destroyStatic(members); assert(error == IED_ERROR_OK);
    MmsConnection mms = IedConnection_getMmsConnection(connection);
    write_selected_elements(mms, false, false, enable_selection);
    if (enable_selection) write_selected_elements(mms, true, false, true);
    write_selected_elements(mms, false, true, enable_selection);
    if (enable_selection) write_selected_elements(mms, true, true, true);
    char *live = "GGIO1$ST$live", *list = "LLN0$live";
    assert(define_selection(mms, list, live, false, false) == MMS_ERROR_NONE);
    for (unsigned phase = 1; phase <= 4; ++phase) {
        check_array(mms, live, 1, 3);
        bool allowed = enable_selection && phase != 2;
        LinkedList values = LinkedList_create();
        LinkedList_add(values, MmsValue_newIntegerFromInt32(30 + phase));
        LinkedList_add(values, MmsValue_newIntegerFromInt32(10 + phase));
        submit_selection(mms, list, values, allowed, 2);
        check_array(mms, live, allowed ? 10 + phase : 1, allowed ? 30 + phase : 3);
        if (phase == 2) refused_mutations(connection);
        inspect(connection, phase);
        assert(getchar() == '\n'); /* Supervisor releases only after the server's explicit commit marker. */
    }
    IedConnection_destroy(connection);
    puts("UPSTREAM PUBLICATION PASS connections=1 phases=4");
    return 0;
}
