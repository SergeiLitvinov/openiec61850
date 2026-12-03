/* Project-authored public-API fixture. External upstream implementation is not vendored. */
#include "iec61850_server.h"
#include "iec61850_dynamic_model.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct settings {
    IedServer server;
    DataAttribute *sg, *se;
    DataAttribute *vector_sg, *vector_se, *profile_sg, *profile_se;
    MmsValue *vector_value, *profile_value;
    int32_t groups[2];
    int32_t vectors[2][3], gains[2];
    bool enabled[2];
    bool deny_select;
    unsigned activations, confirmations;
};
static void update_group(struct settings *state, uint8_t group, bool editing)
{
    int index = group - 1;
    IedServer_updateInt32AttributeValue(state->server, editing ? state->se : state->sg, state->groups[index]);
    for (int i = 0; i < 3; i++)
        MmsValue_setInt32(MmsValue_getElement(state->vector_value, i), state->vectors[index][i]);
    MmsValue_setInt32(MmsValue_getElement(state->profile_value, 0), state->gains[index]);
    MmsValue_setBoolean(MmsValue_getElement(state->profile_value, 1), state->enabled[index]);
    IedServer_updateAttributeValue(state->server, editing ? state->vector_se : state->vector_sg, state->vector_value);
    IedServer_updateAttributeValue(state->server, editing ? state->profile_se : state->profile_sg, state->profile_value);
}
static DataAttribute *create_profile(DataObject *object, FunctionalConstraint fc)
{
    DataAttribute *root = DataAttribute_create("setVal", (ModelNode*) object, IEC61850_CONSTRUCTED, fc, 0, 0, 0);
    if (!root || !DataAttribute_create("gain", (ModelNode*) root, IEC61850_INT32, fc, 0, 0, 0) ||
        !DataAttribute_create("enabled", (ModelNode*) root, IEC61850_BOOLEAN, fc, 0, 0, 0)) return NULL;
    return root;
}
static bool select_edit(void *parameter, SettingGroupControlBlock *control,
                        uint8_t group, ClientConnection connection)
{
    (void) control; (void) connection;
    struct settings *state = parameter;
    if (state->deny_select || group < 1 || group > 2) return false;
    update_group(state, group, true);
    return true;
}
static bool activate(void *parameter, SettingGroupControlBlock *control,
                     uint8_t group, ClientConnection connection)
{
    (void) control; (void) connection;
    struct settings *state = parameter;
    if (group < 1 || group > 2) return false;
    update_group(state, group, false);
    state->activations++;
    return true;
}
static void confirm(void *parameter, SettingGroupControlBlock *control, uint8_t group)
{
    (void) control;
    struct settings *state = parameter;
    if (group >= 1 && group <= 2) {
        state->confirmations++;
        state->groups[group - 1] = MmsValue_toInt32(IedServer_getAttributeValue(state->server, state->se));
        MmsValue *vector = IedServer_getAttributeValue(state->server, state->vector_se);
        MmsValue *profile = IedServer_getAttributeValue(state->server, state->profile_se);
        for (int i = 0; i < 3; i++) state->vectors[group - 1][i] = MmsValue_toInt32(MmsValue_getElement(vector, i));
        state->gains[group - 1] = MmsValue_toInt32(MmsValue_getElement(profile, 0));
        state->enabled[group - 1] = MmsValue_getBoolean(MmsValue_getElement(profile, 1));
    }
}
int main(int argc, char **argv)
{
    if (argc < 2 || argc > 4) return 2;
    const char *mode = argc >= 3 ? argv[2] : "normal";
    bool stable_aggregate = strcmp(mode, "aggregate-stable") == 0;
    bool expire = strcmp(mode, "expire-stage") == 0 || strcmp(mode, "expire-confirm") == 0;
    bool deny = strcmp(mode, "deny-select") == 0;
    bool takeover = strcmp(mode, "takeover-stage") == 0 ||
                    strcmp(mode, "takeover-confirm") == 0 ||
                    strcmp(mode, "takeover-release") == 0;
    bool loss = strcmp(mode, "lost-confirm-ack") == 0 || strcmp(mode, "lost-release-ack") == 0;
    bool aggregate = strcmp(mode, "aggregate-confirm") == 0 || strcmp(mode, "aggregate-release") == 0 ||
        strcmp(mode, "aggregate-expire-confirm") == 0 || strcmp(mode, "aggregate-lost-confirm-ack") == 0 ||
        strcmp(mode, "aggregate-lost-release-ack") == 0;
    bool pressure = strcmp(mode, "pressure-preflight") == 0 || strcmp(mode, "pressure-first") == 0 ||
        strcmp(mode, "pressure-middle") == 0;
    if (!expire && !deny && !takeover && !loss && !aggregate && !pressure && !stable_aggregate && strcmp(mode, "normal") != 0) return 2;
    char *end = NULL;
    long port = strtol(argv[1], &end, 10);
    if (*end != '\0' || port < 1024 || port > 65535) return 2;
    IedModel *model = IedModel_create("Peer");
    if (!model) return 3;
    LogicalDevice *device = LogicalDevice_create("LD0", model);
    LogicalNode *node = device ? LogicalNode_create("LLN0", device) : NULL;
    DataObject *object = node ? DataObject_create("Setting", (ModelNode*) node, 0) : NULL;
    struct settings state = { .groups = {11, 22}, .vectors = {{11, 12, 13}, {21, 22, 23}},
        .gains = {5, 9}, .enabled = {false, true}, .deny_select = deny };
    if (object) {
        state.sg = DataAttribute_create("setVal", (ModelNode*) object, IEC61850_INT32, IEC61850_FC_SG, 0, 0, 0);
        state.se = DataAttribute_create("setVal", (ModelNode*) object, IEC61850_INT32, IEC61850_FC_SE, 0, 0, 0);
    }
    DataObject *vector = node ? DataObject_create("Vector", (ModelNode*) node, 0) : NULL;
    DataObject *profile = node ? DataObject_create("Profile", (ModelNode*) node, 0) : NULL;
    if (vector) {
        state.vector_sg = DataAttribute_create("setVal", (ModelNode*) vector, IEC61850_INT32, IEC61850_FC_SG, 0, 3, 0);
        state.vector_se = DataAttribute_create("setVal", (ModelNode*) vector, IEC61850_INT32, IEC61850_FC_SE, 0, 3, 0);
    }
    if (profile) {
        state.profile_sg = create_profile(profile, IEC61850_FC_SG);
        state.profile_se = create_profile(profile, IEC61850_FC_SE);
    }
    SettingGroupControlBlock *control = node ? SettingGroupControlBlock_create(node, 2, 2) : NULL;
    if (!state.sg || !state.se || !state.vector_sg || !state.vector_se ||
        !state.profile_sg || !state.profile_se || !control) { IedModel_destroy(model); return 3; }
    IedServerConfig config = IedServerConfig_create();
    if (!config) { IedModel_destroy(model); return 3; }
    if (argc == 4) {
        if (!strcmp(argv[3], "1")) IedServerConfig_setEdition(config, IEC_61850_EDITION_1);
        else if (!strcmp(argv[3], "2")) IedServerConfig_setEdition(config, IEC_61850_EDITION_2);
        else if (!strcmp(argv[3], "2.1")) IedServerConfig_setEdition(config, IEC_61850_EDITION_2_1);
        else { IedServerConfig_destroy(config); IedModel_destroy(model); return 2; }
    }
    state.server = IedServer_createWithConfig(model, NULL, config);
    IedServerConfig_destroy(config);
    if (!state.server) { IedModel_destroy(model); return 3; }
    /* Positive compound native exchanges must not race the one-second expiry fixture.
     * The public model field controls subsequent selections; expiry modes retain baseline. */
    if (stable_aggregate) control->resvTms = 30;
    MmsValue *initial_vector = IedServer_getAttributeValue(state.server, state.vector_sg);
    MmsValue *initial_profile = IedServer_getAttributeValue(state.server, state.profile_sg);
    state.vector_value = initial_vector ? MmsValue_clone(initial_vector) : NULL;
    state.profile_value = initial_profile ? MmsValue_clone(initial_profile) : NULL;
    if (!state.vector_value || !state.profile_value) {
        MmsValue_delete(state.vector_value); MmsValue_delete(state.profile_value);
        IedServer_destroy(state.server); IedModel_destroy(model); return 3;
    }
    IedServer_setEditSettingGroupChangedHandler(state.server, control, select_edit, &state);
    IedServer_setActiveSettingGroupChangedHandler(state.server, control, activate, &state);
    IedServer_setEditSettingGroupConfirmationHandler(state.server, control, confirm, &state);
    IedServer_setWriteAccessPolicy(state.server, IEC61850_FC_SE, ACCESS_POLICY_ALLOW);
    update_group(&state, 2, false);
    update_group(&state, 1, true);
    IedServer_setLocalIpAddress(state.server, "127.0.0.1");
    IedServer_start(state.server, (int) port);
    int result = IedServer_isRunning(state.server) ? 0 : 4;
    if (!result) {
        printf("LISTENING 127.0.0.1:%ld\n", port); fflush(stdout);
        (void) getchar();
        IedServer_stop(state.server);
        printf("SGCB callbacks activate=%u confirm=%u\n", state.activations, state.confirmations);
    }
    IedServer_destroy(state.server);
    MmsValue_delete(state.vector_value); MmsValue_delete(state.profile_value);
    IedModel_destroy(model);
    return result;
}
