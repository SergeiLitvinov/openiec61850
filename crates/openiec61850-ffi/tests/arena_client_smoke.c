/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#include "openiec61850.h"
#include <assert.h>
#include <stddef.h>
#include <string.h>

_Alignas(max_align_t) static unsigned char arena[65536];
_Alignas(max_align_t) static unsigned char model_arena[65536];
_Alignas(max_align_t) static unsigned char journal_arena[65536];
_Alignas(max_align_t) static unsigned char report_outbox[8192];
_Alignas(max_align_t) static unsigned char report_scheduler[4096];
_Alignas(max_align_t) static unsigned char candidate_workspace[8192];
_Alignas(max_align_t) static unsigned char server_rcb[16384];
_Alignas(max_align_t) static unsigned char snapshot_workspace[8192];
_Alignas(max_align_t) static unsigned char event_workspace[8192];
_Alignas(max_align_t) static unsigned char event_group_workspace[16384];
_Alignas(max_align_t) static unsigned char log_control[1024];
_Alignas(max_align_t) static unsigned char lcb_service[4096];
_Alignas(max_align_t) static unsigned char lcb_group_workspace[65536];
_Alignas(max_align_t) static unsigned char lcb_catalog_workspace[65536];
_Alignas(max_align_t) static unsigned char reconfiguration_workspace[65536];
static size_t calls;
static ptrdiff_t receive_bytes(void *context, uint8_t *out, size_t capacity)
{
    (void)context; (void)out; (void)capacity; ++calls;
    return -1;
}
static ptrdiff_t transmit_bytes(void *context, const uint8_t *input, size_t length)
{
    (void)context; (void)input; ++calls;
    return length != 0 ? 1 : 0;
}
int main(void)
{
    {
        OpenIec61850SclDataSetPlanConfig config = {0};
        OpenIec61850SclDataSetPlanInput input = {0};
        OpenIec61850SclDataSetPlanResult result = {0};
        OpenIec61850SclDataSetPlan *plan = NULL;
        OpenIec61850ArenaNamedListIdentity identity = {0};
        size_t required = 77;
        assert(openiec61850_scl_data_set_plan_config_default(&config) == 0);
        assert(config.maximum_members == 1024);
        result.diagnostic = 77;
        assert(openiec61850_scl_data_set_plan_create(config, input, &plan, &result) == 1);
        assert(plan == NULL && result.diagnostic == 77);
        assert(openiec61850_scl_data_set_plan_copy(plan, 0, 0, NULL, 0, &required) == 1);
        assert(required == 77);
        assert(openiec61850_arena_model_install_scl_data_set_plan(arena, sizeof(arena), plan, &identity) == 1);
        openiec61850_scl_data_set_plan_destroy(plan);
        {
            const uint8_t xml[] = "<SCL xmlns=\"http://www.iec.ch/61850/2003/SCL\" version=\"2007\" revision=\"A\"><Header id=\"native-plan\"/><IED name=\"I\"><AccessPoint name=\"A\"><Server><LDevice inst=\"LD\"><LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"L\"><DataSet name=\"events\"><FCDA ldInst=\"LD\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"stVal\" fc=\"ST\"/></DataSet></LN0></LDevice></Server></AccessPoint></IED><DataTypeTemplates><LNodeType id=\"L\" lnClass=\"LLN0\"><DO name=\"Mod\" type=\"T\"/></LNodeType><DOType id=\"T\" cdc=\"SPS\"><DA name=\"stVal\" bType=\"BOOLEAN\" fc=\"ST\"/></DOType></DataTypeTemplates></SCL>";
            uint8_t copied[256] = {0xa5};
            input.xml = (OpenIec61850Bytes){xml, sizeof(xml) - 1};
            input.ied = (OpenIec61850Bytes){(const uint8_t*) "I", 1};
            input.access_point = (OpenIec61850Bytes){(const uint8_t*) "A", 1};
            input.reference = (OpenIec61850Bytes){(const uint8_t*) "ILD/LLN0$events", 15};
            input.vendor = input.model = input.revision = input.ied;
            assert(openiec61850_scl_data_set_plan_create(config, input, &plan, &result) == 0);
            assert(plan != NULL && result.diagnostic == 0 && result.members == 1);
            assert(openiec61850_scl_data_set_plan_copy(plan, 1, 0, copied, sizeof(copied), &required) == 0);
            assert(required == result.definition_bytes && copied[0] == 0xa0);
            copied[0] = 0xa5;
            assert(openiec61850_scl_data_set_plan_copy(plan, 2, 0, copied, 1, &required) == 5);
            assert(required > 1 && copied[0] == 0xa5);
            assert(openiec61850_scl_data_set_plan_copy(plan, 2, 0, copied, sizeof(copied), &required) == 0);
            assert(openiec61850_arena_model_install_scl_data_set_plan(arena, sizeof(arena), plan, &identity) == 6);
            openiec61850_scl_data_set_plan_destroy(plan);
        }
    }
    {
        const uint8_t xml[] = "<SCL xmlns=\"http://www.iec.ch/61850/2003/SCL\" version=\"2007\" revision=\"A\"><Header id=\"inspection\"/><DataTypeTemplates><LNodeType id=\"LN\" lnClass=\"LLN0\"><DO name=\"Mod\" type=\"T\"/></LNodeType><DOType id=\"T\" cdc=\"SPS\"><DA name=\"stVal\" bType=\"BOOLEAN\" fc=\"ST\"/></DOType><DOType id=\"unused\" cdc=\"SPS\"><DA name=\"bad\" bType=\"VendorUnknown\" fc=\"ST\"/></DOType></DataTypeTemplates></SCL>";
        OpenIec61850SclInspectionConfig config = {0};
        OpenIec61850SclTypes *types = NULL;
        OpenIec61850SclTypesResult result = {0};
        OpenIec61850SclInspectionInfo info = {0};
        OpenIec61850SclPathResult path = {0};
        OpenIec61850SclTypeDiagnostic diagnostic = {0};
        OpenIec61850SclPathComponent components[2] = {
            {{(const uint8_t *)"Mod", 3}, 0, 0},
            {{(const uint8_t *)"stVal", 5}, 0, 0}
        };
        OpenIec61850Bytes fc = {(const uint8_t *)"ST", 2};
        config.types.core.edition = 2;
        config.types.core.max_document_octets = 8192;
        config.types.core.max_depth = 16;
        config.types.core.max_attributes = 16;
        config.types.core.max_name_octets = 128;
        config.types.core.max_text_octets = 1024;
        config.types.core.max_ieds = 8;
        config.types.core.max_substations = 8;
        config.types.core.max_connected_ap_references = 8;
        config.types.document_kind = 1;
        config.types.max_array_count = 8;
        config.types.max_types_per_kind = 8;
        config.types.max_members = 32;
        config.types.max_initial_values = 8;
        config.max_diagnostics = 32; config.max_work = 10000;
        assert(openiec61850_scl_types_create(config.types, xml, sizeof(xml) - 1, &types, &result) == 3);
        assert(types == NULL);
        assert(openiec61850_scl_types_create_inspection(config, xml, sizeof(xml) - 1, NULL, &types, &result) == 0);
        assert(openiec61850_scl_types_inspection_info(types, &info) == 0);
        assert(info.profile == 1 && info.diagnostics != 0);
        assert(openiec61850_scl_types_resolve_with_fc(types, 0, components, 2, fc, &path) == 0);
        assert(path.diagnostic == 0 && path.node_index != SIZE_MAX);
        assert(openiec61850_scl_types_node_diagnostic(types, path.node_index, &diagnostic) == 0);
        assert(diagnostic.has_source == 1 && diagnostic.diagnostic == 0);
        assert(openiec61850_scl_types_diagnostic(types, 0, &diagnostic) == 0);
        assert(diagnostic.diagnostic == 203);
        openiec61850_scl_types_destroy(types);
    }
    {
        const uint8_t input[] = {0xa2, 6, 0x83, 1, 1, 0x85, 1, 42};
        OpenIec61850DataTreeConfig config = {1024, 8, 32, 1024};
        OpenIec61850DataTreeResult result = {0};
        OpenIec61850DataTreeNode nodes[4] = {{0}};
        nodes[3].kind = 99;
        assert(openiec61850_mms_data_tree_decode(config, input, sizeof(input), NULL, 0, &result) == 5);
        assert(result.roots == 1 && result.nodes == 3 && result.diagnostic == 0);
        assert(openiec61850_mms_data_tree_decode(config, input, sizeof(input), nodes, 4, &result) == 0);
        assert(nodes[0].kind == 2 && nodes[0].first_child == 1 && nodes[0].children == 2);
        assert(nodes[1].parent == 0 && nodes[1].next_sibling == 2 && nodes[1].unsigned_value == 1);
        assert(nodes[2].kind == 5 && nodes[2].integer == 42 && nodes[3].kind == 99);
        assert(openiec61850_mms_data_forest_decode(config, input + 2, sizeof(input) - 2, nodes, 4, &result) == 0);
        assert(result.roots == 2 && result.nodes == 2 && nodes[0].parent == SIZE_MAX && nodes[0].next_sibling == 1);
        assert(openiec61850_mms_data_forest_decode(config, NULL, 0, NULL, 0, &result) == 0);
        assert(result.roots == 0 && result.nodes == 0);
    }
    {
        const uint8_t fields[] = {3, 10};
        OpenIec61850L2Config config = {0};
        OpenIec61850L2Subscriber *subscriber = NULL;
        config.protocol = 2; config.destination[0] = 1; config.app_id = 1;
        config.vlan_id = UINT16_MAX; config.revision = 1; config.sample_count_wrap = 65536;
        config.identifier = (OpenIec61850Bytes){(const uint8_t *)"stream", 6};
        config.sample_types = (OpenIec61850Bytes){fields, sizeof(fields)};
        assert(openiec61850_l2_subscriber_create_with_sv_encoding(config, OPENIEC61850_SV_NUMERIC_FIXED, 0, &subscriber) == 0);
        {
            OpenIec61850L2Subscriber *sentinel = subscriber;
            OpenIec61850SclMulticastPolicy policy = {0};
            config.protocol = 1;
            assert(openiec61850_l2_subscriber_create_with_sv_encoding(config, OPENIEC61850_SV_NUMERIC_BER, 0, &sentinel) == 1);
            assert(sentinel == subscriber);
            assert(openiec61850_l2_subscriber_create_from_scl_with_sv_encoding(NULL, policy, UINT32_MAX, 0, &sentinel) == 1);
            assert(sentinel == subscriber);
        }
        openiec61850_l2_subscriber_destroy(subscriber);
    }
    {
        OpenIec61850ArenaReportOutboxLayout space = {0};
        OpenIec61850ArenaLogState state = {0};
        OpenIec61850ArenaEventGroup group = {0};
        OpenIec61850ArenaModelPolicy policy = {0};
        {
            OpenIec61850ArenaLcbEndpoint endpoint = {0};
            OpenIec61850ArenaJournalBinding journal = {0};
            assert(openiec61850_arena_lcb_service_layout(16, &space) == 0);
            assert(space.bytes <= sizeof(lcb_service) && space.alignment <= _Alignof(max_align_t));
            assert(openiec61850_arena_lcb_service_init(lcb_service, sizeof(lcb_service), 16) == 0);
            endpoint.arena = lcb_service; endpoint.length = sizeof(lcb_service);
            {
                OpenIec61850ArenaLcbMetadataConfig metadata = {16, 0, 3};
                assert(openiec61850_arena_lcb_service_metadata(lcb_service, sizeof(lcb_service), metadata) == 0);
                metadata.permissions = 4;
                assert(openiec61850_arena_lcb_service_metadata(lcb_service, sizeof(lcb_service), metadata) == 1);
                metadata.maximum_entry_id = 0; metadata.permissions = 0;
                assert(openiec61850_arena_lcb_service_metadata(lcb_service, sizeof(lcb_service), metadata) == 0);
            }
            assert(openiec61850_arena_server_dispatch_lcb_model(arena, sizeof(arena), 1, arena, sizeof(arena), policy, endpoint, journal) == 1);
            { OpenIec61850ArenaLcbMetadataConfig metadata = {0};
              assert(openiec61850_arena_lcb_service_rebind(endpoint, journal, 1, 2, metadata) == 1); }
            assert(openiec61850_arena_server_dispatch_event_group_lcb(arena, sizeof(arena), 1, arena, sizeof(arena), policy, group, endpoint, journal) == 1);
            assert(openiec61850_arena_lcb_service_deinit(lcb_service, sizeof(lcb_service)) == 0);
        }
        assert(openiec61850_arena_log_control_layout(&space) == 0);
        assert(space.bytes <= sizeof(log_control) && space.alignment <= _Alignof(max_align_t));
        assert(openiec61850_arena_log_control_init(log_control, sizeof(log_control), 2, 0x40) == 0);
        assert(openiec61850_arena_log_control_configure(log_control, sizeof(log_control), 1, 1, 0x40) == 0);
        assert(openiec61850_arena_log_control_configure(log_control, sizeof(log_control), 2, 0, 0x10) == 6);
        assert(openiec61850_arena_log_control_state(log_control, sizeof(log_control), &state) == 0);
        assert(state.enabled == 1 && state.triggers == 0x40 && state.last_now == 1);
        {
            OpenIec61850ArenaLogSchedule schedule = {0};
            OpenIec61850ArenaLogSnapshot snapshot = {0};
            uint32_t committed = 77;
            assert(openiec61850_arena_log_control_configure(log_control, sizeof(log_control), 1, 0, 0x40) == 0);
            assert(openiec61850_arena_log_control_period(log_control, sizeof(log_control), 1, 5) == 0);
            assert(openiec61850_arena_log_control_configure(log_control, sizeof(log_control), 1, 1, 0x48) == 0);
            assert(openiec61850_arena_log_control_schedule(log_control, sizeof(log_control), &schedule) == 0);
            assert(schedule.period == 5 && schedule.armed == 1 && schedule.due == 6);
            assert(openiec61850_arena_log_control_poll_snapshot(arena, sizeof(arena), arena, sizeof(arena), 6, snapshot, &committed) == 1);
            assert(committed == 77);
            {
                _Alignas(max_align_t) unsigned char scheduler[8192];
                OpenIec61850ArenaLogPollResult poll = {77, 77};
                assert(openiec61850_arena_log_scheduler_layout(&space) == 0);
                assert(space.bytes <= sizeof(scheduler));
                assert(openiec61850_arena_log_scheduler_init(scheduler, sizeof(scheduler), 3) == 0);
                assert(openiec61850_arena_log_scheduler_poll(scheduler, sizeof(scheduler),
                    scheduler, sizeof(scheduler), 6, NULL, 0, &poll) == 1);
                assert(poll.selected == 77 && poll.index == 77);
                assert(openiec61850_arena_log_scheduler_deinit(scheduler, sizeof(scheduler)) == 0);
                {
                    OpenIec61850ArenaPublicationPollResult mixed = {0};
                    mixed.kind = 77;
                    assert(openiec61850_arena_publication_scheduler_layout(&space) == 0);
                    assert(space.bytes <= sizeof(scheduler));
                    assert(openiec61850_arena_publication_scheduler_init(scheduler, sizeof(scheduler), 3) == 0);
                    assert(openiec61850_arena_publication_scheduler_poll(scheduler, sizeof(scheduler),
                        scheduler, sizeof(scheduler), 6, NULL, 0, &mixed) == 1);
                    assert(mixed.kind == 77);
                    assert(openiec61850_arena_publication_scheduler_deinit(scheduler, sizeof(scheduler)) == 0);
                    {
                        OpenIec61850ArenaNamedListIdentity identity = {77, 77, 77};
                        OpenIec61850ArenaNamedLogSnapshot named = {0};
                        OpenIec61850ArenaListName name = {0};
                        name.scope = 3; name.item = (const uint8_t*) "set"; name.item_length = 3;
                        assert(openiec61850_arena_model_named_list_namespace(arena, sizeof(arena), 515) == 6);
                        assert(openiec61850_arena_model_named_list_identity(arena, sizeof(arena), name, 11, &identity) == 6);
                        assert(identity.namespace_ == 77);
                        {
                            OpenIec61850ArenaLcbEndpoint endpoint = {0};
                            OpenIec61850ArenaLcbCatalog catalog = {0};
                            OpenIec61850ArenaNamedSnapshotPublication publication = {0};
                            OpenIec61850ArenaServerRcbAssociation owner = {0};
                            OpenIec61850ArenaServerRcbSample sample = {0};
                            assert(openiec61850_arena_lcb_poll_named_snapshot(arena, sizeof(arena), endpoint, 5, named, &committed) == 1);
                            assert(openiec61850_arena_lcb_catalog_poll_named_snapshot(arena, sizeof(arena), endpoint, catalog, 5, named, &committed) == 6);
                            catalog.arena = arena; catalog.length = sizeof(arena);
                            assert(openiec61850_arena_lcb_catalog_poll_named_snapshot(arena, sizeof(arena), endpoint, catalog, 5, named, &committed) == 1);
                            assert(openiec61850_arena_server_rcb_sample_named_snapshot(arena, sizeof(arena), owner,
                                5, arena, sizeof(arena), publication, &sample) == 1);
                        }
                        assert(openiec61850_arena_log_control_poll_named_snapshot(arena, sizeof(arena),
                            arena, sizeof(arena), 5, named, &committed) == 1);
                    }
                }
            }
        }
        assert(openiec61850_arena_log_control_deinit(log_control, sizeof(log_control)) == 0);
        assert(openiec61850_arena_event_group_layout(2, &space) == 0);
        assert(space.bytes <= sizeof(event_group_workspace) && space.alignment <= _Alignof(max_align_t));
        assert(openiec61850_arena_event_group_init(event_group_workspace, sizeof(event_group_workspace), 2) == 0);
        group.arena = event_group_workspace; group.length = sizeof(event_group_workspace);
        assert(openiec61850_arena_server_dispatch_event_group(arena, sizeof(arena), 1, arena, sizeof(arena), policy, group, NULL, NULL) == 1);
        assert(openiec61850_arena_event_group_deinit(event_group_workspace, sizeof(event_group_workspace)) == 0);
        {
            OpenIec61850ArenaLcbGroupConfig config = {2, 1, 4, 4, 512};
            OpenIec61850ArenaLcbGroup controls = {0};
            assert(openiec61850_arena_lcb_group_layout(config, &space) == 0);
            assert(space.bytes <= sizeof(lcb_group_workspace) && space.alignment <= _Alignof(max_align_t));
            assert(openiec61850_arena_lcb_group_init(lcb_group_workspace, sizeof(lcb_group_workspace), config) == 0);
            controls.arena = lcb_group_workspace; controls.length = sizeof(lcb_group_workspace);
            assert(openiec61850_arena_server_dispatch_lcb_group_model(arena, sizeof(arena), 1, arena, sizeof(arena), policy, controls) == 1);
            assert(openiec61850_arena_lcb_group_deinit(lcb_group_workspace, sizeof(lcb_group_workspace)) == 0);
            assert(openiec61850_arena_lcb_catalog_group_layout(config, 4, &space) == 0);
            assert(space.bytes <= sizeof(lcb_group_workspace) && space.alignment <= _Alignof(max_align_t));
            assert(openiec61850_arena_lcb_catalog_group_init(lcb_group_workspace, sizeof(lcb_group_workspace), config, 4) == 0);
            assert(openiec61850_arena_server_dispatch_lcb_catalog_group_model(arena, sizeof(arena), 1, arena, sizeof(arena), policy, controls, NULL, 0) == 1);
            assert(openiec61850_arena_lcb_group_deinit(lcb_group_workspace, sizeof(lcb_group_workspace)) == 0);
        }

    }
    OpenIec61850ArenaClientConfig config = {1024, 512, 4, 100};
    OpenIec61850ArenaClientLayout layout = {0};
    OpenIec61850ArenaClientIo io = {NULL, receive_bytes, transmit_bytes};
    OpenIec61850ArenaClientEvent event = {0};
    OpenIec61850ArenaIdentity identity = {0};
    size_t before;
    assert(openiec61850_arena_client_layout(config, &layout) == 0);
    assert(layout.bytes <= sizeof(arena) && layout.alignment <= _Alignof(max_align_t));
    assert(openiec61850_arena_client_init(arena, sizeof(arena), config) == 0);
    assert(calls == 0);
    {
        size_t transmit_limit = 99;
        assert(openiec61850_arena_client_transmit_limit(arena, sizeof(arena), &transmit_limit) == 6);
        assert(transmit_limit == 99 && calls == 0);
    }
    {
        OpenIec61850ArenaRcbConfig rcb = {0};
        OpenIec61850ArenaRcbProgress progress = {0};
        rcb.class_ = 1;
        assert(openiec61850_arena_client_rcb_begin(arena, sizeof(arena), 1, 50, rcb, &progress) == 6);
        assert(openiec61850_arena_client_rcb_next(arena, sizeof(arena), 1, 10, &progress) == 6);
        assert(openiec61850_arena_client_rcb_accept(arena, sizeof(arena), 1, &progress) == 6);
        assert(openiec61850_arena_client_rcb_command(arena, sizeof(arena), 1, 1, 50, &progress) == 6);
        assert(openiec61850_arena_client_rcb_inspect(arena, sizeof(arena), &progress) == 6);
        assert(openiec61850_arena_client_rcb_end(arena, sizeof(arena), 1, &progress) == 6);
        {
            OpenIec61850ArenaSettingEngineering engineering = {0};
            OpenIec61850ArenaRcbMetadataConfig metadata = {2, 1024};
            OpenIec61850ArenaRcbMetadataProgress captured = {0};
            OpenIec61850ArenaReportConfig report = {1, 256, 2, 2, 512};
            unsigned char unused[8] = {0};
            assert(openiec61850_arena_client_rcb_engineering(arena, sizeof(arena), engineering) == 6);
            assert(openiec61850_arena_client_rcb_metadata_begin(arena, sizeof(arena), 1, 50, metadata, &captured) == 6);
            assert(openiec61850_arena_client_rcb_metadata_next(arena, sizeof(arena), 1, 10, &captured) == 6);
            assert(openiec61850_arena_client_rcb_metadata_accept(arena, sizeof(arena), 1, &captured) == 6);
            assert(openiec61850_arena_client_rcb_metadata_inspect(arena, sizeof(arena), &captured) == 6);
            assert(openiec61850_arena_client_rcb_report_init(arena, sizeof(arena), 1, unused, sizeof(unused), report) == 6);
        }
    }
    {
        OpenIec61850ArenaJournalConfig journal_config = {0, 4, 4, 64, 256};
        OpenIec61850ArenaJournalQuery query = {0};
        OpenIec61850ArenaJournalPage page = {0};
        OpenIec61850ArenaJournalEntry entries[4];
        OpenIec61850ArenaJournalVariable variables[4];
        unsigned char bytes[256];
        query.name.scope = 1;
        query.name.item = (const uint8_t *)"Log";
        query.name.item_length = 3;
        assert(openiec61850_arena_client_journal_request(arena, sizeof(arena), 10, 50, journal_config, query) == 6);
        assert(openiec61850_arena_client_take_journal(arena, sizeof(arena), 1, journal_config, entries, 4, variables, 4, bytes, sizeof(bytes), &page) == 6);
        assert(openiec61850_arena_client_take_journal(arena, sizeof(arena), 1, journal_config, entries, 4, variables, 4, arena, 1, &page) == 1);
        {
            OpenIec61850ArenaJournalScanConfig scan = {journal_config, 4, 8, 4096, 128, 256};
            OpenIec61850ArenaJournalScanProgress progress = {0};
            assert(openiec61850_arena_client_journal_scan_layout(config, scan, &layout) == 0);
            assert(layout.bytes <= sizeof(arena) && layout.alignment <= _Alignof(max_align_t));
            assert(openiec61850_arena_client_journal_scan_begin(arena, sizeof(arena), 1, 50, scan, query) == 6);
            assert(openiec61850_arena_client_journal_scan_next(arena, sizeof(arena), 1, 10, &progress) == 6);
            assert(openiec61850_arena_client_journal_scan_accept(arena, sizeof(arena), 1, &progress) == 6);
            assert(openiec61850_arena_client_journal_scan_inspect(arena, sizeof(arena), &progress) == 6);
            assert(openiec61850_arena_client_journal_scan_take(arena, sizeof(arena), entries, 4, variables, 4, bytes, sizeof(bytes), &page) == 6);
            assert(openiec61850_arena_client_journal_scan_end(arena, sizeof(arena), 0, &progress) == 6);
        }
    }
    assert(openiec61850_arena_client_poll(arena, sizeof(arena), io, 1, 0, &event) == 0);
    {
        OpenIec61850ArenaNameScanConfig scan_config = {3, 4, 64, 64, 2, 32};
        OpenIec61850ArenaNameScanProgress progress = {0};
        OpenIec61850ArenaNameQuery query = {8, 1, NULL, 0, 0, NULL, 0};
        OpenIec61850ArenaNamePage page = {0};
        assert(openiec61850_arena_client_name_scan_layout(config, scan_config, &layout) == 0);
        assert(layout.bytes <= sizeof(arena));
        assert(openiec61850_arena_client_name_scan_begin(arena, sizeof(arena), 1, 50, scan_config, query) == 6);
        assert(openiec61850_arena_client_name_scan_next(arena, sizeof(arena), 1, 10, &progress) == 6);
        assert(openiec61850_arena_client_name_scan_accept(arena, sizeof(arena), 1, &progress) == 6);
        assert(openiec61850_arena_client_name_scan_inspect(arena, sizeof(arena), &progress) == 6);
        assert(openiec61850_arena_client_name_scan_take(arena, sizeof(arena), NULL, 0, arena, 1, &page) == 1);
        assert(openiec61850_arena_client_name_scan_end(arena, sizeof(arena)) == 6);
        {
            OpenIec61850ArenaDiscoveryConfig model = {scan_config, 1, 256, 1024, 3, 4, 64, 64, 1024};
            OpenIec61850ArenaDiscoveryProgress model_progress = {0};
            OpenIec61850ArenaListName name = {0};
            OpenIec61850ArenaTypeInfo type = {0};
            size_t count = 99;
            query.object_class = 0;
            {
                OpenIec61850ArenaNameScanConfig domains = scan_config;
                domains.maximum_identifiers = 1;
                assert(openiec61850_arena_client_discovery_domains_layout(config, model, domains, &layout) == 0);
                assert(layout.bytes <= sizeof(arena));
                assert(openiec61850_arena_client_discovery_domains_begin(arena, sizeof(arena), 1, 50, model, domains) == 6);
                assert(openiec61850_arena_client_discovery_scope(arena, sizeof(arena), 0, arena, 1, &name) == 1);
            }
            assert(openiec61850_arena_client_discovery_layout(config, model, &layout) == 0);
            assert(layout.bytes <= sizeof(arena));
            assert(openiec61850_arena_client_discovery_begin(arena, sizeof(arena), 1, 50, model, &query, 1) == 6);
            assert(openiec61850_arena_client_discovery_next(arena, sizeof(arena), 1, 10, &model_progress) == 6);
            assert(openiec61850_arena_client_discovery_accept(arena, sizeof(arena), 1, &model_progress) == 6);
            assert(openiec61850_arena_client_discovery_inspect(arena, sizeof(arena), &model_progress) == 6);
            {
                uint64_t generation = 77;
                model_progress.state = 99;
                assert(openiec61850_arena_client_discovery_generation(arena, sizeof(arena), &generation) == 6);
                assert(generation == 77);
                assert(openiec61850_arena_client_discovery_generation(arena, sizeof(arena), NULL) == 1);
                assert(openiec61850_arena_client_discovery_cancel(arena, sizeof(arena), &model_progress) == 6);
                assert(openiec61850_arena_client_discovery_restart(arena, sizeof(arena), 1, 50, &model_progress) == 6);
                assert(model_progress.state == 99);
                assert(openiec61850_arena_client_discovery_restart(arena, sizeof(arena), 1, 50,
                    (OpenIec61850ArenaDiscoveryProgress *)arena) == 1);
            }
            assert(openiec61850_arena_client_discovery_variable_count(arena, sizeof(arena), 0, &count) == 6);
            assert(count == 99);
            assert(openiec61850_arena_client_discovery_name(arena, sizeof(arena), 0, 0, arena, 1, &name) == 1);
            assert(openiec61850_arena_client_discovery_type(arena, sizeof(arena), 0, 0, NULL, 0, arena, 1, &type) == 1);
            assert(openiec61850_arena_client_discovery_end(arena, sizeof(arena)) == 6);
        }
    }
    assert(event.phase == 1 && event.kind == 0 && calls <= 2);
    before = calls;
    {
        OpenIec61850ArenaSettingGroupStatus settings = {0};
        {
            OpenIec61850ArenaControlConfig control_config = {0, 512, 512, 8, 32, 2};
            OpenIec61850ArenaControlProfile profile = {0};
            OpenIec61850ArenaControlCommand command = {0};
            OpenIec61850ArenaControlProgress progress = {0};
            OpenIec61850ArenaControlDiscoveryConfig discovery_config = {control_config, 1, 1536};
            OpenIec61850ArenaControlDiscoveryProgress discovery = {0};
            OpenIec61850ArenaControlEngineering engineering = {0};
            profile.model = 1;
            assert(openiec61850_arena_client_control_discovery_layout(config, discovery_config, &layout) == 0);
            assert(layout.bytes <= sizeof(arena));
            assert(openiec61850_arena_client_control_discovery_begin(arena, sizeof(arena), 1, 50, discovery_config,
                (const uint8_t *)"LD/CSWI1.Pos", 12) == 6);
            assert(openiec61850_arena_client_control_engineering(arena, sizeof(arena), engineering) == 6);
            assert(openiec61850_arena_client_control_discovery_next(arena, sizeof(arena), 1, 20, &discovery) == 6);
            assert(openiec61850_arena_client_control_discovery_accept(arena, sizeof(arena), 1, &discovery) == 6);
            assert(openiec61850_arena_client_control_discovery_into_control(arena, sizeof(arena), 1, 50, command, NULL, 0, &progress) == 6);
            assert(openiec61850_arena_client_control_discovery_inspect(arena, sizeof(arena), &discovery) == 6);
            assert(openiec61850_arena_client_control_discovery_end(arena, sizeof(arena), 0, &discovery) == 6);
            assert(openiec61850_arena_client_control_layout(config, control_config, &layout) == 0);
            assert(layout.bytes <= sizeof(arena));
            assert(openiec61850_arena_client_control_begin(arena, sizeof(arena), 1, 50, control_config,
                (const uint8_t *)"LD/CSWI1.Pos", 12, profile, command) == 6);
            assert(openiec61850_arena_client_control_command(arena, sizeof(arena), 1, 20, 2, 0, &progress) == 6);
            assert(openiec61850_arena_client_control_accept(arena, sizeof(arena), 1, &progress) == 6);
            assert(openiec61850_arena_client_control_termination(arena, sizeof(arena), 1, &progress) == 6);
            assert(openiec61850_arena_client_control_inspect(arena, sizeof(arena), &progress) == 6);
            assert(openiec61850_arena_client_control_scheduled_complete(arena, sizeof(arena), &progress) == 6);
            assert(openiec61850_arena_client_control_abandon(arena, sizeof(arena), &progress) == 6);
            assert(openiec61850_arena_client_control_end(arena, sizeof(arena), 0, &progress) == 6);
        }
        {
            OpenIec61850ArenaSettingSessionConfig edit = {2, 1, 1, 256, 8, 8};
            OpenIec61850ArenaSettingSessionProgress progress = {0};
            OpenIec61850ArenaMember member = {(const uint8_t *)"LD/LLN0.SetVal", 14, {'S', 'E'}, 0, 0, 0, NULL, 0};
            OpenIec61850ArenaValue value = {0};
            OpenIec61850ArenaAccessResult result = {0};
            OpenIec61850ArenaSettingSnapshotProgress snapshot = {0};
            OpenIec61850ArenaSettingEngineering engineering = {0};
            assert(openiec61850_arena_client_setting_snapshot_layout(config, edit, 2, &layout) == 0);
            assert(layout.bytes <= sizeof(arena));
            assert(openiec61850_arena_client_setting_session_engineering(arena, sizeof(arena), engineering) == 1);
            assert(openiec61850_arena_client_setting_snapshot_begin(arena, sizeof(arena), 1, &member, 1, 1, &snapshot) == 6);
            assert(openiec61850_arena_client_setting_snapshot_next(arena, sizeof(arena), 1, 20, &progress) == 6);
            assert(openiec61850_arena_client_setting_snapshot_select(arena, sizeof(arena), 1, 0, &snapshot) == 6);
            assert(openiec61850_arena_client_setting_snapshot_inspect(arena, sizeof(arena), &snapshot) == 6);
            assert(openiec61850_arena_client_setting_session_layout(config, edit, &layout) == 0);
            assert(layout.bytes <= sizeof(arena));
            assert(openiec61850_arena_client_setting_session_begin(arena, sizeof(arena), 1, 50, edit, (const uint8_t *)"LD/LLN0.SGCB", 12) == 6);
            assert(openiec61850_arena_client_setting_session_next(arena, sizeof(arena), 1, 20, &progress) == 6);
            assert(openiec61850_arena_client_setting_session_bind(arena, sizeof(arena), 1, 20, member, &progress) == 6);
            assert(openiec61850_arena_client_setting_session_value(arena, sizeof(arena), 1, 20, 1, member, value, &progress) == 6);
            assert(openiec61850_arena_client_setting_session_command(arena, sizeof(arena), 1, 20, 1, 0, &progress) == 6);
            assert(openiec61850_arena_client_setting_session_accept(arena, sizeof(arena), 1, &progress) == 6);
            assert(openiec61850_arena_client_setting_session_take_value(arena, sizeof(arena), 1, NULL, 0, &result) == 6);
            assert(openiec61850_arena_client_setting_session_inspect(arena, sizeof(arena), &progress) == 6);
            assert(openiec61850_arena_client_setting_session_cancel(arena, sizeof(arena), &progress) == 6);
            assert(openiec61850_arena_client_setting_session_end(arena, sizeof(arena), 0, &progress) == 6);
        }
        OpenIec61850ArenaFileResult file = {0};
        OpenIec61850ArenaDirectoryPage directory = {0};
        OpenIec61850ArenaDirectoryQuery directory_query = {NULL, 0, NULL, 0};
        {
            OpenIec61850ArenaUploadConfig upload_config = {3, 3, 2, -7};
            OpenIec61850ArenaUploadProgress progress = {0};
            OpenIec61850ArenaIdentifier source = {(const uint8_t *)"a", 1};
            OpenIec61850ArenaIdentifier destination = {(const uint8_t *)"out", 3};
            OpenIec61850ArenaUploadQuery query = {&source, 1, &destination, 1, NULL, 0};
            assert(openiec61850_arena_client_upload_layout(config, upload_config, &layout) == 0);
            assert(layout.bytes <= sizeof(arena));
            assert(openiec61850_arena_client_upload_begin(arena, sizeof(arena), 1, 50, upload_config, query) == 6);
            assert(openiec61850_arena_client_upload_start(arena, sizeof(arena), 1, 20, &progress) == 6);
            assert(openiec61850_arena_client_upload_serve(arena, sizeof(arena), 1, 2, &progress) == 6);
            assert(openiec61850_arena_client_upload_accept(arena, sizeof(arena), 1, &progress) == 6);
            assert(openiec61850_arena_client_upload_inspect(arena, sizeof(arena), &progress) == 6);
            assert(openiec61850_arena_client_upload_cancel(arena, sizeof(arena), &progress) == 6);
            assert(openiec61850_arena_client_upload_end(arena, sizeof(arena), 0, &progress) == 6);
            assert(openiec61850_arena_client_upload_inspect(arena, sizeof(arena), (OpenIec61850ArenaUploadProgress *)arena) == 1);
        }
        {
            OpenIec61850ArenaDownloadConfig download_config = {3, 3, 2};
            OpenIec61850ArenaDownloadProgress progress = {0};
            OpenIec61850ArenaDownloadResult result = {NULL, 0};
            OpenIec61850ArenaDownloadChunk chunk = {0};
            OpenIec61850ArenaIdentifier name = {(const uint8_t *)"a", 1};
            assert(openiec61850_arena_client_download_layout(config, download_config, &layout) == 0);
            assert(layout.bytes <= sizeof(arena));
            assert(openiec61850_arena_client_download_stream_layout(config, download_config, &layout) == 0);
            assert(layout.bytes <= sizeof(arena));
            assert(openiec61850_arena_client_download_stream_begin(arena, sizeof(arena), 1, 50, download_config, &name, 1) == 6);
            assert(openiec61850_arena_client_download_stream_read(arena, sizeof(arena), 1, NULL, 0, &chunk) == 6);
            assert(openiec61850_arena_client_download_stream_read(arena, sizeof(arena), 1, arena, 1, &chunk) == 1);
            assert(openiec61850_arena_client_download_stream_commit(arena, sizeof(arena), 1, &progress) == 6);
            assert(openiec61850_arena_client_download_begin(arena, sizeof(arena), 1, 50, download_config, &name, 1) == 6);
            assert(openiec61850_arena_client_download_next(arena, sizeof(arena), 1, 20, &progress) == 6);
            assert(openiec61850_arena_client_download_accept(arena, sizeof(arena), 1, &progress) == 6);
            assert(openiec61850_arena_client_download_inspect(arena, sizeof(arena), &progress) == 6);
            assert(openiec61850_arena_client_download_take(arena, sizeof(arena), arena, 1, &result) == 1);
            assert(openiec61850_arena_client_download_cancel(arena, sizeof(arena), &progress) == 6);
            assert(openiec61850_arena_client_download_cleanup(arena, sizeof(arena), 1, 50, &progress) == 6);
            assert(openiec61850_arena_client_download_end(arena, sizeof(arena), 0, &progress) == 6);
        }
        {
            OpenIec61850ArenaDirectoryScanConfig scan_config = {2, 256, 4, 4, 128, 512, 16, 1024};
            OpenIec61850ArenaDirectoryScanProgress progress = {0};
            assert(openiec61850_arena_client_directory_scan_layout(config, scan_config, &layout) == 0);
            assert(layout.bytes <= sizeof(arena));
            assert(openiec61850_arena_client_directory_scan_begin(arena, sizeof(arena), 1, 50, scan_config, directory_query) == 6);
            assert(openiec61850_arena_client_directory_scan_next(arena, sizeof(arena), 1, 19, &progress) == 6);
            assert(openiec61850_arena_client_directory_scan_accept(arena, sizeof(arena), 1, &progress) == 6);
            assert(openiec61850_arena_client_directory_scan_inspect(arena, sizeof(arena), &progress) == 6);
            assert(openiec61850_arena_client_directory_scan_take(arena, sizeof(arena), NULL, 0, NULL, 0, arena, 1, &directory) == 1);
            assert(openiec61850_arena_client_directory_scan_end(arena, sizeof(arena)) == 6);
        }
        assert(openiec61850_arena_client_file_directory(arena, sizeof(arena), 19, 50, directory_query) == 6);
        assert(openiec61850_arena_client_take_file_directory(arena, sizeof(arena), 1, 1,
            NULL, 0, NULL, 0, arena, 1, &directory) == 1);
        OpenIec61850ArenaFileQuery query = {1, 0, 0, (const OpenIec61850ArenaIdentifier *)(const void *)arena, 1, NULL, 0};
        assert(openiec61850_arena_client_file_request(arena, sizeof(arena), 18, 50, query) == 1);
        assert(openiec61850_arena_client_take_file(arena, sizeof(arena), 1, arena, 1, &file) == 1);
        assert(openiec61850_arena_client_read_setting_group(arena, sizeof(arena), 17, 50, arena, 1, 0) == 1);
        assert(openiec61850_arena_client_command_setting_group(arena, sizeof(arena), 17, 50, arena, 1, 1, 2) == 1);
        assert(openiec61850_arena_client_take_setting_group(arena, sizeof(arena), 1,
            (OpenIec61850ArenaSettingGroupStatus *)(void *)arena) == 1);
        assert(openiec61850_arena_client_take_setting_group(arena, sizeof(arena), 1, &settings) == 6);
    }
    assert(openiec61850_arena_client_poll(arena, sizeof(arena), io, 1, 0,
        (OpenIec61850ArenaClientEvent *)(void *)arena) == 1);
    assert(openiec61850_arena_client_take_identify(arena, sizeof(arena), 1,
        arena, sizeof(arena), &identity) == 1);
    assert(calls == before);
    assert(openiec61850_arena_client_read(arena, sizeof(arena), 7, 50,
        arena, 1, (const uint8_t *)"ST") == 1);
    assert(openiec61850_arena_client_read_batch(arena, sizeof(arena), 7, 50,
        (const OpenIec61850ArenaMember *)(const void *)arena, 1) == 1);
    {
        OpenIec61850ArenaBatchResult batch = {0};
        assert(openiec61850_arena_client_take_batch(arena, sizeof(arena), 1,
            NULL, 0, arena, 1, &batch) == 1);
        {
            OpenIec61850ArenaListName name = {1, NULL, 0, arena, 1};
            assert(openiec61850_arena_client_read_named(arena, sizeof(arena), 8, 50, name) == 1);
            assert(openiec61850_arena_client_write_named(arena, sizeof(arena), 8, 50,
                name, NULL, 1) == 1);
            assert(openiec61850_arena_client_get_named_attributes(arena, sizeof(arena), 8, 50, name) == 1);
            assert(openiec61850_arena_client_delete_named(arena, sizeof(arena), 8, 50, name) == 1);
            assert(openiec61850_arena_client_define_named(arena, sizeof(arena), 8, 50,
                name, (const OpenIec61850ArenaMember *)(const void *)arena, 1) == 1);
            assert(openiec61850_arena_client_take_list_status(arena, sizeof(arena), 1,
                (OpenIec61850ArenaListStatus *)(void *)arena) == 1);
            {
                OpenIec61850ArenaListAttributes attrs = {0};
                assert(openiec61850_arena_client_take_named_attributes(arena, sizeof(arena), 1,
                    NULL, 0, arena, 1, &attrs) == 1);
            }
            {
                OpenIec61850ArenaNameQuery q = {2, 2, arena, 1, 0, NULL, 0};
                OpenIec61850ArenaNamePage page = {0};
                OpenIec61850ArenaListDeleteQuery deletion = {2, NULL, 0, arena, 1};
                assert(openiec61850_arena_client_get_names(arena, sizeof(arena), 8, 50, q) == 1);
                assert(openiec61850_arena_client_take_names(arena, sizeof(arena), 1,
                    NULL, 0, arena, 1, &page) == 1);
                assert(openiec61850_arena_client_delete_lists(arena, sizeof(arena), 8, 50, deletion) == 1);
                assert(openiec61850_arena_client_status(arena, sizeof(arena), 8, 50, 2) == 1);
                assert(openiec61850_arena_client_get_variable_attributes(arena, sizeof(arena), 8, 50, name) == 1);
                {
                    OpenIec61850ArenaStatus status = {0};
                    OpenIec61850ArenaTypeInfo type = {0};
                    assert(openiec61850_arena_client_take_status(arena, sizeof(arena), 1, arena, 1, &status) == 1);
                    assert(openiec61850_arena_client_take_variable_type(arena, sizeof(arena), 1, NULL, 0, arena, 1, &type) == 1);
                    {
                        OpenIec61850ArenaInformationInfo information = {0};
                        OpenIec61850ArenaReportInfo report = {0};
                        assert(openiec61850_arena_client_take_information_report(arena, sizeof(arena), 1, NULL, 0, arena, 1, &information) == 1);
                        assert(openiec61850_arena_client_take_ied_report(arena, sizeof(arena), 1, 2, 3, NULL, 0, arena, 1, &report) == 1);
                    }
                }
            }
        }
    }
    assert(calls == before);
    assert(openiec61850_arena_client_poll(arena, sizeof(arena), io, 1, 1, &event) == 9);
    assert(event.terminal == 9 && calls == before);
    assert(openiec61850_arena_client_poll(arena, sizeof(arena), io, 1, 0, &event) == 9);
    assert(calls == before);
    assert(openiec61850_arena_client_deinit(arena, sizeof(arena)) == 0);
    assert(calls == before);
    memset(arena, 0, sizeof(arena));
    assert(openiec61850_arena_client_init(arena, sizeof(arena), config) == 0);
    assert(openiec61850_arena_client_poll(arena, sizeof(arena), io, 100, 0, &event) == 8);
    assert(calls == before);
    assert(openiec61850_arena_client_deinit(arena, sizeof(arena)) == 0);
    {
        OpenIec61850ArenaReportConfig report_config = {2, 256, 2, 2, 512};
        OpenIec61850ArenaReportBinding binding = {(const uint8_t *)"events", 6, NULL, 0, 0, 0, 2, 10};
        OpenIec61850ArenaReportEvent report_event = {0};
        OpenIec61850ArenaReportInfo report_info = {0};
        memset(arena, 0, sizeof(arena));
        assert(openiec61850_arena_report_layout(report_config, &layout) == 0);
        assert(layout.bytes <= sizeof(arena) && layout.alignment <= _Alignof(max_align_t));
        assert(openiec61850_arena_report_init(arena, sizeof(arena), report_config, binding) == 0);
        assert(openiec61850_arena_report_take(arena, sizeof(arena), NULL, 0, NULL, 0, &report_info) == 6);
        assert(openiec61850_arena_report_push(arena, sizeof(arena), 10, NULL, 0, &report_event) == 8);
        assert(report_event.state == 0 && report_event.epoch == 10);
        assert(openiec61850_arena_client_route_report(arena, sizeof(arena), 1, arena, sizeof(arena), 10, &report_event) == 1);
        assert(openiec61850_arena_report_push(arena, sizeof(arena), 10, arena, 1, &report_event) == 1);
        assert(openiec61850_arena_report_reset(arena, sizeof(arena), 2, 11, &report_event) == 0);
        assert(report_event.epoch == 11);
        {
            uint64_t deadline = 99;
            uint32_t expired = 99;
            assert(openiec61850_arena_report_partial_deadline(arena, sizeof(arena), &deadline) == 0);
            assert(deadline == 0);
            assert(openiec61850_arena_report_expire_partial(arena, sizeof(arena), 1, &expired) == 0);
            assert(expired == 0);
            assert(openiec61850_arena_report_push_with_deadline(arena, sizeof(arena), 11, NULL, 0, 1, 10, &report_event) == 8);
            assert(openiec61850_arena_client_route_report_with_deadline(arena, sizeof(arena), 1, arena, sizeof(arena), 11, 10, &report_event) == 1);
        }
        assert(openiec61850_arena_report_deinit(arena, sizeof(arena)) == 0);
        assert(openiec61850_arena_report_deinit(arena, sizeof(arena)) == 6);
        {
            OpenIec61850ArenaReportRouterConfig router_config = {256, 2, 2, 512, 2, 1, 1024};
            OpenIec61850ArenaReportRouteBinding route_binding = {2, binding};
            OpenIec61850ArenaReportRouteEvent route_event = {0};
            route_binding.binding.epoch = 12;
            memset(arena, 0, sizeof(arena));
            assert(openiec61850_arena_report_router_layout(router_config, &layout) == 0);
            assert(layout.bytes <= sizeof(arena) && layout.alignment <= _Alignof(max_align_t));
            assert(openiec61850_arena_report_router_init(arena, sizeof(arena), router_config, &route_binding, 1, 12) == 0);
            assert(openiec61850_arena_report_router_inspect(arena, sizeof(arena), 0, &route_event) == 0);
            assert(route_event.reports == 0 && route_event.epoch == 12);
            assert(openiec61850_arena_report_router_next(arena, sizeof(arena), &route_event) == 0);
            assert(route_event.stream == SIZE_MAX && route_event.delivery == 0);
            assert(openiec61850_arena_report_router_take(arena, sizeof(arena), 0, NULL, 0, NULL, 0, &report_info) == 6);
            assert(openiec61850_arena_report_router_push(arena, sizeof(arena), 12, NULL, 0, &route_event) == 8);
            assert(openiec61850_arena_client_route_report_router(arena, sizeof(arena), 1, arena, sizeof(arena), 12, &route_event) == 1);
            {
                uint64_t deadline = 99;
                size_t expired = 99;
                assert(openiec61850_arena_report_router_partial_deadline(arena, sizeof(arena), 0, &deadline) == 0);
                assert(deadline == 0);
                assert(openiec61850_arena_report_router_expire_next_partial(arena, sizeof(arena), 1, &expired) == 0);
                assert(expired == SIZE_MAX);
                assert(openiec61850_arena_report_router_expire_partials(arena, sizeof(arena), 1, &expired) == 0);
                assert(expired == 0);
                assert(openiec61850_arena_report_router_push_with_deadline(arena, sizeof(arena), 12, NULL, 0, 1, 10, &route_event) == 8);
                assert(openiec61850_arena_client_route_report_router_with_deadline(arena, sizeof(arena), 1, arena, sizeof(arena), 12, 10, &route_event) == 1);
            }
            assert(openiec61850_arena_report_router_release(arena, sizeof(arena), 0, 0, &route_event) == 0);
            assert(openiec61850_arena_report_router_reset_epoch(arena, sizeof(arena), 13) == 0);
            assert(openiec61850_arena_report_router_inspect(arena, sizeof(arena), 0, &route_event) == 0);
            assert(route_event.epoch == 13);
            assert(openiec61850_arena_report_router_deinit(arena, sizeof(arena)) == 0);
        }
        assert(calls == before);
    }
    {
        const uint8_t capability = 0xff;
        OpenIec61850Bytes capabilities = {&capability, 1};
        OpenIec61850ArenaServerConfig server = {0};
        OpenIec61850ArenaServerLayout server_layout = {0};
        OpenIec61850ArenaServerIo server_io = {NULL, receive_bytes, transmit_bytes};
        OpenIec61850ArenaServerEvent server_event = {0};
        server.maximum_pdu = 1024;
        server.maximum_packet = 512;
        server.maximum_operations = 4;
        server.deadline_ms = 100;
        server.policy.max_pdu_octets = 1024;
        server.policy.local_detail_called = 1024;
        server.policy.max_outstanding_calling = 4;
        server.policy.max_outstanding_called = 4;
        server.policy.max_nesting_level = 4;
        server.policy.version = 1;
        server.policy.has_local_detail_called = 1;
        server.policy.has_max_nesting_level = 1;
        memset(arena, 0, sizeof(arena));
        before = calls;
        assert(openiec61850_arena_server_layout(server, &server_layout) == 0);
        assert(server_layout.bytes <= sizeof(arena));
        assert(server_layout.alignment <= _Alignof(max_align_t));
        assert(openiec61850_arena_server_init(arena, sizeof(arena), server, capabilities, capabilities) == 0);
        {
            OpenIec61850ArenaServerEngineeringState engineering = {0};
            OpenIec61850ArenaDrainedReconfiguration guarded = {0};
            OpenIec61850ArenaServerIo tx_only = server_io;
            tx_only.receive = NULL;
            assert(openiec61850_arena_server_engineering_state(arena, sizeof(arena), &engineering) == 0);
            assert(engineering.ready == 0 && engineering.associated == 0 && calls == before);
            assert(openiec61850_arena_reconfiguration_commit_drained(NULL, 0, NULL, 0, 1, guarded) == 6);
            assert(openiec61850_arena_server_drain_transmit(arena, sizeof(arena), tx_only, 1, 0, &server_event) == 0);
            assert(server_event.transmit_idle == 1 && calls == before);
        }
        {
            size_t transmit_limit = 99;
            OpenIec61850ArenaReportProducerLimits report_limits = {1, 1, 16, 8, 64, 128};
            OpenIec61850Bytes no_report = {NULL, 0};
            assert(openiec61850_arena_server_queue_report(arena, sizeof(arena), 1, no_report, report_limits) == 6);
            report_limits.class_ = 0;
            assert(openiec61850_arena_server_queue_report(arena, sizeof(arena), 1, no_report, report_limits) == 1);
            assert(openiec61850_arena_server_transmit_limit(arena, sizeof(arena), &transmit_limit) == 6);
            assert(transmit_limit == 99 && calls == before);
        }
        assert(openiec61850_arena_server_poll(arena, sizeof(arena), server_io, 100, 0, &server_event) == 8);
        assert(server_event.terminal == 8 && server_event.failure_kind == 1);
        assert(server_event.handler_status == 0 && calls == before);
        assert(openiec61850_arena_server_deinit(arena, sizeof(arena)) == 0);
        assert(openiec61850_arena_server_deinit(arena, sizeof(arena)) == 6);
        memset(arena, 0, sizeof(arena));
        assert(openiec61850_arena_server_init(arena, sizeof(arena), server, capabilities, capabilities) == 0);
        assert(openiec61850_arena_server_poll(arena, sizeof(arena), server_io, 1, 1, &server_event) == 9);
        assert(server_event.terminal == 9 && server_event.failure_kind == 3 && calls == before);
        assert(openiec61850_arena_server_deinit(arena, sizeof(arena)) == 0);
    }
    {
        OpenIec61850ArenaModelConfig model = {2, 2, 16, 64, 64, 128, 2, 1024, 4, 16, 256};
        OpenIec61850ArenaModelLayout model_layout = {0};
        uint8_t name[] = {'a'};
        uint8_t schema[] = {0x83, 0};
        uint8_t value[] = {0x83, 1, 0xff};
        uint8_t copied[3] = {0xa5, 0xa5, 0xa5};
        size_t required = 99;
        OpenIec61850ArenaModelVariable variable = {0};
        OpenIec61850ArenaModelPolicy policy = {0};
        variable.writable = 1;
        variable.item = (OpenIec61850Bytes){name, sizeof(name)};
        variable.schema = (OpenIec61850Bytes){schema, sizeof(schema)};
        variable.value = (OpenIec61850Bytes){value, sizeof(value)};
        before = calls;
        assert(openiec61850_arena_model_layout(model, &model_layout) == 0);
        assert(model_layout.bytes <= sizeof(model_arena));
        assert(model_layout.alignment <= _Alignof(max_align_t));
        assert(openiec61850_arena_model_init(model_arena, sizeof(model_arena), model, &variable, 1) == 0);
        {
            OpenIec61850ArenaModelVersion version = {0};
            OpenIec61850ArenaModelPublication publication = {0};
            assert(openiec61850_arena_model_publication_layout(model, &model_layout) == 0);
            assert(model_layout.bytes <= sizeof(model_arena));
            assert(openiec61850_arena_model_publication_init(model_arena, sizeof(model_arena), 91, &version) == 0);
            assert(version.namespace_ == 91 && version.generation == 1 && version.staged == 0);
            assert(openiec61850_arena_model_publication_stage(model_arena, sizeof(model_arena), &variable, 1, &version) == 0);
            assert(version.staged == 1 && version.staged_variables == 1);
            assert(openiec61850_arena_model_publication_inspect(model_arena, sizeof(model_arena), &version) == 0);
            assert(openiec61850_arena_model_publication_commit(model_arena, sizeof(model_arena), 1, publication, &version) == 4);
            assert(openiec61850_arena_model_publication_stage(model_arena, sizeof(model_arena), &variable, 1,
                (OpenIec61850ArenaModelVersion *)model_arena) == 1);
            assert(openiec61850_arena_model_publication_discard(model_arena, sizeof(model_arena)) == 0);
            assert(openiec61850_arena_model_publication_inspect(model_arena, sizeof(model_arena), &version) == 0);
            assert(version.generation == 1 && version.staged == 0);
        }
        {
            OpenIec61850ArenaReconfigurationConfig config = {2, 2, 4, 512, 3};
            OpenIec61850ArenaReportOutboxLayout layout = {0};
            OpenIec61850ArenaReconfiguration request = {0};
            assert(openiec61850_arena_reconfiguration_layout(config, &layout) == 0);
            assert(layout.bytes <= sizeof(reconfiguration_workspace));
            assert(layout.alignment <= _Alignof(max_align_t));
            assert(openiec61850_arena_reconfiguration_init(reconfiguration_workspace, sizeof(reconfiguration_workspace), config) == 0);
            assert(openiec61850_arena_reconfiguration_init(reconfiguration_workspace, sizeof(reconfiguration_workspace), config) == 6);
            assert(openiec61850_arena_model_named_list_namespace(model_arena, sizeof(model_arena), 1515) == 0);
            assert(openiec61850_arena_reconfiguration_commit(reconfiguration_workspace, sizeof(reconfiguration_workspace), model_arena, sizeof(model_arena), 0, request) == 0);
            {
                OpenIec61850ArenaProducerReconfiguration joint = {0};
                joint.definitions = request;
                assert(openiec61850_arena_reconfiguration_commit_producers(reconfiguration_workspace, sizeof(reconfiguration_workspace), model_arena, sizeof(model_arena), 0, joint) == 0);
                assert(openiec61850_arena_reconfiguration_resize_catalogs(reconfiguration_workspace, sizeof(reconfiguration_workspace), model_arena, sizeof(model_arena), 0, joint, NULL) == 0);
            }
            assert(openiec61850_arena_reconfiguration_commit(reconfiguration_workspace, sizeof(reconfiguration_workspace), reconfiguration_workspace, sizeof(reconfiguration_workspace), 0, request) == 1);
            assert(openiec61850_arena_reconfiguration_deinit(reconfiguration_workspace, sizeof(reconfiguration_workspace)) == 0);
        }
        memset(name, 0, sizeof(name));
        memset(schema, 0, sizeof(schema));
        memset(value, 0, sizeof(value));
        assert(openiec61850_arena_model_copy_value(model_arena, sizeof(model_arena), 0, copied, 2, &required) == 5);
        assert(required == 3 && copied[0] == 0xa5 && copied[1] == 0xa5 && copied[2] == 0xa5);
        assert(openiec61850_arena_model_copy_value(model_arena, sizeof(model_arena), 0, copied, sizeof(copied), &required) == 0);
        assert(copied[0] == 0x83 && copied[1] == 1 && copied[2] == 0xff);
        assert(openiec61850_arena_server_dispatch_model(model_arena, sizeof(model_arena), 1, model_arena, sizeof(model_arena), policy) == 1);
        assert(openiec61850_arena_model_clear_association(model_arena, sizeof(model_arena), 11) == 0);
        {
            OpenIec61850ArenaCandidateReportConfig config = {1, 1, 64, 256, 1, 16, 4, 16, 256, 0};
            OpenIec61850ArenaReportOutboxConfig queue_config = {1, 256, 256, 1, 16, 4, 16, 64};
            OpenIec61850ArenaReportOutboxLayout layout = {0};
            OpenIec61850ArenaSnapshotMember member = {0};
            OpenIec61850ArenaSnapshotPlan plan = {0};
            OpenIec61850ArenaSnapshotPublication publication = {0};
            OpenIec61850ArenaReportOutboxBatch batch = {0};
            member.item = (OpenIec61850Bytes){(const uint8_t *)"a", 1};
            plan.header.report_id = (OpenIec61850Bytes){(const uint8_t *)"snapshot", 8};
            plan.header.class_ = 1;
            plan.header.member_count = 1;
            plan.members = &member; plan.count = 1; plan.reason = 8; plan.deadline = 100;
            assert(openiec61850_arena_snapshot_reports_layout(config, &layout) == 0);
            assert(layout.bytes <= sizeof(snapshot_workspace) && layout.alignment <= _Alignof(max_align_t));
            assert(openiec61850_arena_snapshot_reports_init(snapshot_workspace, sizeof(snapshot_workspace), config) == 0);
            assert(openiec61850_arena_report_outbox_init(report_outbox, sizeof(report_outbox), queue_config, 7, 1) == 0);
            publication.arena = snapshot_workspace; publication.length = sizeof(snapshot_workspace);
            publication.outbox = (OpenIec61850ArenaReportOutboxRef){report_outbox, sizeof(report_outbox)};
            publication.plans = &plan; publication.count = 1;
            assert(openiec61850_arena_model_publish_snapshots(model_arena, sizeof(model_arena), 1, publication, &batch) == 0);
            assert(batch.reports == 1 && batch.first.serial == 1);
            assert(openiec61850_arena_model_publish_snapshots(model_arena, sizeof(model_arena), 1, publication, &batch) == 4);
            assert(batch.first.serial == 1);
            {
                OpenIec61850ArenaServerRcbConfig rcb_config = {1, 1, 64, 4, 1024, 4, 16, 1, 10, 0x7c, {0x50, 0}, 255, 7};
                OpenIec61850ArenaServerRcbLayout rcb_layout = {0};
                OpenIec61850ArenaServerRcbBinding binding = {
                    {(const uint8_t *)"LD", 2}, {(const uint8_t *)"LLN0", 4}, {(const uint8_t *)"r1", 2},
                    {(const uint8_t *)"report", 6}, {(const uint8_t *)"LD/set", 6}
                };
                OpenIec61850ArenaServerRcbMember reference = {0};
                OpenIec61850ArenaServerRcbAssociation owner = {7, 1};
                OpenIec61850ArenaServerRcbCommand commands[] = {{9, 0}, {3, 1}};
                OpenIec61850ArenaServerRcbSample sample = {0};
                OpenIec61850ArenaServerRcbState state = {0};
                assert(openiec61850_arena_server_rcb_layout(rcb_config, &rcb_layout) == 0);
                assert(rcb_layout.bytes <= sizeof(server_rcb));
                assert(openiec61850_arena_server_rcb_init(server_rcb, sizeof(server_rcb), rcb_config, binding, &reference, 1) == 0);
                assert(openiec61850_arena_server_rcb_control(server_rcb, sizeof(server_rcb), owner, 1, commands, 2) == 0);
                {
                    OpenIec61850ArenaEventConfig config = {1, 64, 16, 4, 16, 256, 0};
                    OpenIec61850ArenaReportOutboxLayout layout = {0};
                    OpenIec61850ArenaEventBinding binding = {0};
                    OpenIec61850ArenaEventStaging staging = {0};
                    binding.declaration = 0x50; binding.updated = 1;
                    assert(openiec61850_arena_events_layout(config, &layout) == 0);
                    assert(layout.bytes <= sizeof(event_workspace) && layout.alignment <= _Alignof(max_align_t));
                    assert(openiec61850_arena_events_init(event_workspace, sizeof(event_workspace), config) == 0);
                    staging.arena = event_workspace; staging.length = sizeof(event_workspace); staging.bindings = &binding; staging.count = 1;
                    assert(openiec61850_arena_server_dispatch_buffered_model(model_arena, sizeof(model_arena), 1, model_arena, sizeof(model_arena), policy, server_rcb, sizeof(server_rcb), staging) == 1);
                    {
                        OpenIec61850ArenaJournalBinding journal = {0};
                        journal.arena = journal_arena; journal.length = sizeof(journal_arena);
                        assert(openiec61850_arena_server_dispatch_logged_buffered_model(model_arena, sizeof(model_arena), 1, model_arena, sizeof(model_arena), policy, server_rcb, sizeof(server_rcb), staging, journal) == 1);
                    }
                    assert(openiec61850_arena_events_deinit(event_workspace, sizeof(event_workspace)) == 0);
                }
                assert(openiec61850_arena_server_rcb_sample(server_rcb, sizeof(server_rcb), owner, 1, model_arena, sizeof(model_arena), publication, &sample) == 4);
                assert(openiec61850_arena_server_rcb_state(server_rcb, sizeof(server_rcb), &state) == 0 && state.sequence == 255);
                assert(openiec61850_arena_report_outbox_retire(report_outbox, sizeof(report_outbox), batch.first) == 0);
                assert(openiec61850_arena_server_rcb_sample(server_rcb, sizeof(server_rcb), owner, 1, model_arena, sizeof(model_arena), publication, &sample) == 0);
                assert(sample.kind == 1 && sample.reason == 4 && sample.batch.reports == 1);
                assert(openiec61850_arena_server_rcb_state(server_rcb, sizeof(server_rcb), &state) == 0 && state.sequence == 0);
                assert(openiec61850_arena_server_rcb_sample(server_rcb, sizeof(server_rcb), owner, 1, model_arena, sizeof(model_arena), publication, &sample) == 0 && sample.kind == 0);
                assert(openiec61850_arena_server_rcb_deinit(server_rcb, sizeof(server_rcb)) == 0);
            }
            assert(openiec61850_arena_snapshot_reports_deinit(snapshot_workspace, sizeof(snapshot_workspace)) == 0);
            assert(openiec61850_arena_report_outbox_deinit(report_outbox, sizeof(report_outbox)) == 0);
        }
        assert(openiec61850_arena_model_deinit(model_arena, sizeof(model_arena)) == 0);
        assert(openiec61850_arena_model_deinit(model_arena, sizeof(model_arena)) == 6);
        assert(calls == before);
    }
    {
        OpenIec61850ArenaJournalStoreConfig journal = {0};
        OpenIec61850ArenaJournalStoreLayout journal_layout = {0};
        OpenIec61850ArenaJournalBinding binding = {0};
        OpenIec61850ArenaModelPolicy policy = {0};
        OpenIec61850ArenaListName name = {0};
        OpenIec61850ArenaJournalCoordinates coordinates = {1, 7, 8, 9};
        const uint8_t cursor_time[] = {0, 0, 0, 1};
        const OpenIec61850Bytes cursor_id = {(const uint8_t *)"id", 2};
        size_t records = 99, bytes = 99, removed = 99;
        journal.maximum_records = 2;
        journal.maximum_record_bytes = 128;
        journal.maximum_total_bytes = 256;
        journal.maximum_pdu = 1024;
        journal.page = (OpenIec61850ArenaJournalConfig){0, 1, 2, 16, 16};
        journal.maximum_value_bytes = 64;
        journal.maximum_depth = 4;
        journal.maximum_nodes = 16;
        name.scope = 1;
        name.item = (const uint8_t *)"log";
        name.item_length = 3;
        before = calls;
        assert(openiec61850_arena_journal_store_layout(journal, &journal_layout) == 0);
        assert(journal_layout.bytes <= sizeof(journal_arena));
        assert(journal_layout.alignment <= _Alignof(max_align_t));
        assert(openiec61850_arena_journal_store_init(journal_arena, sizeof(journal_arena), journal, name, 0) == 0);
        assert(openiec61850_arena_journal_store_usage(journal_arena, sizeof(journal_arena), &records, &records) == 1);
        assert(records == 99);
        assert(openiec61850_arena_journal_store_usage(journal_arena, sizeof(journal_arena), &records, &bytes) == 0);
        assert(records == 0 && bytes == 0);
        assert(openiec61850_arena_journal_store_coordinates(journal_arena,
            sizeof(journal_arena), (OpenIec61850Bytes){cursor_time, 3}, cursor_id,
            &coordinates) == OPENIEC61850_STATUS_INVALID_ARGUMENT);
        assert(coordinates.has_anchor == 1 && coordinates.anchor_position == 7 &&
            coordinates.retained_from == 8 && coordinates.next_position == 9);
        assert(openiec61850_arena_journal_store_coordinates(journal_arena,
            sizeof(journal_arena), (OpenIec61850Bytes){cursor_time, sizeof(cursor_time)},
            cursor_id, &coordinates) == 0);
        assert(coordinates.has_anchor == 0 && coordinates.anchor_position == 0 &&
            coordinates.retained_from == 0 && coordinates.next_position == 0);
        assert(openiec61850_arena_journal_store_remove_oldest(journal_arena, sizeof(journal_arena), 5, &removed) == 0);
        assert(removed == 0);
        binding.arena = journal_arena;
        binding.length = sizeof(journal_arena);
        assert(openiec61850_arena_server_dispatch_logged_model(journal_arena, sizeof(journal_arena), 1, journal_arena, sizeof(journal_arena), policy, binding) == 1);
        assert(openiec61850_arena_journal_store_deinit(journal_arena, sizeof(journal_arena)) == 0);
        assert(openiec61850_arena_journal_store_deinit(journal_arena, sizeof(journal_arena)) == 6);
        assert(openiec61850_arena_journal_store_restore(journal_arena,
            sizeof(journal_arena), journal, name, NULL, 0, 17, 17) == 0);
        OpenIec61850ArenaJournalCheckpointBounds bounds = {0};
        assert(openiec61850_arena_journal_store_checkpoint_bounds(journal_arena,
            sizeof(journal_arena), &bounds) == 0);
        assert(bounds.retained_from == 17 && bounds.next_position == 17);
        uint8_t copied[128] = {0x5a};
        OpenIec61850ArenaJournalCheckpointRecord record = {{NULL, 0}, 99};
        assert(openiec61850_arena_journal_store_copy_record(journal_arena,
            sizeof(journal_arena), 17, copied, sizeof(copied), &record)
            == OPENIEC61850_STATUS_INVALID_ARGUMENT);
        assert(copied[0] == 0x5a && record.encoded.data == NULL &&
            record.encoded.length == 0 && record.time_key == 99);
        assert(openiec61850_arena_journal_store_deinit(journal_arena, sizeof(journal_arena)) == 0);
        const uint8_t entry[] = {
            0x30, 20, 0x80, 2, 'i', 'd', 0xa1, 2, 0x30, 0,
            0xa2, 10, 0x80, 4, 0, 0, 0, 1, 0xa2, 2, 0xa1, 0
        };
        const OpenIec61850ArenaJournalCheckpointRecord saved = {{entry, sizeof(entry)}, 42};
        assert(openiec61850_arena_journal_store_restore(journal_arena,
            sizeof(journal_arena), journal, name, &saved, 1, 17, 18) == 0);
        assert(openiec61850_arena_journal_store_copy_record(journal_arena,
            sizeof(journal_arena), 17, copied, sizeof(copied), &record) == 0);
        assert(record.encoded.data == copied && record.encoded.length == sizeof(entry) &&
            record.time_key == 42 && memcmp(copied, entry, sizeof(entry)) == 0);
        assert(openiec61850_arena_journal_store_deinit(journal_arena, sizeof(journal_arena)) == 0);
        assert(calls == before);
    }
    {
        OpenIec61850ArenaReportOutboxConfig config = {2, 256, 512, 1, 16, 8, 64, 128};
        OpenIec61850ArenaReportOutboxLayout layout = {0};
        OpenIec61850ArenaReportOutboxBatch batch = {0};
        OpenIec61850ArenaReportOutboxHead head = {0};
        OpenIec61850ArenaReportOutboxInput input = {0};
        OpenIec61850ArenaReportOutboxRef ref = {report_outbox, sizeof(report_outbox)};
        OpenIec61850ArenaReportSchedule schedule = {0};
        OpenIec61850ArenaReportPublication publication = {ref, NULL, 0};
        OpenIec61850ArenaJournalBinding journal_binding = {0};
        OpenIec61850ArenaModelPolicy publication_policy = {0};
        before = calls;
        assert(openiec61850_arena_report_outbox_layout(config, &layout) == 0);
        assert(layout.bytes <= sizeof(report_outbox) && layout.alignment <= _Alignof(max_align_t));
        assert(openiec61850_arena_report_outbox_init(report_outbox, sizeof(report_outbox), config, 7, 1) == 0);
        assert(openiec61850_arena_report_outbox_copy_head(report_outbox, sizeof(report_outbox), NULL, 0, &head) == 0);
        assert(head.present == 0 && head.reports == 0 && head.bytes == 0);
        input.class_ = 1;
        input.deadline = 100;
        assert(openiec61850_arena_report_outbox_enqueue(report_outbox, sizeof(report_outbox), 1, &input, 1, &batch) == 3);
        assert(openiec61850_arena_report_outbox_retire(report_outbox, sizeof(report_outbox), batch.first) == 6);
        assert(openiec61850_arena_report_scheduler_layout(1, &layout) == 0);
        assert(layout.bytes <= sizeof(report_scheduler) && layout.alignment <= _Alignof(max_align_t));
        assert(openiec61850_arena_report_scheduler_init(report_scheduler, sizeof(report_scheduler), 1) == 0);
        schedule.kind = 99;
        assert(openiec61850_arena_report_scheduler_step(report_scheduler, sizeof(report_scheduler), arena, sizeof(arena), 1, &ref, 1, &schedule) == 6);
        assert(schedule.kind == 99 && calls == before);
        assert(openiec61850_arena_server_dispatch_published_model(arena, sizeof(arena), 1, arena, sizeof(arena), publication_policy, journal_binding, publication) == 1);
        {
            OpenIec61850ArenaCandidateReportConfig candidate = {2, 2, 128, 256, 2, 16, 8, 64, 4096, 0};
            OpenIec61850ArenaCandidateReportPublication planned = {candidate_workspace, sizeof(candidate_workspace), ref, NULL, 0};
            assert(openiec61850_arena_candidate_reports_layout(candidate, &layout) == 0);
            assert(layout.bytes <= sizeof(candidate_workspace) && layout.alignment <= _Alignof(max_align_t));
            assert(openiec61850_arena_candidate_reports_init(candidate_workspace, sizeof(candidate_workspace), candidate) == 0);
            assert(openiec61850_arena_server_dispatch_candidate_model(arena, sizeof(arena), 1, arena, sizeof(arena), publication_policy, journal_binding, planned) == 1);
            assert(openiec61850_arena_candidate_reports_deinit(candidate_workspace, sizeof(candidate_workspace)) == 0);
            assert(calls == before);
        }
        assert(openiec61850_arena_report_scheduler_deinit(report_scheduler, sizeof(report_scheduler)) == 0);
        assert(openiec61850_arena_report_outbox_deinit(report_outbox, sizeof(report_outbox)) == 0);
    }
    {
        OpenIec61850ArenaServerRcbConfig rcb = {0};
        OpenIec61850ArenaServerRcbLayout required = {0};
        OpenIec61850ArenaServerRcbBinding binding = {
            {(const uint8_t *)"LD", 2}, {(const uint8_t *)"LLN0", 4}, {(const uint8_t *)"r1", 2},
            {(const uint8_t *)"r", 1}, {(const uint8_t *)"LD/set", 6}
        };
        OpenIec61850ArenaServerRcbMember member = {0, {NULL, 0}};
        OpenIec61850ArenaServerRcbAssociation owner = {7, 1}, stale = {7, 2};
        OpenIec61850ArenaServerRcbCommand commands[] = {{1, 1}, {4, 5}, {5, 20}, {6, 0x6c}, {7, 0x5000}, {2, 1}, {3, 1}};
        OpenIec61850ArenaServerRcbState state = {0};
        OpenIec61850ArenaServerRcbPolicy policy = {owner, 7, 1, 7, 3};
        before = calls;
        rcb.class_ = 1; rcb.members = 1; rcb.maximum_value_bytes = 128; rcb.maximum_attributes = 8;
        rcb.maximum_pdu = 1024; rcb.maximum_depth = 8; rcb.maximum_nodes = 64;
        rcb.buffer_time_ms = 1; rcb.integrity_period_ms = 10; rcb.trigger_options = 0x7c;
        rcb.options[0] = 0x50; rcb.sequence = 255; rcb.configuration_revision = 7;
        assert(openiec61850_arena_server_rcb_capacity_layout(rcb, 3, &required) == 0);
        assert(required.bytes <= sizeof(server_rcb) && required.alignment <= _Alignof(max_align_t));
        assert(openiec61850_arena_server_rcb_capacity_init(server_rcb, sizeof(server_rcb), rcb, 3, binding, &member, 1) == 0);
        assert(openiec61850_arena_server_rcb_control(server_rcb, sizeof(server_rcb), owner, 1, commands, 7) == 0);
        assert(openiec61850_arena_server_rcb_state(server_rcb, sizeof(server_rcb), &state) == 0);
        assert(state.owner_present == 1 && state.owner_id == 7 && state.owner_generation == 1 && state.enabled == 1);
        assert(state.sequence == 255 && state.buffer_time_ms == 5 && state.integrity_period_ms == 20 && state.options[0] == 0x50);
        assert(openiec61850_arena_server_dispatch_rcb(server_rcb, sizeof(server_rcb), 1, server_rcb, sizeof(server_rcb), policy) == 1);
        assert(openiec61850_arena_server_rcb_disconnect(server_rcb, sizeof(server_rcb), stale, UINT64_MAX) == 0);
        assert(openiec61850_arena_server_rcb_disconnect(server_rcb, sizeof(server_rcb), owner, 2) == 0);
        assert(openiec61850_arena_server_rcb_deinit(server_rcb, sizeof(server_rcb)) == 0);
        state.sequence = 77;
        assert(openiec61850_arena_server_rcb_state(server_rcb, sizeof(server_rcb), &state) == 6 && state.sequence == 77);
        assert(calls == before);
    }
    {
        OpenIec61850ArenaReportOutboxLayout space = {0};
        OpenIec61850ArenaLcbDestinationConfig config = {
            {(const uint8_t *)"LD/set", 6}, {(const uint8_t *)"LD/log", 6}, 2, {0, 0, 0}
        };
        OpenIec61850ArenaLcbCatalog catalog = {lcb_catalog_workspace, sizeof(lcb_catalog_workspace), NULL, 0};
        OpenIec61850ArenaLcbEndpoint endpoint = {0};
        OpenIec61850ArenaModelPolicy policy = {0};
        size_t selected = 99;
        OpenIec61850ArenaLcbCatalogState dimensions = {0};
        assert(openiec61850_arena_lcb_catalog_capacity_layout(3, &space) == 0);
        assert(space.bytes <= sizeof(lcb_catalog_workspace) && space.alignment <= _Alignof(max_align_t));
        assert(openiec61850_arena_lcb_catalog_capacity_init(lcb_catalog_workspace, sizeof(lcb_catalog_workspace), 3, &config, 1, 0) == 0);
        assert(openiec61850_arena_lcb_catalog_state(lcb_catalog_workspace, sizeof(lcb_catalog_workspace), &dimensions) == 0);
        assert(dimensions.count == 1 && dimensions.capacity == 3 && dimensions.selected == 0);
        assert(openiec61850_arena_lcb_catalog_selected(lcb_catalog_workspace, sizeof(lcb_catalog_workspace), &selected) == 0 && selected == 0);
        assert(openiec61850_arena_server_dispatch_lcb_catalog_model(arena, sizeof(arena), 1, arena, sizeof(arena), policy, endpoint, catalog) == 1);
        assert(openiec61850_arena_lcb_catalog_deinit(lcb_catalog_workspace, sizeof(lcb_catalog_workspace)) == 0);
        selected = 99;
        assert(openiec61850_arena_lcb_catalog_selected(lcb_catalog_workspace, sizeof(lcb_catalog_workspace), &selected) == 6 && selected == 99);
    }
    return 0;
}
