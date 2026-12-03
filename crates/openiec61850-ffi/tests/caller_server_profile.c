/* Original C caller-owned server/model/journal consumer; no allocator, OS or SCL parser. */
#define OPENIEC61850_CALLER_ONLY
#ifndef OPENIEC61850_CALLER_SERVER
#define OPENIEC61850_CALLER_SERVER
#endif
#include "openiec61850.h"
#define SPAN(x) ((OpenIec61850Bytes){(const uint8_t*)(x),sizeof(x)-1})
static intptr_t receive(void *context,uint8_t *bytes,size_t capacity) {
  (void)context;(void)bytes;(void)capacity;return -1;
}
static intptr_t transmit(void *context,const uint8_t *bytes,size_t length) {
  (void)context;(void)bytes;(void)length;return -1;
}
static int32_t publish_file(void *context,const uint8_t *bytes,size_t length) {
  (void)context;(void)bytes;(void)length;return 1;
}
static unsigned accepts;
static int32_t next_accept;
static int32_t accept_driver(void *context) {
  (void)context;
  ++accepts;
  return next_accept;
}
int openiec61850_caller_server_probe(void) {
  static union { max_align_t align; uint8_t bytes[65536]; } server;
  static union { max_align_t align; uint8_t bytes[32768]; } model;
  static union { max_align_t align; uint8_t bytes[16384]; } journal;
  static union { max_align_t align; uint8_t bytes[2048]; } source;
  OpenIec61850ArenaServerConfig config={.maximum_pdu=256,.maximum_packet=256,.maximum_operations=1,.deadline_ms=100,
    .policy={.max_pdu_octets=256,.local_detail_called=256,.max_outstanding_calling=1,.max_outstanding_called=1,
      .max_nesting_level=4,.version=1,.has_local_detail_called=1,.has_max_nesting_level=1}};
  OpenIec61850ArenaServerLayout layout={0};
  OpenIec61850ArenaServerIo io={.receive=receive,.transmit=transmit};
  OpenIec61850ArenaServerEvent event={0};
  if(openiec61850_arena_server_layout(config,&layout)||layout.bytes>sizeof(server.bytes)||((uintptr_t)server.bytes%layout.alignment))return 1;
  if(openiec61850_arena_server_init(server.bytes,layout.bytes,config,(OpenIec61850Bytes){0},(OpenIec61850Bytes){0}))return 2;
  if(openiec61850_arena_server_poll(server.bytes,layout.bytes,io,1,0,&event))return 3;
  uint32_t obtained=99;
  if(openiec61850_arena_server_obtain_file_begin(server.bytes,layout.bytes,1,50,source.bytes,sizeof(source.bytes),2)!=OPENIEC61850_STATUS_INVALID_STATE)return 34;
  if(openiec61850_arena_server_obtain_file_queue(server.bytes,layout.bytes,1,1)!=OPENIEC61850_STATUS_INVALID_STATE)return 35;
  if(openiec61850_arena_server_obtain_file_accept(server.bytes,layout.bytes,1,0)!=OPENIEC61850_STATUS_INVALID_STATE)return 36;
  if(openiec61850_arena_server_obtain_file_finish(server.bytes,layout.bytes,1,publish_file,0,&obtained)!=OPENIEC61850_STATUS_INVALID_STATE||obtained!=99)return 37;
  if(openiec61850_arena_server_poll(server.bytes,layout.bytes,io,1,1,&event)!=OPENIEC61850_STATUS_CANCELLED)return 4;
  if(openiec61850_arena_server_deinit(server.bytes,layout.bytes))return 5;
  /* Reuse the existing model/source regions for a two-server group, then return them. */
  if(layout.bytes>sizeof(model.bytes))return 17;
  if(openiec61850_arena_server_init(server.bytes,layout.bytes,config,(OpenIec61850Bytes){0},(OpenIec61850Bytes){0}))return 18;
  if(openiec61850_arena_server_init(model.bytes,layout.bytes,config,(OpenIec61850Bytes){0},(OpenIec61850Bytes){0}))return 19;
  OpenIec61850ArenaServerGroupConfig gc={.abi_version=1,.capacity=2,.maximum_connections=2,.maximum_handshakes=2,
    .maximum_buffered_octets=layout.bytes*2,.deadline_ms=90};
  OpenIec61850ArenaServerLayout group_layout={0};
  if(openiec61850_arena_server_group_layout(gc,&group_layout)||group_layout.bytes>sizeof(source.bytes)||((uintptr_t)source.bytes%group_layout.alignment))return 20;
  if(openiec61850_arena_server_group_init(source.bytes,group_layout.bytes,gc))return 21;
  OpenIec61850ArenaServerGroupMember gm={.arena=server.bytes,.length=layout.bytes,.io=io,.buffered_octets=layout.bytes};
  OpenIec61850ArenaServerGroupToken t1={0},t2={0},fresh={0};
  accepts=0;
  next_accept=0;
  t1.generation=99;
  if(openiec61850_arena_server_group_accept(source.bytes,group_layout.bytes,gm,1,accept_driver,&t1)
      ||t1.generation||t1.owner||accepts!=1)return 70;
  next_accept=-1;
  t1.generation=99;
  if(openiec61850_arena_server_group_accept(source.bytes,group_layout.bytes,gm,1,accept_driver,&t1)
      !=OPENIEC61850_STATUS_OPERATION_FAILED||t1.generation!=99||accepts!=2)return 71;
  next_accept=1;
  if(openiec61850_arena_server_group_accept(source.bytes,group_layout.bytes,gm,1,accept_driver,&t1)
      ||t1.generation!=1||accepts!=3)return 22;
  if(openiec61850_arena_server_group_accept(source.bytes,group_layout.bytes,gm,1,accept_driver,&t2)
      !=OPENIEC61850_STATUS_INVALID_ARGUMENT||accepts!=3)return 72;
  gm.arena=model.bytes;
  ++gm.buffered_octets;
  if(openiec61850_arena_server_group_accept(source.bytes,group_layout.bytes,gm,1,accept_driver,&t2)
      !=OPENIEC61850_STATUS_RESOURCE_LIMIT||t2.generation||accepts!=3)return 73;
  --gm.buffered_octets;
  if(openiec61850_arena_server_group_attach(source.bytes,group_layout.bytes,gm,1,&t2))return 23;
  OpenIec61850ArenaServerRcbAssociation first={17,1},second={18,1},duplicate={17,2};
  if(openiec61850_arena_server_group_bind_association(source.bytes,group_layout.bytes,t1,first)
      ||openiec61850_arena_server_group_bind_association(source.bytes,group_layout.bytes,t1,first)
      ||openiec61850_arena_server_group_bind_association(source.bytes,group_layout.bytes,t2,duplicate)!=OPENIEC61850_STATUS_INVALID_STATE
      ||openiec61850_arena_server_group_bind_association(source.bytes,group_layout.bytes,t2,second))return 75;
  OpenIec61850ArenaServerGroupInfo gi={0};
  if(openiec61850_arena_server_group_info(source.bytes,group_layout.bytes,&gi)||gi.connections!=2||gi.handshakes!=2||gi.eligible!=2)return 24;
  OpenIec61850ArenaServerGroupEvent ge={0};
  for(size_t turn=0;turn<2;turn++){
    if(openiec61850_arena_server_group_poll(source.bytes,group_layout.bytes,1,0,&ge)||!ge.has_connection||ge.token.slot!=turn||ge.member_status)return 25;
  }
  if(openiec61850_arena_server_group_deinit(source.bytes,group_layout.bytes)!=OPENIEC61850_STATUS_INVALID_STATE)return 26;
  if(openiec61850_arena_server_group_detach(source.bytes,group_layout.bytes,t1,&gm)||gm.arena!=server.bytes)return 27;
  if(openiec61850_arena_server_group_accept(source.bytes,group_layout.bytes,gm,1,accept_driver,&fresh)
      !=OPENIEC61850_STATUS_INVALID_STATE||fresh.generation||accepts!=3)return 74;
  if(openiec61850_arena_server_group_attach(source.bytes,group_layout.bytes,gm,1,&fresh)||fresh.generation<=t1.generation||fresh.slot!=t1.slot)return 28;
  if(openiec61850_arena_server_group_bind_association(source.bytes,group_layout.bytes,t1,first)!=OPENIEC61850_STATUS_INVALID_STATE
      ||openiec61850_arena_server_group_bind_association(source.bytes,group_layout.bytes,fresh,duplicate)!=OPENIEC61850_STATUS_INVALID_STATE
      ||openiec61850_arena_server_group_bind_association(source.bytes,group_layout.bytes,fresh,first))return 76;
  if(openiec61850_arena_server_group_member(source.bytes,group_layout.bytes,t1,&gm)!=OPENIEC61850_STATUS_INVALID_STATE)return 29;
  if(openiec61850_arena_server_group_member(source.bytes,group_layout.bytes,fresh,&gm)||gm.arena!=server.bytes)return 30;
  if(openiec61850_arena_server_group_detach(source.bytes,group_layout.bytes,fresh,&gm)||openiec61850_arena_server_group_detach(source.bytes,group_layout.bytes,t2,&gm))return 31;
  if(openiec61850_arena_server_group_deinit(source.bytes,group_layout.bytes))return 32;
  if(openiec61850_arena_server_deinit(server.bytes,layout.bytes)||openiec61850_arena_server_deinit(model.bytes,layout.bytes))return 33;
  OpenIec61850ArenaModelConfig limits={.maximum_variables=1,.maximum_lists=1,.maximum_identifier_bytes=64,
    .maximum_schema_bytes=16,.maximum_value_bytes=16,.maximum_definition_bytes=128,.maximum_batch=1,
    .maximum_pdu=256,.maximum_depth=4,.maximum_nodes=16,.maximum_work=256};
  OpenIec61850ArenaDeviceConfig device={.server=config,.model=limits,.maximum_bytes=sizeof(server.bytes)};
  OpenIec61850ArenaDeviceLayout needed={0};
  OpenIec61850ArenaDeviceBinding bound={0};
  if(openiec61850_arena_device_layout(device,&needed)||needed.arena.bytes>sizeof(server.bytes))return 6;
  if(openiec61850_arena_device_bind(server.bytes,needed.arena.bytes,device,io,&bound))return 38;
  if(bound.member.buffered_octets!=needed.charged_bytes || bound.model_bytes!=needed.model_bytes)return 39;
  if(openiec61850_arena_server_init(bound.member.arena,bound.member.length,config,(OpenIec61850Bytes){0},(OpenIec61850Bytes){0}))return 40;
  uint8_t schema[]={0x83,0},value[]={0x83,1,0xff};
  OpenIec61850ArenaModelVariable row={.scope=1,.writable=1,.domain=SPAN("LD"),.item=SPAN("LLN0$ST$x"),
    .schema={schema,sizeof(schema)},.value={value,sizeof(value)}};
  if(openiec61850_arena_model_init(bound.model,bound.model_bytes,limits,&row,1))return 7;
  schema[0]=value[0]=0; /* The library copied engineering and process bytes. */
  uint8_t copied[3]={0};size_t required=0;
  if(openiec61850_arena_model_copy_value(bound.model,bound.model_bytes,0,copied,sizeof(copied),&required)||required!=3||copied[0]!=0x83||copied[2]!=0xff)return 8;
  OpenIec61850ArenaJournalSeed seed={.namespace_=73,.domain=SPAN("LD"),.item=SPAN("LLN0$log"),.variable=SPAN("x")};
  OpenIec61850ArenaJournalStoreConfig jc={.maximum_records=1,.maximum_record_bytes=256,.maximum_total_bytes=256,
    .maximum_pdu=256,.page={.encoding=1,.maximum_entries=1,.maximum_variables=1,.maximum_entry_id=8,.maximum_text=64},
    .maximum_value_bytes=16,.maximum_depth=4,.maximum_nodes=16};
  OpenIec61850ArenaSclJournalLayout jl={0};
  if(openiec61850_arena_journal_seed_layout(seed,jc,&jl)||jl.journal.bytes>sizeof(journal.bytes)||jl.source_bytes>sizeof(source.bytes))return 9;
  if(openiec61850_arena_journal_seed_init(seed,jc,journal.bytes,jl.journal.bytes,source.bytes,jl.source_bytes))return 10;
  if(openiec61850_arena_scl_journal_check(source.bytes,jl.source_bytes,journal.bytes,jl.journal.bytes,0))return 11;
  /* An unavailable hosted graph is refused without reading even one byte through the pointer. */
  if(openiec61850_arena_scl_journal_check(source.bytes,jl.source_bytes,journal.bytes,jl.journal.bytes,
      (const OpenIec61850SclEngineering*)(uintptr_t)0x1000)!=OPENIEC61850_STATUS_INVALID_STATE)return 12;
  if(openiec61850_arena_scl_journal_source_deinit(source.bytes,jl.source_bytes))return 13;
  if(openiec61850_arena_journal_store_deinit(journal.bytes,jl.journal.bytes))return 14;
  if(openiec61850_arena_model_deinit(bound.model,bound.model_bytes))return 15;
  if(openiec61850_arena_server_deinit(bound.member.arena,bound.member.length))return 41;
  if(openiec61850_arena_reconfiguration_publish_control_plans(0,0,0,0,0,
      (OpenIec61850ArenaModelProducerReconfiguration){0},(OpenIec61850ArenaModelServiceOwners){0},0,
      (OpenIec61850ArenaControlRebindings){0},2)!=OPENIEC61850_STATUS_INVALID_ARGUMENT)return 16;
  const uint8_t entry[] = {
    0x30, 20, 0x80, 2, 'i', 'd', 0xa1, 2, 0x30, 0,
    0xa2, 10, 0x80, 4, 0, 0, 0, 1, 0xa2, 2, 0xa1, 0
  };
  const OpenIec61850ArenaJournalCheckpointRecord saved = {{entry, sizeof(entry)}, 42};
  OpenIec61850ArenaJournalCheckpointRecord restored = {0};
  OpenIec61850ArenaJournalCheckpointBounds bounds = {0};
  uint8_t encoded[sizeof(entry)] = {0};
  const OpenIec61850ArenaJournalSeedHistory history = {&saved, 1, 17, 18};
  const uint8_t invalid_entry[] = {0};
  const OpenIec61850ArenaJournalCheckpointRecord invalid = {{invalid_entry, sizeof(invalid_entry)}, 42};
  const OpenIec61850ArenaJournalSeedHistory damaged = {&invalid, 1, 17, 18};
  if (openiec61850_arena_journal_seed_restore(seed, jc, journal.bytes, jl.journal.bytes,
      source.bytes, jl.source_bytes, damaged) != OPENIEC61850_STATUS_MALFORMED_INPUT) return 24;
  if (openiec61850_arena_journal_store_checkpoint_bounds(journal.bytes, jl.journal.bytes,
      &bounds) != OPENIEC61850_STATUS_INVALID_STATE) return 25;
  if (openiec61850_arena_scl_journal_source_deinit(source.bytes, jl.source_bytes)
      != OPENIEC61850_STATUS_INVALID_STATE) return 26;
  if (openiec61850_arena_journal_seed_restore(seed, jc, journal.bytes, jl.journal.bytes,
      source.bytes, jl.source_bytes, history)) return 17;
  if (openiec61850_arena_scl_journal_check(source.bytes, jl.source_bytes,
      journal.bytes, jl.journal.bytes, NULL)) return 22;
  if (openiec61850_arena_journal_store_checkpoint_bounds(journal.bytes, jl.journal.bytes,
      &bounds) || bounds.retained_from != 17 || bounds.next_position != 18) return 18;
  if (openiec61850_arena_journal_store_copy_record(journal.bytes, jl.journal.bytes,
      bounds.retained_from, encoded, sizeof(encoded), &restored) ||
      restored.encoded.data != encoded || restored.encoded.length != sizeof(entry) ||
      restored.time_key != saved.time_key) return 19;
  for (size_t i = 0; i < sizeof(entry); ++i) {
    if (encoded[i] != entry[i]) return 20;
  }
  if (openiec61850_arena_journal_store_deinit(journal.bytes, jl.journal.bytes)) return 21;
  if (openiec61850_arena_scl_journal_source_deinit(source.bytes, jl.source_bytes)) return 23;
  return 0;
}
