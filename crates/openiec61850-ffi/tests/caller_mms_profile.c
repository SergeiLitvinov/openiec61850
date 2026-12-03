/* Original C lifecycle consumer. The application provides memory, transport and time. */
#define OPENIEC61850_CALLER_ONLY
#ifndef OPENIEC61850_CALLER_MMS
#define OPENIEC61850_CALLER_MMS
#endif
#include "openiec61850.h"
static intptr_t receive(void *context, uint8_t *bytes, size_t capacity) {
  (void)context;(void)bytes;(void)capacity;return -1;
}
static intptr_t transmit(void *context, const uint8_t *bytes, size_t length) {
  (void)context;(void)bytes;(void)length;return -1;
}
int openiec61850_caller_mms_probe(void) {
  /* This sample's capacity is checked against the exact build-specific layout. */
  union { max_align_t alignment; uint8_t bytes[65536]; } region={0};
  OpenIec61850ArenaClientConfig config={.maximum_pdu=256,.maximum_packet=256,.maximum_operations=1,.deadline_ms=100};
  OpenIec61850ArenaClientLayout layout={0};
  OpenIec61850ArenaClientIo io={.receive=receive,.transmit=transmit};
  OpenIec61850ArenaClientEvent event={0};
  if(openiec61850_arena_client_layout(config,&layout)!=0||layout.bytes>sizeof(region.bytes)||((uintptr_t)region.bytes%layout.alignment)!=0)return 1;
  if(openiec61850_arena_client_init(region.bytes,layout.bytes,config)!=0)return 2;
  if(openiec61850_arena_client_poll(region.bytes,layout.bytes,io,1,0,&event)!=0)return 3;
  if(openiec61850_arena_client_poll(region.bytes,layout.bytes,io,1,1,&event)!=OPENIEC61850_STATUS_CANCELLED)return 4;
  if(openiec61850_arena_client_deinit(region.bytes,layout.bytes)!=0)return 5;
  if(openiec61850_arena_client_deinit(region.bytes,layout.bytes)!=OPENIEC61850_STATUS_INVALID_STATE)return 6;
  /* Two queried client arenas in the existing region, with separate group metadata. */
  if(layout.bytes>32768)return 7;
  union { max_align_t alignment; uint8_t bytes[2048]; } group={0};
  if(openiec61850_arena_client_init(region.bytes,layout.bytes,config)||openiec61850_arena_client_init(region.bytes+32768,layout.bytes,config))return 8;
  OpenIec61850ArenaClientGroupConfig gc={.abi_version=1,.capacity=2,.maximum_connections=2,.maximum_handshakes=2,
    .maximum_buffered_octets=layout.bytes*2,.deadline_ms=90};
  OpenIec61850ArenaClientLayout gl={0};
  if(openiec61850_arena_client_group_layout(gc,&gl)||gl.bytes>sizeof(group.bytes)||((uintptr_t)group.bytes%gl.alignment))return 9;
  if(openiec61850_arena_client_group_init(group.bytes,gl.bytes,gc))return 10;
  OpenIec61850ArenaClientGroupMember gm={.arena=region.bytes,.length=layout.bytes,.io=io,.buffered_octets=layout.bytes};
  OpenIec61850ArenaClientGroupToken first={0},second={0},fresh={0};
  if(openiec61850_arena_client_group_attach(group.bytes,gl.bytes,gm,1,&first))return 11;
  gm.arena=region.bytes+32768;
  if(openiec61850_arena_client_group_attach(group.bytes,gl.bytes,gm,1,&second))return 12;
  OpenIec61850ArenaClientGroupInfo info={0};
  if(openiec61850_arena_client_group_info(group.bytes,gl.bytes,&info)||info.connections!=2||info.handshakes!=2||info.eligible!=2)return 13;
  OpenIec61850ArenaClientGroupEvent ge={0};
  for(size_t turn=0;turn<2;turn++){
    if(openiec61850_arena_client_group_poll(group.bytes,gl.bytes,1,0,&ge)||!ge.has_connection||ge.token.slot!=turn||ge.member_status)return 14;
  }
  if(openiec61850_arena_client_group_deinit(group.bytes,gl.bytes)!=OPENIEC61850_STATUS_INVALID_STATE)return 15;
  if(openiec61850_arena_client_group_detach(group.bytes,gl.bytes,first,&gm)||gm.arena!=region.bytes)return 16;
  if(openiec61850_arena_client_group_attach(group.bytes,gl.bytes,gm,1,&fresh)||fresh.generation<=first.generation||fresh.slot!=first.slot)return 17;
  if(openiec61850_arena_client_group_member(group.bytes,gl.bytes,first,&gm)!=OPENIEC61850_STATUS_INVALID_STATE)return 18;
  if(openiec61850_arena_client_group_member(group.bytes,gl.bytes,fresh,&gm)||gm.arena!=region.bytes)return 19;
  if(openiec61850_arena_client_group_detach(group.bytes,gl.bytes,fresh,&gm)||openiec61850_arena_client_group_detach(group.bytes,gl.bytes,second,&gm))return 20;
  if(openiec61850_arena_client_group_deinit(group.bytes,gl.bytes))return 21;
  if(openiec61850_arena_client_deinit(region.bytes,layout.bytes)||openiec61850_arena_client_deinit(region.bytes+32768,layout.bytes))return 22;
  return 0;
}
