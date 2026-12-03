/* Original C consumer for the caller-only profile. No OS, allocator or socket ownership. */
#define OPENIEC61850_CALLER_ONLY
#include "openiec61850.h"

#if defined(OPENIEC61850_CALLER_GOOSE)
static intptr_t goose_accept(void *context,const uint8_t *frame,size_t length) {
  (void)context;
  return frame&&length>26?(intptr_t)length:-2;
}
static int goose_probe(void) {
  union { max_align_t alignment; uint8_t bytes[5120]; } region;
  OpenIec61850GooseArenaLayout layout={0};
  if(openiec61850_goose_arena_layout(&layout)!=0||layout.bytes>sizeof region.bytes)return 1;
  OpenIec61850GooseArenaConfig config={.abi_version=1,.mode=1,.configuration_revision=17,
    .minimum_interval_ms=1,.maximum_interval_ms=50,.time_allowed_to_live_multiplier=3,
    .interval_count=2,.intervals_ms={3,11}};
  if(openiec61850_goose_arena_init(region.bytes,layout.bytes,config,0)!=0)return 2;
  OpenIec61850GooseArenaResult result={0};
  static uint8_t workspace[OPENIEC61850_GOOSE_FRAME_WORKSPACE_OCTETS],wire[1522];
  static const uint8_t data[]={0x83,1,0};
  OpenIec61850Bytes current={data,sizeof data},accepted={0};
  if(openiec61850_goose_arena_prepare_payload(region.bytes,layout.bytes,0,0,current,accepted,0,&result)!=0||result.time_allowed_to_live_ms!=9)return 3;
  OpenIec61850GoosePublishFrame frame={.destination={1,12,205,1,0,1},.source={2,0,0,0,0,1},.app_id=1,
    .control_block_reference={(const uint8_t*)"LD/LLN0$GO$curve",sizeof "LD/LLN0$GO$curve"-1},
    .data_set={(const uint8_t*)"LD/LLN0$set",sizeof "LD/LLN0$set"-1},.data_entry_count=1,.all_data={data,sizeof data}};
  size_t wire_length=0;
  if(openiec61850_goose_arena_encode_frame(region.bytes,layout.bytes,result.ticket,frame,workspace,sizeof workspace,wire,sizeof wire,&wire_length)!=0)return 7;
  OpenIec61850GooseDecodeConfig bounds={1522,1492,256,256,1400};
  OpenIec61850GooseData entry={0};OpenIec61850GooseFrame decoded={0};
  if(openiec61850_goose_decode_frame(bounds,wire,wire_length,&entry,1,&decoded)!=0||decoded.time_allowed_to_live_ms!=9)return 8;
  if(openiec61850_goose_arena_commit(region.bytes,layout.bytes,result.ticket,1)!=0)return 4;
  if(openiec61850_goose_arena_state_changed(region.bytes,layout.bytes,1)!=0)return 5;
  if(openiec61850_goose_arena_deinit(region.bytes,layout.bytes)!=0)return 6;
  if(openiec61850_goose_arena_bound_frame_layout(&layout)!=0||layout.bytes>sizeof region.bytes)return 9;
  if(openiec61850_goose_arena_retained_init(region.bytes,layout.bytes,config,0)!=0)return 10;
  OpenIec61850GoosePayload sample={.data=current,.count=1};
  frame.all_data=(OpenIec61850Bytes){0};
  frame.data_entry_count=0;
  OpenIec61850GooseFramePlan plan={.destination={1,12,205,1,0,1},.source={2,0,0,0,0,1},.app_id=1,
    .configuration_revision=17,.control_block_reference="LD/LLN0$GO$curve",.data_set="LD/LLN0$set",
    .reference_lengths={sizeof "LD/LLN0$GO$curve"-1,sizeof "LD/LLN0$set"-1,0}};
  if(openiec61850_goose_frame_plan_view(&plan,&frame)!=0)return 15;
  if(openiec61850_goose_arena_bind_frame_plan(region.bytes,layout.bytes,&plan)!=0)return 16;
  if(openiec61850_goose_arena_prepare_retained(region.bytes,layout.bytes,0,0,sample,&result)!=0)return 11;
  uint8_t sent=0;
  if(openiec61850_goose_arena_flush_bound_frame(region.bytes,layout.bytes,result.ticket,workspace,sizeof workspace,goose_accept,NULL,&sent)!=0||sent!=1)return 13;
  if(openiec61850_goose_arena_deinit(region.bytes,layout.bytes)!=0)return 14;

  return 0;
}
#endif

struct peer { uint64_t wall; unsigned sends; uint8_t request[48]; };
static uint64_t monotonic(void *context) { (void)context;return 0; }
static uint64_t timestamp(void *context) { return ((struct peer*)context)->wall; }
static void put64(uint8_t *bytes,uint64_t value) {
  for(unsigned i=0;i<8;i++)bytes[i]=(uint8_t)(value>>(56u-i*8u));
}
static uint64_t get64(const uint8_t *bytes) {
  uint64_t value=0;for(unsigned i=0;i<8;i++)value=(value<<8)|bytes[i];return value;
}
static intptr_t transmit(void *context,const uint8_t *bytes,size_t length) {
  struct peer *peer=context;if(length!=48)return -3;
  for(size_t i=0;i<48;i++){peer->request[i]=bytes[i];}peer->sends++;return 48;
}
static intptr_t receive(void *context,uint8_t *bytes,size_t capacity) {
  struct peer *peer=context;if(capacity<48)return -3;
  for(size_t i=0;i<48;i++)bytes[i]=0;
  bytes[0]=(peer->request[0]&0x38)|4;bytes[1]=2;
  for(size_t i=0;i<8;i++)bytes[24+i]=peer->request[40+i];
  uint64_t origin=get64(peer->request+40);
  put64(bytes+32,origin+(UINT64_C(1)<<30));put64(bytes+40,origin+(UINT64_C(1)<<31));return 48;
}
int openiec61850_caller_probe(void) {
  uint32_t features=OPENIEC61850_BUILD_CALLER_SNTP;
#if defined(OPENIEC61850_CALLER_GOOSE)
  features|=OPENIEC61850_BUILD_CALLER_GOOSE;
  if(goose_probe()!=0)return 50;
  const uint8_t sv_codes[]={13,14};
  const uint64_t sv_words[]={UINT64_MAX,0xffffff};
  uint64_t sv_decoded[2]={0};
  uint8_t sv_sample[6]={0};
  const OpenIec61850Bytes sv_layout={sv_codes,sizeof sv_codes};
  const OpenIec61850Bytes sv_input={sv_sample,sizeof sv_sample};
  if(openiec61850_sv_sample_encode(sv_layout,sv_words,2,sv_sample,sizeof sv_sample)!=0)return 51;
  if(openiec61850_sv_sample_decode(sv_layout,sv_input,sv_decoded,2)!=0||sv_decoded[0]!=sv_words[0]||sv_decoded[1]!=sv_words[1])return 52;
#endif
#if defined(OPENIEC61850_CALLER_MMS)
  features|=OPENIEC61850_BUILD_CALLER_MMS;
  extern int openiec61850_caller_mms_probe(void);
  if(openiec61850_caller_mms_probe()!=0)return 20;
#endif
#if defined(OPENIEC61850_CALLER_SERVER)
  features|=OPENIEC61850_BUILD_CALLER_SERVER;
  extern int openiec61850_caller_server_probe(void);
  if(openiec61850_caller_server_probe()!=0)return 30;
#endif
#if defined(OPENIEC61850_CALLER_R_SESSION)
  features|=OPENIEC61850_BUILD_CALLER_R_SESSION;
  extern int openiec61850_caller_r_session_probe(void);
  if(openiec61850_caller_r_session_probe()!=0)return 40;
#endif
  if(openiec61850_abi_version()!=1||openiec61850_build_features()!=features)return 1;
  union { max_align_t alignment; uint8_t bytes[4096]; } region;
  OpenIec61850SntpArenaLayout layout={0};
  if(openiec61850_sntp_arena_layout(2,&layout)!=0||layout.bytes>sizeof(region.bytes)||((uintptr_t)region.bytes%layout.alignment)!=0)return 2;
  struct peer peers[2]={{.wall=UINT64_C(100)<<32},{0}};
  OpenIec61850SntpPoolSource sources[2]={0};
  for(size_t i=0;i<2;i++) {
    sources[i].config=(OpenIec61850SntpConfig){.abi_version=1,.min_interval_ms=15000,.max_rejected_packets=4,.max_delay_ms=60000,.max_offset_seconds=86400};
    sources[i].driver=(OpenIec61850SntpDriver){.context=&peers[i],.receive=receive,.transmit=transmit,.monotonic_ms=monotonic,.ntp_timestamp=timestamp};
    sources[i].version=(uint32_t)(3+i);
  }
  OpenIec61850SntpPoolConfig policy={.abi_version=1,.oscillator_ppm=15,.min_agree=2,.max_age_ms=1000,.max_distance_q32=UINT64_C(2)<<32,.timeout_ms=100};
  OpenIec61850SntpPoolResult result={0};
  if(openiec61850_sntp_arena_init(region.bytes,layout.bytes,policy,sources,2)!=0)return 3;
  if(openiec61850_sntp_arena_start(region.bytes,layout.bytes,1000,&result)!=0)return 4;
  for(size_t i=0;i<2;i++) {
    if(openiec61850_sntp_arena_poll(region.bytes,layout.bytes,1000,&result)!=0||result.action!=1||result.source!=i)return 5;
    if(openiec61850_sntp_arena_poll(region.bytes,layout.bytes,1000,&result)!=0||result.query.event!=2)return 6;
    if(peers[i].request[0]!=(i==0?0x1b:0x23))return 7;
    peers[0].wall+=UINT64_C(1)<<32;
    if(openiec61850_sntp_arena_poll(region.bytes,layout.bytes,1000,&result)!=0||result.query.event!=6)return 8;
  }
  if(openiec61850_sntp_arena_poll(region.bytes,layout.bytes,1000,&result)!=0||result.action!=4||result.agreeing!=2||result.query.next_allowed_ms!=15000)return 9;
  if(openiec61850_sntp_arena_stop(region.bytes,layout.bytes,&result)!=0||result.running!=0)return 10;
  if(openiec61850_sntp_arena_deinit(region.bytes,layout.bytes)!=0)return 11;
  if(openiec61850_sntp_arena_deinit(region.bytes,layout.bytes)!=OPENIEC61850_STATUS_INVALID_STATE)return 12;
  return 0;
}
#if defined(OPENIEC61850_CALLER_PROBE_MAIN)
int main(void) { return openiec61850_caller_probe(); }
#endif
