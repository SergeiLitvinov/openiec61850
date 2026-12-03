/* Original fixture exercises the public ABI; no peer implementation is incorporated. */
/* Test calls and their checks must run in release builds as well. */
#undef NDEBUG
#include "openiec61850.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
_Static_assert(sizeof(OpenIec61850SntpSample)==56,"sample layout");
_Static_assert(sizeof(OpenIec61850SntpResult)==88,"result layout");
_Static_assert(offsetof(OpenIec61850SntpPoolResult,source)==88,"pool source layout");
_Static_assert(sizeof(((OpenIec61850SntpPoolResult*)0)->reserved)==7,"pool reserved layout");
struct driver { uint64_t now,wall; unsigned sends,drops; uint8_t request[48]; int reply; };
static void put(uint8_t *p,uint64_t x) {for(unsigned i=0;i<8;i++)p[i]=(uint8_t)(x>>(56u-i*8u));}
static uint64_t get(const uint8_t *p) {uint64_t x=0;for(unsigned i=0;i<8;i++)x=(x<<8)|p[i];return x;}
static uint64_t mono(void *ctx){return ((struct driver*)ctx)->now;}
static uint64_t wall(void *ctx){return ((struct driver*)ctx)->wall;}
static void release(void *ctx){((struct driver*)ctx)->drops++;}
static intptr_t send_packet(void *ctx,const uint8_t *p,size_t n) {
  struct driver *d=ctx;assert(n==48);assert(p[0]==0x23||p[0]==0x1b);memcpy(d->request,p,48);d->sends++;return (intptr_t)n;
}
static intptr_t receive_packet(void *ctx,uint8_t *p,size_t capacity) {
  struct driver *d=ctx;assert(capacity==49);if(d->reply==0)return -1;
  memset(p,0,48);p[0]=(d->request[0]&0x38)|4;p[1]=1;memcpy(p+24,d->request+40,8);
  const uint64_t origin=get(d->request+40);
  if(d->reply==1){put(p+32,origin+(UINT64_C(1)<<30));put(p+40,origin+(UINT64_C(1)<<31));}
  else {p[0]=0xe4;p[1]=0;memcpy(p+12,d->reply==2?"RATE":"RSTR",4);}
  d->reply=0;return 48;
}
int main(void) {
  assert(openiec61850_build_features()==(OPENIEC61850_BUILD_HOSTED|OPENIEC61850_BUILD_CALLER_SNTP|OPENIEC61850_BUILD_CALLER_MMS|OPENIEC61850_BUILD_CALLER_SERVER|OPENIEC61850_BUILD_CALLER_R_SESSION|OPENIEC61850_BUILD_CALLER_GOOSE));
  struct driver d={.wall=UINT64_C(100)<<32};
  const OpenIec61850SntpConfig config={.abi_version=1,.min_interval_ms=15000,.max_rejected_packets=4,.max_delay_ms=60000,.max_offset_seconds=86400};
  const OpenIec61850SntpDriver driver={.context=&d,.receive=receive_packet,.transmit=send_packet,.monotonic_ms=mono,.ntp_timestamp=wall,.destroy=release};
  OpenIec61850SntpClient *client=NULL;OpenIec61850SntpResult result={0};
  assert(openiec61850_sntp_client_create(config,driver,&client)==0);assert(d.drops==0);
  assert(openiec61850_sntp_client_begin(client,1000,&result)==0);assert(result.state==1);
  assert(openiec61850_sntp_client_poll(client,1000,&result)==0);assert(result.event==2);
  assert(openiec61850_sntp_client_poll(client,1000,&result)==0);assert(result.event==1);assert(d.sends==1);
  d.wall=UINT64_C(101)<<32;d.reply=1;
  assert(openiec61850_sntp_client_poll(client,1000,&result)==0);assert(result.event==6);assert(result.state==0);
  assert(result.sample.delay_q32==(INT64_C(3)<<30));assert(result.sample.offset_q32==-(INT64_C(1)<<29));
  assert(openiec61850_sntp_client_begin(client,1000,&result)==OPENIEC61850_STATUS_INVALID_STATE);assert(result.error==5);
  d.now=15000;d.reply=2;assert(openiec61850_sntp_client_begin(client,100000,&result)==0);
  assert(openiec61850_sntp_client_poll(client,100000,&result)==0);
  assert(openiec61850_sntp_client_poll(client,100000,&result)==0);assert(result.event==5);assert(memcmp(result.kiss_code,"RATE",4)==0);assert(result.next_allowed_ms==45000);
  assert(openiec61850_sntp_client_cancel(client,&result)==0);assert(result.next_allowed_ms==45000);
  d.now=45000;d.wall=UINT64_C(102)<<32;d.reply=3;assert(openiec61850_sntp_client_begin(client,100000,&result)==0);
  assert(openiec61850_sntp_client_poll(client,100000,&result)==0);assert(openiec61850_sntp_client_poll(client,100000,&result)==0);assert(result.state==3);
  assert(openiec61850_sntp_client_cancel(client,&result)==0);assert(result.state==3);
  assert(openiec61850_sntp_client_begin(client,100000,&result)==OPENIEC61850_STATUS_INVALID_STATE);assert(result.error==4);
  openiec61850_sntp_client_destroy(client);assert(d.drops==1);openiec61850_sntp_client_destroy(NULL);
  OpenIec61850SntpClient *rejected=(OpenIec61850SntpClient*)(uintptr_t)1;
  assert(openiec61850_sntp_client_create_with_version(config,driver,2,&rejected)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
  assert(rejected==(OpenIec61850SntpClient*)(uintptr_t)1&&d.drops==1);
  assert(openiec61850_sntp_client_create_with_version(config,driver,3,&client)==0);
  assert(openiec61850_sntp_client_begin(client,100000,&result)==0);
  assert(openiec61850_sntp_client_poll(client,100000,&result)==0&&d.request[0]==0x1b);
  d.wall+=UINT64_C(1)<<32;d.reply=1;
  assert(openiec61850_sntp_client_poll(client,100000,&result)==0&&result.event==6);
  openiec61850_sntp_client_destroy(client);assert(d.drops==2);
  struct driver timed = {.now = UINT64_MAX - 99, .wall = UINT64_C(100) << 32};
  OpenIec61850SntpDriver timed_driver = driver;
  timed_driver.context = &timed;
  OpenIec61850SntpScheduleResult scheduled = {0};
  assert(openiec61850_sntp_client_create(config, timed_driver, &client) == 0);
  assert(openiec61850_sntp_client_start_schedule(client, 15000, 100, 0, &scheduled) == 0);
  assert(openiec61850_sntp_client_poll_schedule(client, &scheduled) == OPENIEC61850_STATUS_INVALID_ARGUMENT);
  assert(scheduled.running == 0 && scheduled.query.error == 1 && timed.sends == 0);
  assert(openiec61850_sntp_client_start_schedule(client, 15000, 99, 0, &scheduled) == 0);
  assert(openiec61850_sntp_client_poll_schedule(client, &scheduled) == 0);
  assert(scheduled.action == 2 && scheduled.deadline_ms == UINT64_MAX);
  assert(openiec61850_sntp_client_poll_schedule(client, &scheduled) == 0 && scheduled.query.event == 2);
  timed.now = UINT64_MAX - 1;
  timed.wall = UINT64_C(101) << 32;
  timed.reply = 1;
  assert(openiec61850_sntp_client_poll_schedule(client, &scheduled) == 0);
  assert(scheduled.action == 3 && scheduled.query.event == 6 && scheduled.running == 0);
  assert(scheduled.query.sample.delay_q32 == (INT64_C(3) << 30));
  assert(scheduled.deadline_ms == 0 && scheduled.next_due_ms == 0);
  assert(scheduled.query.next_allowed_ms == UINT64_MAX && timed.sends == 1);
  openiec61850_sntp_client_destroy(client);
  assert(timed.drops == 1);
  struct driver peers[2]={{.wall=UINT64_C(100)<<32},{.wall=UINT64_C(100)<<32}};
  OpenIec61850SntpPoolSource sources[2]={0};
  for(size_t i=0;i<2;i++){sources[i].config=config;sources[i].driver=driver;sources[i].driver.context=&peers[i];sources[i].version=(uint32_t)(3+i);}
  sources[1].driver.monotonic_ms=NULL;
  sources[1].driver.ntp_timestamp=NULL;
  sources[1].driver.is_cancelled=NULL;
  const OpenIec61850SntpPoolConfig policy={.abi_version=1,.oscillator_ppm=15,.min_agree=2,.max_age_ms=1000,.max_distance_q32=UINT64_C(2)<<32,.timeout_ms=100};
  OpenIec61850SntpPool *pool=NULL;OpenIec61850SntpPoolResult pooled={0};
  assert(openiec61850_sntp_pool_create(policy,sources,2,&pool)==0);
  assert(openiec61850_sntp_pool_start(pool,1000,&pooled)==0&&pooled.running==1);
  for(size_t i=0;i<2;i++) {
    assert(openiec61850_sntp_pool_poll(pool,1000,&pooled)==0&&pooled.action==1&&pooled.source==i);
    assert(openiec61850_sntp_pool_poll(pool,1000,&pooled)==0&&pooled.query.event==2);
    peers[0].wall+=UINT64_C(1)<<32;peers[i].reply=1;
    assert(openiec61850_sntp_pool_poll(pool,1000,&pooled)==0&&pooled.query.event==6);
  }
  assert(openiec61850_sntp_pool_poll(pool,1000,&pooled)==0&&pooled.action==4&&pooled.selection_error==0&&pooled.agreeing==2&&pooled.source==0);
  OpenIec61850SntpPoolResult idle;
  assert(openiec61850_sntp_pool_poll(pool,1000,&idle)==OPENIEC61850_STATUS_INVALID_STATE);
  assert(idle.running==0&&idle.action==0&&idle.query.error==3&&idle.source==SIZE_MAX);
  assert(openiec61850_sntp_pool_start(pool,0,&idle)==OPENIEC61850_STATUS_OPERATION_FAILED);
  assert(idle.running==0&&idle.action==0&&idle.query.error==7&&idle.source==SIZE_MAX);
  assert(pooled.query.sample.delay_q32==(INT64_C(3)<<30));
  assert(pooled.query.next_allowed_ms==15000);
  assert(openiec61850_sntp_pool_start(pool,1000,&pooled)==0);
  for(size_t i=0;i<2;i++)assert(openiec61850_sntp_pool_poll(pool,1000,&pooled)==0&&pooled.action==3&&pooled.query.error==5);
  assert(openiec61850_sntp_pool_poll(pool,1000,&pooled)==0&&pooled.selection_error==2);
  assert(openiec61850_sntp_pool_stop(pool,&pooled)==0&&!pooled.running);
  openiec61850_sntp_pool_destroy(pool);openiec61850_sntp_pool_destroy(NULL);
  assert(peers[0].drops==1&&peers[1].drops==1);
  union { max_align_t alignment; unsigned char bytes[8192]; } arena;
  OpenIec61850SntpArenaLayout layout={0};
  assert(openiec61850_sntp_arena_layout(2,&layout)==0);
  assert(layout.bytes<=sizeof(arena.bytes)&&((uintptr_t)arena.bytes%layout.alignment)==0);
  memset(peers,0,sizeof(peers));peers[0].wall=UINT64_C(100)<<32;
  memset(sources,0,sizeof(sources));
  for(size_t i=0;i<2;i++){sources[i].config=config;sources[i].driver=driver;sources[i].driver.context=&peers[i];sources[i].version=(uint32_t)(3+i);}
  sources[1].driver.monotonic_ms=NULL;
  sources[1].driver.ntp_timestamp=NULL;
  sources[1].driver.is_cancelled=NULL;
  assert(openiec61850_sntp_arena_init(arena.bytes,layout.bytes-1,policy,sources,2)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
  assert(openiec61850_sntp_arena_init(arena.bytes,layout.bytes,policy,sources,2)==0);
  memset(sources,0,sizeof(sources)); /* Source records are borrowed only during init. */
  assert(openiec61850_sntp_arena_start(arena.bytes,layout.bytes,1000,&pooled)==0);
  for(size_t i=0;i<2;i++){
    assert(openiec61850_sntp_arena_poll(arena.bytes,layout.bytes,1000,&pooled)==0&&pooled.action==1&&pooled.source==i);
    assert(openiec61850_sntp_arena_poll(arena.bytes,layout.bytes,1000,&pooled)==0&&pooled.query.event==2);
    assert(peers[i].request[0]==(i==0?0x1b:0x23));
    peers[0].wall+=UINT64_C(1)<<32;peers[i].reply=1;
    assert(openiec61850_sntp_arena_poll(arena.bytes,layout.bytes,1000,&pooled)==0&&pooled.query.event==6);
  }
  assert(openiec61850_sntp_arena_poll(arena.bytes,layout.bytes,1000,&pooled)==0&&pooled.action==4&&pooled.agreeing==2);
  assert(openiec61850_sntp_arena_poll(arena.bytes,layout.bytes,1000,&idle)==OPENIEC61850_STATUS_INVALID_STATE);
  assert(idle.running==0&&idle.action==0&&idle.query.error==3&&idle.source==SIZE_MAX);
  assert(openiec61850_sntp_arena_start(arena.bytes,layout.bytes,0,&idle)==OPENIEC61850_STATUS_OPERATION_FAILED);
  assert(idle.running==0&&idle.action==0&&idle.query.error==7&&idle.source==SIZE_MAX);
  assert(pooled.query.next_allowed_ms==15000);
  assert(openiec61850_sntp_arena_stop(arena.bytes,layout.bytes,&pooled)==0);
  assert(openiec61850_sntp_arena_deinit(arena.bytes,layout.bytes)==0);
  assert(openiec61850_sntp_arena_deinit(arena.bytes,layout.bytes)==OPENIEC61850_STATUS_INVALID_STATE);
  assert(peers[0].drops==0&&peers[1].drops==0);
  puts("SNTP C driver ABI: passed");return 0;
}
