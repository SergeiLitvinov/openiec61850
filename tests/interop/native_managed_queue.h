/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Included only by the public-header native consumer; no upstream linkage. */
static OpenIec61850ReportQueue *create_queue(struct client *c)
{
    OpenIec61850ArenaReportRouterConfig config={4096,2,1,8192,2,1,16384};
    OpenIec61850ReportQueue *queue=NULL;
    assert(openiec61850_client_report_queue_create(c->handle,GetTickCount64(),config,&queue)==0 && queue);
    assert(openiec61850_client_destroy(c->handle)==OPENIEC61850_STATUS_INVALID_STATE);
    c->queue_stream_reports=0;return queue;
}
static void queue_front(struct client *c,bool pop)
{
    OpenIec61850ArenaReportInfo info={0},short_info={0};OpenIec61850ArenaReportMember member[1];uint8_t bytes[256];
    OpenIec61850ArenaReportRouteEvent event={0};
    assert(openiec61850_report_queue_inspect(c->queue,&event)==0 && event.reports && event.delivery==2);
    memset(bytes,0xcc,sizeof bytes);memset(member,0xa5,sizeof member);
    assert(openiec61850_report_queue_take(c->queue,member,1,bytes,1,&short_info)==OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
    assert(short_info.members==1 && short_info.bytes>1 && bytes[0]==0xcc && member[0].index==(size_t)(SIZE_MAX/255*0xa5));
    assert(openiec61850_report_queue_take(c->queue,member,1,bytes,sizeof bytes,&info)==0);
    assert(info.class_==c->report_class && info.members==1 && info.data_set_members==1 && info.configuration_revision==1);
    assert(info.report_id_length==12 && !memcmp(info.report_id,"managed-peer",12));
    assert(info.data_set_length==19 && !memcmp(info.data_set,"PeerLD0/LLN0$events",19));
    assert(member[0].index==0 && !member[0].result.failed && member[0].has_reason && member[0].reason==4);
    assert(member[0].result.value.kind==3 && member[0].result.value.unsigned_value==1);
    uint32_t mask=c->report_class==1?255u:65535u;
    uint32_t expected=info.buffer_overflow?3u:!c->queue_stream_reports?1u:info.sequence==((c->last_sequence+1)&mask)?2u:3u;
    assert(event.continuity==expected);
    c->last_sequence=info.sequence;
    if(c->report_class==2){assert(info.presence&16);memcpy(c->entry_id,info.entry_id,8);c->have_entry=1;}
    c->reports++;c->gi++;c->queue_stream_reports++;
    if(pop)assert(openiec61850_report_queue_release(c->queue,0,&event)==0);
}
static int queue_route(struct client *c)
{
    OpenIec61850ArenaReportRouteEvent event={0};
    int status=openiec61850_client_route_report_queue_with_deadline(c->handle,GetTickCount64(),c->queue,c->deadline,&event);
    if(status) {
        /* A bounded full queue retains the exact original DATA. Drain one oldest
         * delivery, then retry admission of that same packet without another GI. */
        assert(c->queue_received==2 && !c->reports && event.stream==SIZE_MAX);
        unsigned tx=c->tx,rx=c->rx;OpenIec61850ArenaClientEvent held={0};
        OpenIec61850ArenaClientIo io={c,receive_bytes,transmit_bytes};
        assert(openiec61850_client_poll(c->handle,io,GetTickCount64(),0,&held)==0 && held.kind==2 && c->tx==tx && c->rx==rx);
        queue_front(c,true);c->queue_pressure++;
        status=openiec61850_client_route_report_queue(c->handle,GetTickCount64(),c->queue,&event);
    }
    assert(status==0 && event.delivery==2 && event.stream==0 && event.epoch==1);
    c->queue_received++;return 0;
}
static void queue_gi(struct client *c,OpenIec61850ArenaRcbProgress *p)
{
    unsigned previous=c->queue_received;
    assert(openiec61850_client_rcb_command(c->handle,GetTickCount64(),1,c->deadline,p)==0);
    assert(rcb_turn(c,p)==0 && p->phase==13);
    while(c->queue_received==previous){wait_event(c,2);assert(take_report(c)==0);}
}
static void queue_revoked(struct client *c)
{
    OpenIec61850ArenaReportInfo info={0};OpenIec61850ArenaReportMember member[1];uint8_t bytes[256];
    info.class_=123456;
    assert(openiec61850_report_queue_take(c->queue,member,1,bytes,sizeof bytes,&info)==OPENIEC61850_STATUS_INVALID_STATE && info.class_==123456);
    assert(openiec61850_report_queue_reset(c->queue)==OPENIEC61850_STATUS_INVALID_STATE);
}
static void queue_workflow(struct client *c,const char *mode,int report_class)
{
    bool revoke=!strncmp(mode,"queue-revoke-",13),rebind=!strncmp(mode,"queue-rebind-",13);
    c->rebind=rebind;c->report_class=(uint32_t)report_class;
    OpenIec61850ArenaRcbConfig config={0};config.class_=(uint32_t)report_class;
    config.domain=text("PeerLD0");config.logical_node=text("LLN0");config.instance=text("report01");
    config.report_id=text("managed-peer");config.data_set=text("PeerLD0/LLN0$events");
    config.optional_fields[0]=report_class==2?0x5b:0x58;config.optional_fields[1]=0x80;config.trigger_fields=0x04;
    config.buffer_time=5;config.has_reservation=report_class==2;config.reservation_seconds=report_class==2?60:0;
    OpenIec61850ArenaRcbProgress p={0};assert(configure_report(c,mode,config,&p));c->queue=create_queue(c);
    queue_gi(c,&p);
    if(revoke||rebind)queue_front(c,false);
    if(revoke){c->current=0;queue_revoked(c);c->current=1;queue_revoked(c);assert(openiec61850_client_rcb_end(c->handle,1,&p)==0);}
    else {
        if(rebind) {
            unsubscribe_report(c,&p);
            /* The old queue is untouched between end and fully ready replacement metadata. */
            assert(configure_report(c,mode,config,&p));queue_revoked(c);
            OpenIec61850ReportQueue *replacement=create_queue(c);
            assert(openiec61850_report_queue_destroy(c->queue)==0);c->queue=replacement;
            queue_gi(c,&p);queue_front(c,true);
        } else {
            queue_gi(c,&p);queue_gi(c,&p);
            assert(c->queue_received==3 && c->queue_pressure==1 && c->reports==1);
            queue_front(c,true);queue_front(c,true);
            OpenIec61850ArenaReportRouteEvent empty={0};assert(openiec61850_report_queue_inspect(c->queue,&empty)==0 && !empty.reports);
            uint64_t partial=99;size_t expired=99;
            assert(openiec61850_report_queue_partial_deadline(c->queue,&partial)==0 && !partial);
            assert(openiec61850_report_queue_expire_partial(c->queue,GetTickCount64(),&expired)==0 && !expired);
        }
        unsubscribe_report(c,&p);queue_revoked(c);readback(c,&config);orderly_close(c);
    }
    unsigned tx=c->tx,rx=c->rx;assert(openiec61850_client_destroy(c->handle)==OPENIEC61850_STATUS_INVALID_STATE);
    assert(openiec61850_report_queue_destroy(c->queue)==0);c->queue=NULL;
    assert(c->tx==tx && c->rx==rx);
    printf("MANAGED QUEUE PASS mode=%s class=%d reports=%u gi=%u pressure=%u duplicates=%u original=1\n",
        mode,report_class,c->reports,c->gi,c->queue_pressure,c->duplicates);
}
