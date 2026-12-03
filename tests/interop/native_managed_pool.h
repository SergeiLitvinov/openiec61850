/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Two original subscriptions/queues, one connection and one serialized command slot. */
struct pool_route {OpenIec61850ReportQueue *queue;OpenIec61850ArenaRcbConfig config;const char *id;
    unsigned received,delivered;uint32_t sequence;};
static void group_front(struct client *c,struct pool_route *r,size_t index,bool pop);
static int pool_route_data(struct client *c)
{
    if(c->group) {
        OpenIec61850ArenaReportRouteEvent e={0};unsigned before=selected_checks;
        int status=openiec61850_report_group_route(c->group,GetTickCount64(),&e);
        assert(selected_checks==before+1 && e.stream<c->pool_count);
        if(c->group_pressure) {
            assert(status==OPENIEC61850_STATUS_OPERATION_FAILED && e.stream==0 && e.delivery==0);c->group_refusals++;
            unsigned tx=c->tx;
            group_front(c,&c->pool_routes[1],1,true); /* Other publication survives held DATA. */
            group_front(c,&c->pool_routes[0],0,true);
            c->group_pressure=0;
            before=selected_checks;
            status=openiec61850_report_group_route(c->group,GetTickCount64(),&e);
            assert(c->tx==tx && selected_checks==before+1); /* Retry original DATA, not GI. */
        }
        assert(status==0 && e.delivery==2 && e.epoch==1);c->pool_routes[e.stream].received++;return 0;
    }
    for(size_t i=0;i<c->pool_count;i++) {
        OpenIec61850ArenaReportRouteEvent event={0};
        int status=openiec61850_client_route_report_queue(c->handle,GetTickCount64(),c->pool_routes[i].queue,&event);
        if(!status){assert(event.delivery==2 && event.epoch==1);c->pool_routes[i].received++;return 0;}
    }
    return 1; /* Unknown/invalid sources retain DATA and are never silently accepted. */
}
static void pool_front(struct pool_route *route,bool pop)
{
    uint8_t bytes[256];OpenIec61850ArenaReportMember member[1];OpenIec61850ArenaReportInfo info={0};
    assert(openiec61850_report_queue_take(route->queue,member,1,bytes,sizeof bytes,&info)==0);
    assert(info.class_==route->config.class_ && info.configuration_revision==1 && info.members==1 && info.data_set_members==1);
    assert(info.report_id_length==strlen(route->id) && !memcmp(info.report_id,route->id,info.report_id_length));
    assert(info.data_set_length==19 && !memcmp(info.data_set,"PeerLD0/LLN0$events",19));
    assert(!member[0].result.failed && member[0].result.value.kind==3 && member[0].result.value.unsigned_value==1 && member[0].has_reason && member[0].reason==4);
    uint32_t mask=route->config.class_==1?255u:65535u;
    if(route->delivered)assert(info.sequence==((route->sequence+1)&mask));
    route->sequence=info.sequence;route->delivered++;
    if(pop){OpenIec61850ArenaReportRouteEvent event={0};assert(openiec61850_report_queue_release(route->queue,0,&event)==0);}
}
static void pool_gi(struct client *c,struct pool_route *route,OpenIec61850ArenaRcbProgress *p)
{
    unsigned previous=route->received;
    assert(openiec61850_client_rcb_command(c->handle,GetTickCount64(),1,c->deadline,p)==0);
    assert(rcb_turn(c,p)==0 && p->phase==13);
    while(previous==route->received){wait_event(c,2);assert(pool_route_data(c)==0);}
}
static void pool_invalid(struct pool_route *route)
{
    uint8_t bytes[256];OpenIec61850ArenaReportMember member[1];OpenIec61850ArenaReportInfo info={0};info.class_=12345;
    assert(openiec61850_report_queue_take(route->queue,member,1,bytes,sizeof bytes,&info)==OPENIEC61850_STATUS_INVALID_STATE && info.class_==12345);
}
static void group_front(struct client *c,struct pool_route *r,size_t index,bool pop)
{
    if(c->group) {
        uint8_t bytes[256];OpenIec61850ArenaReportMember member[1];OpenIec61850ArenaReportInfo info={0};
        assert(openiec61850_report_group_take(c->group,index,member,1,bytes,sizeof bytes,&info)==0);
        assert(info.class_==r->config.class_ && info.report_id_length==strlen(r->id) && !memcmp(info.report_id,r->id,info.report_id_length));
        pool_front(r,false);
        if(pop){OpenIec61850ArenaReportRouteEvent e={0};assert(openiec61850_report_group_release(c->group,index,0,&e)==0 && e.stream==index);}
    } else pool_front(r,pop);
}
static void pool_workflow(struct client *c,const char *mode,int first_class)
{
    bool grouped=!strncmp(mode,"group-",6),pressure=!strncmp(mode,"group-pressure-",15);
    bool revoke=strstr(mode,"-revoke-")!=NULL,stop=strstr(mode,"-stop-")!=NULL,swap=strstr(mode,"-swap-")!=NULL;
    int live[2]={1,1};struct pool_route routes[2]={0};
    OpenIec61850RcbPool *pool=NULL;
    assert(openiec61850_client_rcb_pool_create(c->handle,swap?1:2,&pool)==0 && pool);
    c->pool_routes=routes;
    OpenIec61850ArenaRcbProgress p={0};
    for(unsigned i=0;i<2;i++) {
        struct pool_route *r=&routes[i];r->id=i?"managed-backup":"managed-peer";
        r->config.class_=i?(first_class==1?2u:1u):(uint32_t)first_class;
        r->config.domain=text("PeerLD0");r->config.logical_node=text("LLN0");r->config.instance=text(i?"report02":"report01");
        r->config.report_id=text(r->id);r->config.data_set=text("PeerLD0/LLN0$events");
        r->config.optional_fields[0]=r->config.class_==2?0x5b:0x58;r->config.optional_fields[1]=0x80;r->config.trigger_fields=4;
        r->config.buffer_time=5;r->config.has_reservation=r->config.class_==2;r->config.reservation_seconds=r->config.class_==2?60:0;
        c->report_class=r->config.class_;c->selected_lease=&live[i];
        assert(configure_report(c,mode,r->config,&p));r->queue=create_queue(c);c->pool_count=i+1;
        if(!swap || i==0)assert(openiec61850_client_rcb_park(c->handle,GetTickCount64(),i,&p)==0 && p.phase==13);
    }
    if(grouped) {
        OpenIec61850ReportQueue *q[2]={routes[0].queue,routes[1].queue};
        assert(openiec61850_client_report_group_create(c->handle,GetTickCount64(),q,2,&c->group)==0 && c->group);
        assert(openiec61850_report_queue_destroy(q[0])==OPENIEC61850_STATUS_INVALID_STATE);
        OpenIec61850ArenaReportGroupDeadline due={0};
        assert(openiec61850_report_group_next_deadline(c->group,&due)==0 && due.stream==SIZE_MAX && due.deadline_ms==0);
        assert(openiec61850_report_group_replace(c->group,0,q[1])==OPENIEC61850_STATUS_INVALID_ARGUMENT);
        assert(openiec61850_report_group_detach(c->group,1)==0);
        assert(openiec61850_report_group_replace(c->group,1,q[1])==0);
    }
    unsigned tx=c->tx,rx=c->rx;
    assert(openiec61850_rcb_pool_destroy(pool)==OPENIEC61850_STATUS_INVALID_STATE);
    OpenIec61850ArenaRcbConfig duplicate=routes[0].config;duplicate.instance=text("report03");
    p.phase=12345;assert(openiec61850_client_rcb_begin(c->handle,GetTickCount64(),c->deadline,duplicate,&p)==OPENIEC61850_STATUS_INVALID_STATE && p.phase==12345);
    assert(c->tx==tx && c->rx==rx);
    for(unsigned round=0;round<2;round++)for(unsigned i=0;i<2;i++) {
        c->report_class=routes[i].config.class_;
        assert((swap?openiec61850_client_rcb_swap(c->handle,GetTickCount64(),0,&p):openiec61850_client_rcb_activate(c->handle,GetTickCount64(),i,&p))==0 && p.phase==13);
        assert(openiec61850_client_rcb_park(c->handle,GetTickCount64(),swap?0:1-i,&p)==OPENIEC61850_STATUS_INVALID_STATE);
        pool_gi(c,&routes[i],&p);
        if(!grouped)pool_front(&routes[i],!((revoke||stop) && round==1 && i==0));
        if(grouped && i==1) {
            for(size_t j=0;j<2;j++) {OpenIec61850ArenaReportRouteEvent e={0};
                assert(openiec61850_report_group_next(c->group,&e)==0 && e.stream==j && e.delivery==2);
                if(!pressure)group_front(c,&routes[j],j,!((revoke||stop) && round==1 && j==0));
            }
        }
        if(!swap)assert(openiec61850_client_rcb_park(c->handle,GetTickCount64(),i,&p)==0);
    }
    if(pressure) {
        assert(openiec61850_client_rcb_activate(c->handle,GetTickCount64(),0,&p)==0);
        c->group_pressure=1;
        assert(openiec61850_client_rcb_command(c->handle,GetTickCount64(),1,c->deadline,&p)==0 && rcb_turn(c,&p)==0);
        while(!c->group_refusals){wait_event(c,2);assert(pool_route_data(c)==0);}
        assert(c->group_refusals==1 && !c->group_pressure);
        group_front(c,&routes[0],0,true);group_front(c,&routes[0],0,true);group_front(c,&routes[1],1,true);
        assert(openiec61850_client_rcb_park(c->handle,GetTickCount64(),0,&p)==0);
    }
    if(stop) {
        assert(shutdown(c->socket,SD_BOTH)==0);
        OpenIec61850ArenaClientEvent event={0};OpenIec61850ArenaClientIo io={c,receive_bytes,transmit_bytes};
        assert(openiec61850_client_poll(c->handle,io,GetTickCount64(),0,&event)!=0);
        tx=c->tx;rx=c->rx;
        if(grouped){OpenIec61850ArenaReportRouteEvent e={0};assert(openiec61850_report_group_next(c->group,&e)==OPENIEC61850_STATUS_INVALID_STATE);}
        for(unsigned i=0;i<2;i++) {
            pool_invalid(&routes[i]);
            assert(openiec61850_rcb_pool_inspect(pool,i,&p)==0 && p.phase==13 && p.lease_possible && p.mutation_possible);
            assert(openiec61850_rcb_pool_discard(pool,i,0,&p)==OPENIEC61850_STATUS_INVALID_STATE);
            assert(openiec61850_rcb_pool_discard(pool,i,1,&p)==0 && p.phase==18 && p.failure==5 && p.lease_possible && p.mutation_possible);
        }
        assert(c->tx==tx && c->rx==rx);
    } else if(revoke) {
        live[0]=0;pool_invalid(&routes[0]);
        assert(openiec61850_rcb_pool_inspect(pool,0,&p)==0 && p.phase==18 && p.failure==7);
        if(grouped) {OpenIec61850ArenaReportRouteEvent e={0};
            assert(openiec61850_report_group_inspect(c->group,0,&e)==OPENIEC61850_STATUS_INVALID_STATE);
            assert(openiec61850_report_group_next(c->group,&e)==0 && e.delivery==0);
            assert(openiec61850_report_group_detach(c->group,0)==0);
        }
        live[0]=1;pool_invalid(&routes[0]);
        assert(openiec61850_rcb_pool_discard(pool,0,0,&p)==OPENIEC61850_STATUS_INVALID_STATE);
        tx=c->tx;rx=c->rx;
        assert(openiec61850_rcb_pool_discard(pool,0,1,&p)==0 && p.failure==7 && p.lease_possible && p.mutation_possible);
        assert(c->tx==tx && c->rx==rx);pool_invalid(&routes[0]);
        c->report_class=routes[1].config.class_;
        assert(openiec61850_client_rcb_activate(c->handle,GetTickCount64(),1,&p)==0);
        pool_gi(c,&routes[1],&p);group_front(c,&routes[1],1,true);
        unsubscribe_report(c,&p);readback(c,&routes[1].config);
    } else for(unsigned i=0;i<2;i++) {
        c->report_class=routes[i].config.class_;
        assert((swap && i==0?openiec61850_client_rcb_swap(c->handle,GetTickCount64(),0,&p):openiec61850_client_rcb_activate(c->handle,GetTickCount64(),swap?0:i,&p))==0);
        unsubscribe_report(c,&p);pool_invalid(&routes[i]);readback(c,&routes[i].config);
    }
    pool_invalid(&routes[1]);
    tx=c->tx;rx=c->rx;
    assert(openiec61850_rcb_pool_destroy(pool)==0 && c->tx==tx && c->rx==rx);
    assert(openiec61850_client_destroy(c->handle)==OPENIEC61850_STATUS_INVALID_STATE);
    if(grouped) {
        assert(openiec61850_report_queue_destroy(routes[1].queue)==OPENIEC61850_STATUS_INVALID_STATE);
        assert(openiec61850_report_group_destroy(c->group)==0);c->group=NULL;
    }
    for(unsigned i=0;i<2;i++)assert(openiec61850_report_queue_destroy(routes[i].queue)==0);
    c->pool_count=0;c->pool_routes=NULL;c->selected_lease=NULL;if(!stop)orderly_close(c);
    printf("MANAGED POOL PASS mode=%s first=%d received=%u/%u delivered=%u/%u revoked=%d stopped=%d connections=1 metadata_requeries=0 original=1\n",
        mode,first_class,routes[0].received,routes[1].received,routes[0].delivered,routes[1].delivered,revoke,stop);
}
