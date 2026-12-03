/* Original test of the external pinned public API; separately linked GPL peer executable. */
#include "mms_client_connection.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int identify_only(int port, const char *expected)
{
    MmsConnection connection=MmsConnection_create();
    MmsConnection_setRequestTimeout(connection,2000);
    MmsError error=MMS_ERROR_NONE;
    MmsConnection_connect(connection,&error,"127.0.0.1",port);
    int ok=0;
    if(error==MMS_ERROR_NONE){
        MmsServerIdentity *identity=MmsConnection_identify(connection,&error);
        if(!strcmp(expected,"loss")) ok=error!=MMS_ERROR_NONE;
        else ok=error==MMS_ERROR_NONE && identity && identity->vendorName &&
                !strcmp(identity->vendorName,"v");
        if(!ok) fprintf(stderr,"IDENTIFY %s error=%d identity=%d\n",expected,error,identity!=NULL);
        if(identity) MmsServerIdentity_destroy(identity);
    }
    MmsConnection_close(connection);
    MmsConnection_destroy(connection);
    if(ok) printf("UPSTREAM GROUP IDENTIFY PASS %s\n",expected);
    return ok ? 0 : 1;
}

int main(int argc, char **argv)
{
    if(argc==4 && !strcmp(argv[2],"identify"))
        return identify_only(atoi(argv[1]),argv[3]);
    if (argc != 5) return 2;
    int port=atoi(argv[1]), logical=atoi(argv[2]), physical=atoi(argv[3]);
    int denied=!strcmp(argv[4],"deny") || (!strcmp(argv[4],"deny-handler") || !strcmp(argv[4],"invalid-permit"));
    int dynamic=!strcmp(argv[4],"dynamic") || !strcmp(argv[4],"callback");
    int max_callback=!strcmp(argv[4],"callback-max-detail");
    int rejected=!strcmp(argv[4],"reject") || !strcmp(argv[4],"bad-enum")
        || !strcmp(argv[4],"bad-padding") || !strcmp(argv[4],"oversize") || !strcmp(argv[4],"alias");
    MmsConnection connection=MmsConnection_create();
    MmsConnection_setRequestTimeout(connection,2000);
    MmsError error=MMS_ERROR_NONE;
    MmsConnection_connect(connection,&error,"127.0.0.1",port);
    int ok=error==MMS_ERROR_NONE;
    int lifecycle=!strcmp(argv[4],"lifecycle");
    for (int request=0; ok && request<(lifecycle?7:2); request++) {
        int extended=request%2;
        int actual_logical=-1, actual_physical=-1;
        MmsConnection_getServerStatus(connection,&error,&actual_logical,&actual_physical,extended!=0);
        if (lifecycle) {
            const int expected_logical[]={2,0,2,1,0,1,3};
            const int expected_physical[]={1,0,1,3,0,3,2};
            if (request==1) ok=error==MMS_ERROR_SERVICE_OTHER;
            else if (request==4) ok=error==MMS_ERROR_ACCESS_OBJECT_ACCESS_DENIED;
            else ok=error==MMS_ERROR_NONE && actual_logical==expected_logical[request]
                && actual_physical==expected_physical[request];
        }
        else if (denied) ok=error==MMS_ERROR_ACCESS_OBJECT_ACCESS_DENIED;
        else if (rejected) ok=error==MMS_ERROR_SERVICE_OTHER;
        else {
            int changed=max_callback || (dynamic && extended);
            ok=error==MMS_ERROR_NONE && actual_logical==(changed ? 2:logical)
                && actual_physical==(changed ? 3:physical);
        }
        if (!ok) fprintf(stderr,"STATUS mismatch extended=%d error=%d state=%d/%d expected=%d/%d mode=%s\n",extended,error,actual_logical,actual_physical,logical,physical,argv[4]);
    }
    /* Correlated denials must preserve the association for another permitted service. */
    if (ok) {
        MmsServerIdentity *identity=MmsConnection_identify(connection,&error);
        ok=error==MMS_ERROR_NONE && identity!=NULL;
        if (identity) MmsServerIdentity_destroy(identity);
    }
    MmsConnection_close(connection);
    MmsConnection_destroy(connection);
    return ok ? 0:1;
}
