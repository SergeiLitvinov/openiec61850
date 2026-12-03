/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Original strict C consumer of explicit engineering profiles and lexical refusals. */
#include "openiec61850.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static size_t render(char *xml,size_t size,const char *kind,const char *value)
{
    int n=snprintf(xml,size,"<SCL xmlns=\"http://www.iec.ch/61850/2003/SCL\" version=\"2007\" revision=\"B\" release=\"4\"><Header id=\"authored-type-profile\"/>"
        "<IED name=\"IED\"><AccessPoint name=\"AP\"><Server><Authentication/><LDevice inst=\"LD\"><LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"ln\"/></LDevice></Server></AccessPoint></IED>"
        "<DataTypeTemplates><LNodeType id=\"ln\" lnClass=\"LLN0\"><DO name=\"Mod\" type=\"sps\"/></LNodeType>"
        "<DOType id=\"sps\" cdc=\"SPS\"><DA name=\"stVal\" bType=\"%s\" fc=\"ST\"><Val>%s</Val></DA></DOType></DataTypeTemplates></SCL>",kind,value);
    assert(n>0 && (size_t)n<size);return (size_t)n;
}
int main(void)
{
    OpenIec61850SclTypesConfig config={0};
    config.core=(OpenIec61850SclConfig){.compatibility_policy=OPENIEC61850_SCL_POLICY_EXACT,
        .edition=OPENIEC61850_SCL_EDITION_2_1,.max_document_octets=65536,.max_depth=64,
        .max_attributes=64,.max_name_octets=256,.max_text_octets=65536,
        .max_ieds=8,.max_substations=8,.max_connected_ap_references=8};
    config.document_kind=2;config.max_array_count=1024;config.max_types_per_kind=64;config.max_members=256;config.max_initial_values=256;
    char xml[4096];size_t length=render(xml,sizeof xml,"INT128","170141183460469231731687303715884105727");
    OpenIec61850SclTypes *types=NULL;OpenIec61850SclTypesResult result={0};
    assert(openiec61850_scl_types_create(config,(const uint8_t*)xml,length,&types,&result)==OPENIEC61850_STATUS_MALFORMED_INPUT);
    assert(types==NULL && result.diagnostic==210);
    assert(openiec61850_scl_types_create_profile(config,OPENIEC61850_SCL_TYPES_PROFILE_LEGACY_INT128,(const uint8_t*)xml,length,NULL,&types,&result)==0);
    uint32_t profile=99;assert(openiec61850_scl_types_declaration_profile(types,&profile)==0);
    assert(profile==OPENIEC61850_SCL_TYPES_PROFILE_LEGACY_INT128);
    OpenIec61850SclTypes *unchanged=types;result.diagnostic=99;
    assert(openiec61850_scl_types_create_profile(config,77,(const uint8_t*)xml,length,NULL,&unchanged,&result)==OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(unchanged==types && result.diagnostic==99);openiec61850_scl_types_destroy(types);types=NULL;
    length=render(xml,sizeof xml,"PhyComAddr","unknown-format");
    assert(openiec61850_scl_types_create_profile(config,OPENIEC61850_SCL_TYPES_PROFILE_SUPPORTED,(const uint8_t*)xml,length,NULL,&types,&result)==OPENIEC61850_STATUS_MALFORMED_INPUT);
    assert(types==NULL && result.diagnostic==211);
    assert(result.source.length==strlen("unknown-format") && memcmp(xml+result.source.offset,"unknown-format",result.source.length)==0);
    length=render(xml,sizeof xml,"BOOLEAN","true");
    assert(openiec61850_scl_types_create(config,(const uint8_t*)xml,length,&types,&result)==0);
    assert(openiec61850_scl_types_declaration_profile(types,&profile)==0 && profile==OPENIEC61850_SCL_TYPES_PROFILE_SUPPORTED);
    openiec61850_scl_types_destroy(types);
    puts("NATIVE SCL TYPE PROFILES PASS default=1 legacy=1 unsupported=1 output=1 retained=1");return 0;
}
