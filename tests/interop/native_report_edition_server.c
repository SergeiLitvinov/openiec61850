/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#include <time.h>
#else
#include <windows.h>
#endif
#include "openiec61850.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static OpenIec61850Bytes span(const char *s)
{
    return (OpenIec61850Bytes){(const uint8_t *)s, strlen(s)};
}
static uint8_t admit(void *context, const uint8_t *peer, size_t length)
{
    (void)context; (void)peer; (void)length;
    return 1;
}
static uint8_t authorize(void *context, uint64_t owner, uint32_t service, const uint8_t *name, size_t length)
{
    (void)owner; (void)service;
    return admit(context, name, length);
}
static const char xml_template[] =
    "<SCL xmlns=\"http://www.iec.ch/61850/2003/SCL\" %s>"
    "<Header id=\"rcb\"/><IED name=\"I\"><AccessPoint name=\"AP1\"><Server><LDevice inst=\"LD0\">"
    "<LN0 lnClass=\"LLN0\" inst=\"\" lnType=\"ln0\"><DataSet name=\"set\">"
    "<FCDA ldInst=\"LD0\" lnClass=\"LLN0\" doName=\"Mod\" daName=\"stVal\" fc=\"ST\"/></DataSet>"
    "%s</LN0></LDevice></Server></AccessPoint></IED><DataTypeTemplates>"
    "<LNodeType id=\"ln0\" lnClass=\"LLN0\"><DO name=\"Mod\" type=\"sps\"/></LNodeType>"
    "<DOType id=\"sps\" cdc=\"SPS\"><DA name=\"stVal\" bType=\"BOOLEAN\" fc=\"ST\"><Val>false</Val>"
    "</DA></DOType></DataTypeTemplates></SCL>";

static void install_static(OpenIec61850IedServer *server, uint8_t edition, uint8_t flags)
{
    assert(openiec61850_ied_server_set_report_edition(server, edition, flags) == 0);
    assert(openiec61850_ied_server_set_report_edition(server, OPENIEC61850_SCL_EDITION_1,
        OPENIEC61850_REPORT_OWNER) == OPENIEC61850_STATUS_INVALID_ARGUMENT);
    OpenIec61850StaticReportControl pair[2] = {{
        span("ILD0"), span("LLN0$RP$r"), span("r"), span("ILD0/LLN0$set"),
        0, 1, 0, 0, 0, 0xf8, {0, 0}, {16, 256, 4096, 128, 4096, 16, 4096}
    }};
    pair[1] = pair[0];
    pair[1].item = span("LLN0$BR$b");
    pair[1].report_class = 1;
    assert(openiec61850_ied_server_apply_static_reports(server, pair, 2, 4096) == 0);
}

int main(int argc, char **argv)
{
    if (argc != 5) return 2;
    const char *source = argv[4];
    int declared = strcmp(source, "static") != 0;
    int indexed = declared && strcmp(source, "scl") != 0;
    uint32_t xml_edition = 21;
    const char *version = "version=\"2007\" revision=\"B\" release=\"4\"";
    if (!strcmp(source, "ed1")) {
        version = "";
        xml_edition = 1;
    } else if (!strcmp(source, "2007A") || !strcmp(source, "2007B")) {
        version = !strcmp(source, "2007A") ? "version=\"2007\" revision=\"A\"" : "version=\"2007\" revision=\"B\"";
        xml_edition = 20;
    } else if (!strcmp(source, "2007C5")) {
        version = "version=\"2007\" revision=\"C\" release=\"5\"";
        xml_edition = 22;
    } else if (indexed && strcmp(source, "2007B4")) return 2;
    const char *reports =
        "<ReportControl name=\"r\" datSet=\"set\" confRev=\"1\" buffered=\"false\" indexed=\"false\"><TrgOps gi=\"true\"/><OptFields/></ReportControl>"
        "<ReportControl name=\"b\" datSet=\"set\" confRev=\"1\" buffered=\"true\" indexed=\"false\"><TrgOps gi=\"true\"/><OptFields/></ReportControl>";
    if (indexed) reports =
        "<ReportControl name=\"r\" datSet=\"set\" confRev=\"5\" buffered=\"false\">"
        "<TrgOps dchg=\"true\"/><OptFields/><RptEnabled max=\"2\"/></ReportControl>"
        "<ReportControl name=\"b\" datSet=\"set\" confRev=\"9\" buffered=\"true\">"
        "<TrgOps dchg=\"true\"/><OptFields/><RptEnabled max=\"2\"/></ReportControl>";
    char xml[2048];
    int length = snprintf(xml, sizeof(xml), xml_template, version, declared ? reports : "");
    assert(length > 0 && (size_t)length < sizeof(xml));
    OpenIec61850ModelInput input = {span(xml), span("cid"), xml_edition, span("I"), span("AP1")};
    OpenIec61850ServerCallbacks callbacks = {NULL, admit, authorize};
    uint8_t edition = (uint8_t)atoi(argv[2]), flags = (uint8_t)atoi(argv[3]);
    OpenIec61850IedServer *server = NULL;
    if (declared && edition) {
        OpenIec61850IedServer *sentinel = (void *)&input;
        /* Reject unknown schemas and option bits before binding the listener. */
        assert(openiec61850_ied_server_create_unsecured_with_report_edition(input, span(argv[1]), 1,
            callbacks, UINT8_MAX, 0, &sentinel) == OPENIEC61850_STATUS_INVALID_ARGUMENT);
        assert(sentinel == (void *)&input);
        assert(openiec61850_ied_server_create_unsecured_with_report_edition(input, span(argv[1]), 1,
            callbacks, edition, 0x80, &sentinel) == OPENIEC61850_STATUS_INVALID_ARGUMENT);
        assert(sentinel == (void *)&input);
        if (indexed) {
            OpenIec61850ModelInput wrong = input;
            wrong.edition = xml_edition == 21 ? 20 : 21;
            assert(openiec61850_ied_server_create_unsecured_with_report_edition(wrong, span(argv[1]), 1,
                callbacks, edition, flags, &sentinel) == OPENIEC61850_STATUS_MALFORMED_INPUT);
            assert(sentinel == (void *)&input);
        }
        assert(openiec61850_ied_server_create_unsecured_with_report_edition(input, span(argv[1]), 1,
            callbacks, OPENIEC61850_SCL_EDITION_1, OPENIEC61850_REPORT_OWNER, &sentinel)
            == OPENIEC61850_STATUS_INVALID_ARGUMENT && sentinel == (void *)&input);
        assert(openiec61850_ied_server_create_unsecured_with_report_edition(input, span(argv[1]), 1,
            callbacks, edition, flags, &server) == 0);
    } else {
        assert(openiec61850_ied_server_create_unsecured(input, span(argv[1]), 1, callbacks, &server) == 0);
    }
    /* A refused poll must not seal configuration or corrupt the server. */
    uint32_t untouched = UINT32_MAX;
    assert(openiec61850_ied_server_poll(NULL, &untouched) == OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(untouched == UINT32_MAX);
    assert(openiec61850_ied_server_poll(server, NULL) == OPENIEC61850_STATUS_INVALID_ARGUMENT);
    assert(openiec61850_ied_server_poll(server, (uint32_t *)(void *)server)
        == OPENIEC61850_STATUS_INVALID_ARGUMENT);
    if (!declared) install_static(server, edition, flags);
    assert(openiec61850_ied_server_set_report_edition(server, OPENIEC61850_SCL_EDITION_1, 0)
        == OPENIEC61850_STATUS_INVALID_STATE);
    puts("LISTENING");
    fflush(stdout);
    uint32_t event = 0;
    while (event != 3) {
        assert(openiec61850_ied_server_poll(server, &event) == 0);
#ifdef _WIN32
        Sleep(1);
#else
        nanosleep(&(const struct timespec){0, 1000000}, NULL);
#endif
    }
    openiec61850_ied_server_destroy(server);
    return 0;
}
