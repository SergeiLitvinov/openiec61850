/* Stateless codecs and incremental XML: caller-owned bytes, no capture or network I/O. */
#include "openiec61850.h"
#include <assert.h>
#include <string.h>
#include <stdio.h>
int main(void)
{
    const OpenIec61850MulticastLimits limits = {1522, 1492, 128, 64, 1400};
    const OpenIec61850MulticastHeader header = {
        {1, 12, 205, 4, 0, 1}, {2, 0, 0, 0, 0, 1}, 0x4000, 0, 0, 42, 1, 4, 0
    };
    const uint8_t id[] = "MU01";
    const uint8_t sample[] = {0x80, 0, 0, 1, 0, 0, 0, 3};
    const OpenIec61850SvEncodeAsdu asdu = {
        {id, 4}, {NULL, 0}, {sample, sizeof(sample)}, {0},
        UINT32_MAX, UINT16_MAX, 0, 0, 2, 0
    };
    uint8_t frame[1522];
    size_t written = 0;
    OpenIec61850SvDecodedFrame decoded;
    OpenIec61850SvDecodedAsdu value;
    assert(openiec61850_sv_encode_frame(limits, header, OPENIEC61850_SV_NUMERIC_FIXED,
        &asdu, 1, NULL, 0, &written) == OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
    assert(written < sizeof(frame));
    assert(openiec61850_sv_encode_frame(limits, header, OPENIEC61850_SV_NUMERIC_FIXED,
        &asdu, 1, frame, sizeof(frame), &written) == OPENIEC61850_STATUS_OK);
    assert(openiec61850_sv_decode_frame(limits, OPENIEC61850_SV_NUMERIC_FIXED,
        frame, written, &value, 1, &decoded) == OPENIEC61850_STATUS_OK);
    assert(decoded.asdu_count == 1 && value.sample_count == UINT16_MAX);
    assert(value.configuration_revision == UINT32_MAX);
    assert(value.fields[7].length == sizeof(sample));
    assert(memcmp(frame + value.fields[7].offset, sample, sizeof(sample)) == 0);
    {
        const uint8_t xml[] = "<SCL name=\"demo\"/>";
        const OpenIec61850XmlLimits bounds = {4096, 8, 8, 64, 256, 8};
        OpenIec61850XmlReader *reader = NULL;
        OpenIec61850XmlDiagnostic error;
        OpenIec61850XmlEvent event;
        OpenIec61850XmlAttribute attribute;
        assert(openiec61850_xml_reader_create(xml, sizeof(xml)-1, bounds, &reader, &error) == 0);
        assert(openiec61850_xml_reader_next(reader, NULL, 0, &event, &error) == OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
        assert(event.attribute_count == 1);
        assert(openiec61850_xml_reader_next(reader, &attribute, 1, &event, &error) == 0);
        assert(event.kind == 2 && attribute.value.length == 4);
        assert(openiec61850_xml_reader_next(reader, NULL, 0, &event, &error) == 0 && event.kind == 0);
        openiec61850_xml_reader_destroy(reader);
    }
    puts("multicast/XML ABI smoke passed");
    return 0;
}
