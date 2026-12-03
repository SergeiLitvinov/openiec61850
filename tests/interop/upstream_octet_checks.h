/* Project-authored binary-string checks using only external public MMS APIs. */
static int octets_match(MmsValue *value, const uint8_t *expected, int size)
{
    return value && MmsValue_getType(value) == MMS_OCTET_STRING &&
        MmsValue_getOctetStringSize(value) == size &&
        (size == 0 || memcmp(MmsValue_getOctetStringBuffer(value), expected, (size_t) size) == 0);
}
static int read_octets(MmsConnection connection, const char *item, const uint8_t *bytes, int size)
{
    MmsError error;
    MmsValue *value = MmsConnection_readVariable(connection, &error, "TypesIEDLD0", item);
    int valid = error == MMS_ERROR_NONE && octets_match(value, bytes, size);
    printf("OCTET READ %s size=%d error=%d ok=%d\n", item, size, error, valid);
    if (value) MmsValue_delete(value);
    return valid;
}
static int write_octets(MmsConnection connection, int selected, const uint8_t *bytes, int size, int success)
{
    MmsValue *value = MmsValue_newOctetString(size, 65);
    if (!value) return 0;
    if (size) MmsValue_setOctetString(value, bytes, size);
    MmsError error;
    MmsDataAccessError access = selected ?
        MmsConnection_writeSingleArrayElementWithComponent(connection, &error, "TypesIEDLD0",
            "LLN0$CF$Cfg$samples", 1, "payload", value) :
        MmsConnection_writeVariable(connection, &error, "TypesIEDLD0", "LLN0$CF$Cfg$blob", value);
    MmsValue_delete(value);
    int valid = success ? (error == MMS_ERROR_NONE && access == DATA_ACCESS_ERROR_SUCCESS) :
        (error == MMS_ERROR_DEFINITION_TYPE_INCONSISTENT && access == DATA_ACCESS_ERROR_TYPE_INCONSISTENT);
    printf("OCTET WRITE selected=%d size=%d accepted=%d error=%d access=%d ok=%d\n",
        selected, size, success, error, access, valid);
    return valid;
}
static int octet_array(MmsConnection connection, const uint8_t *second, int size)
{
    MmsError error;
    MmsValue *value = MmsConnection_readVariable(connection, &error, "TypesIEDLD0", "LLN0$CF$Cfg$samples");
    int valid = error == MMS_ERROR_NONE && value && MmsValue_getType(value) == MMS_ARRAY &&
        MmsValue_getArraySize(value) == 2;
    const uint8_t zero = 0;
    for (int i = 0; valid && i < 2; i++) {
        MmsValue *element = MmsValue_getElement(value, i);
        valid = element && MmsValue_getType(element) == MMS_STRUCTURE;
        MmsValue *marker = valid ? MmsValue_getElement(element, 1) : NULL;
        valid = valid && octets_match(MmsValue_getElement(element, 0), i ? second : &zero, i ? size : 1) &&
            marker && MmsValue_getType(marker) == MMS_INTEGER && MmsValue_toInt32(marker) == 7;
    }
    printf("OCTET ARRAY secondSize=%d error=%d preserved siblings ok=%d\n", size, error, valid);
    if (value) MmsValue_delete(value);
    return valid;
}
static int octet_scenario(MmsConnection connection)
{
    const uint8_t initial[] = {0, 1, 255, 128};
    uint8_t boundary[64], update[64], too_long[65] = {0};
    for (int i = 0; i < 64; i++) { boundary[i] = (uint8_t) i; update[i] = 0xa5; }
    if (!scalar_type(connection, "LLN0$CF$Cfg$blob", MMS_OCTET_STRING, -64) ||
        !scalar_type(connection, "LLN0$CF$Cfg$empty", MMS_OCTET_STRING, -64) ||
        !read_octets(connection, "LLN0$CF$Cfg$blob", initial, 4) ||
        !read_octets(connection, "LLN0$CF$Cfg$empty", NULL, 0) ||
        !read_octets(connection, "LLN0$CF$Cfg$explicitEmpty", NULL, 0) ||
        !read_octets(connection, "LLN0$CF$Cfg$limit", boundary, 64) ||
        !octet_array(connection, too_long, 1)) return 0;
    MmsError error;
    MmsVariableSpecification *root = MmsConnection_getVariableAccessAttributes(
        connection, &error, "TypesIEDLD0", "LLN0$CF$Cfg$samples");
    int valid = error == MMS_ERROR_NONE && specification_matches(root, MMS_ARRAY, 2);
    MmsVariableSpecification *element = valid ? MmsVariableSpecification_getArrayElementSpecification(root) : NULL;
    valid = valid && specification_matches(element, MMS_STRUCTURE, 2);
    MmsVariableSpecification *payload = valid ? MmsVariableSpecification_getChildSpecificationByIndex(element, 0) : NULL;
    const char *name = payload ? MmsVariableSpecification_getName(payload) : NULL;
    valid = valid && name && strcmp(name, "payload") == 0 && specification_matches(payload, MMS_OCTET_STRING, -64);
    printf("OCTET ARRAY TYPE error=%d ok=%d\n", error, valid);
    if (root) MmsVariableSpecification_destroy(root);
    if (!valid || !write_octets(connection, 0, NULL, 0, 1) ||
        !read_octets(connection, "LLN0$CF$Cfg$blob", NULL, 0) ||
        !write_octets(connection, 0, update, 64, 1) ||
        !write_octets(connection, 0, too_long, 65, 0) ||
        !read_octets(connection, "LLN0$CF$Cfg$blob", update, 64) ||
        !write_octets(connection, 1, update, 64, 1) ||
        !write_octets(connection, 1, too_long, 65, 0) ||
        !octet_array(connection, update, 64)) return 0;
    MmsValue *selected = MmsConnection_readSingleArrayElementWithComponent(
        connection, &error, "TypesIEDLD0", "LLN0$CF$Cfg$samples", 1, "payload");
    valid = error == MMS_ERROR_NONE && octets_match(selected, update, 64);
    printf("OCTET SELECTED READ error=%d ok=%d\n", error, valid);
    if (selected) MmsValue_delete(selected);
    return valid && scalar_type(connection, "LLN0$CF$Cfg$blob", MMS_OCTET_STRING, -64);
}
