/* Project-authored checks using only the external public MMS API. */
#include <math.h>

static int float_matches(MmsValue *value, double expected)
{
    if (!value || MmsValue_getType(value) != MMS_FLOAT) return 0;
    double actual = MmsValue_toDouble(value);
    return actual == expected && (expected != 0.0 || !!signbit(actual) == !!signbit(expected));
}
static int float_schema(MmsConnection connection, const char *item, int width, int exponent)
{
    MmsError error;
    MmsVariableSpecification *spec = MmsConnection_getVariableAccessAttributes(
        connection, &error, "TypesIEDLD0", item);
    int valid = error == MMS_ERROR_NONE && specification_matches(spec, MMS_FLOAT, width) &&
        MmsVariableSpecification_getExponentWidth(spec) == exponent;
    printf("FLOAT TYPE %s width=%d exponent=%d error=%d ok=%d\n", item, width, exponent, error, valid);
    if (spec) MmsVariableSpecification_destroy(spec);
    return valid;
}
static int read_float(MmsConnection connection, const char *item, double expected)
{
    MmsError error;
    MmsValue *value = MmsConnection_readVariable(connection, &error, "TypesIEDLD0", item);
    int valid = error == MMS_ERROR_NONE && float_matches(value, expected);
    printf("FLOAT READ %s expected=%.17g error=%d ok=%d\n", item, expected, error, valid);
    if (value) MmsValue_delete(value);
    return valid;
}
static int float_array(MmsConnection connection, double second)
{
    MmsError error;
    MmsValue *value = MmsConnection_readVariable(connection, &error,
        "TypesIEDLD0", "LLN0$CF$Cfg$samples");
    int valid = error == MMS_ERROR_NONE && value && MmsValue_getType(value) == MMS_ARRAY &&
        MmsValue_getArraySize(value) == 2;
    for (int i = 0; valid && i < 2; i++) {
        MmsValue *element = MmsValue_getElement(value, i);
        valid = element && MmsValue_getType(element) == MMS_STRUCTURE &&
            float_matches(MmsValue_getElement(element, 0), i == 0 ? -0.0 : second) &&
            float_matches(MmsValue_getElement(element, 1), 1.25);
    }
    printf("FLOAT ARRAY second=%.17g error=%d preserved siblings ok=%d\n", second, error, valid);
    if (value) MmsValue_delete(value);
    return valid;
}
static int float_write(MmsConnection connection, const char *item, int selected,
    MmsValue *value, int success)
{
    if (!value) return 0;
    MmsError error;
    MmsDataAccessError access = selected ?
        MmsConnection_writeSingleArrayElementWithComponent(connection, &error,
            "TypesIEDLD0", item, 1, "f", value) :
        MmsConnection_writeVariable(connection, &error, "TypesIEDLD0", item, value);
    MmsValue_delete(value);
    int valid = success ? (error == MMS_ERROR_NONE && access == DATA_ACCESS_ERROR_SUCCESS) :
        (error == MMS_ERROR_DEFINITION_TYPE_INCONSISTENT && access == DATA_ACCESS_ERROR_TYPE_INCONSISTENT);
    printf("FLOAT WRITE %s selected=%d accepted=%d error=%d access=%d ok=%d\n",
        item, selected, success, error, access, valid);
    return valid;
}
static int float_scenario(MmsConnection connection)
{
    if (!float_schema(connection, "LLN0$CF$Cfg$single", 32, 8) ||
        !float_schema(connection, "LLN0$CF$Cfg$double", 64, 11) ||
        !float_schema(connection, "LLN0$CF$Cfg$zero32", 32, 8) ||
        !float_schema(connection, "LLN0$CF$Cfg$zero64", 64, 11) ||
        !read_float(connection, "LLN0$CF$Cfg$single", 3.5) ||
        !read_float(connection, "LLN0$CF$Cfg$double", -2.5) ||
        !read_float(connection, "LLN0$CF$Cfg$zero32", 0.0) ||
        !read_float(connection, "LLN0$CF$Cfg$zero64", 0.0) ||
        !float_array(connection, -0.0)) return 0;

    MmsError error;
    MmsVariableSpecification *root = MmsConnection_getVariableAccessAttributes(
        connection, &error, "TypesIEDLD0", "LLN0$CF$Cfg$samples");
    int valid = error == MMS_ERROR_NONE && specification_matches(root, MMS_ARRAY, 2);
    MmsVariableSpecification *element = valid ? MmsVariableSpecification_getArrayElementSpecification(root) : NULL;
    valid = valid && specification_matches(element, MMS_STRUCTURE, 2);
    for (int i = 0; valid && i < 2; i++) {
        MmsVariableSpecification *child = MmsVariableSpecification_getChildSpecificationByIndex(element, i);
        const char *name = child ? MmsVariableSpecification_getName(child) : NULL;
        valid = name && strcmp(name, i == 0 ? "f" : "wide") == 0 &&
            specification_matches(child, MMS_FLOAT, i == 0 ? 32 : 64) &&
            MmsVariableSpecification_getExponentWidth(child) == (i == 0 ? 8 : 11);
    }
    printf("FLOAT ARRAY TYPE error=%d ok=%d\n", error, valid);
    if (root) MmsVariableSpecification_destroy(root);
    if (!valid) return 0;

    if (!float_write(connection, "LLN0$CF$Cfg$single", 0, MmsValue_newFloat(-4.5f), 1) ||
        !float_write(connection, "LLN0$CF$Cfg$single", 0, MmsValue_newDouble(9.0), 0) ||
        !read_float(connection, "LLN0$CF$Cfg$single", -4.5) ||
        !float_write(connection, "LLN0$CF$Cfg$double", 0, MmsValue_newDouble(6.25), 1) ||
        !float_write(connection, "LLN0$CF$Cfg$double", 0, MmsValue_newFloat(9.0f), 0) ||
        !read_float(connection, "LLN0$CF$Cfg$double", 6.25) ||
        !float_write(connection, "LLN0$CF$Cfg$samples", 1, MmsValue_newFloat(7.5f), 1) ||
        !float_write(connection, "LLN0$CF$Cfg$samples", 1, MmsValue_newDouble(9.0), 0) ||
        !float_array(connection, 7.5)) return 0;

    MmsValue *selected = MmsConnection_readSingleArrayElementWithComponent(connection, &error,
        "TypesIEDLD0", "LLN0$CF$Cfg$samples", 1, "f");
    valid = error == MMS_ERROR_NONE && float_matches(selected, 7.5);
    printf("FLOAT SELECTED READ error=%d ok=%d\n", error, valid);
    if (selected) MmsValue_delete(selected);
    return valid && float_schema(connection, "LLN0$CF$Cfg$single", 32, 8) &&
        float_schema(connection, "LLN0$CF$Cfg$double", 64, 11);
}
