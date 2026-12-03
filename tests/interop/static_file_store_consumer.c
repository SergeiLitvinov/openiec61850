/* External consumer of the generated model constructor and public C header. */
#include "model.c"
#include <assert.h>
#include <stdlib.h>

typedef OpenIec61850Bytes Bytes;
static intptr_t snapshot(void *c, Bytes n, uint8_t *p, size_t s)
{ (void)c; (void)n; (void)p; (void)s; abort(); }
static int32_t commit(void *c, Bytes n, Bytes b, uint8_t r)
{ (void)c; (void)n; (void)b; (void)r; abort(); }
static int32_t remove_file(void *c, Bytes n) { (void)c; (void)n; abort(); }
static int32_t rename_file(void *c, Bytes a, Bytes b) { (void)c; (void)a; (void)b; abort(); }
static int32_t next(void *c, Bytes p, Bytes a, uint8_t *n, size_t cap, size_t *len, uint32_t *s)
{ (void)c; (void)p; (void)a; (void)n; (void)cap; (void)len; (void)s; abort(); }
static void destroy(void *count) { ++*(unsigned *)count; }

int main(void)
{
    unsigned drops=0;
    OpenIec61850FileStoreDriver driver={&drops,snapshot,commit,remove_file,rename_file,next,destroy};
    OpenIec61850StaticProcessConfig config={1024,256,1048576};
    OpenIec61850Model *model=NULL;
    assert(openiec61850_static_model_create_with_file_store(config,NULL,NULL,driver,&model)==0);
    assert(model && drops==0);
    OpenIec61850Model *previous=model;
    config.max_input_octets=0;
    assert(openiec61850_static_model_create_with_file_store(config,NULL,NULL,driver,&model)!=0);
    assert(model==previous && drops==0);
    openiec61850_model_destroy(model);
    assert(drops==1);
    return 0;
}
