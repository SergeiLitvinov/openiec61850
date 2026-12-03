/* Link-only bare-metal harness. Not a board image: no vector table, startup or hardware setup. */
#include <stddef.h>
#include <stdint.h>
extern int openiec61850_caller_probe(void);
volatile uint32_t openiec61850_caller_probe_result;
_Noreturn void openiec61850_panic_abort(void) {
  openiec61850_caller_probe_result=UINT32_C(0xbad);for(;;) { }
}
_Noreturn void _start(void) {
  openiec61850_caller_probe_result=(uint32_t)openiec61850_caller_probe();for(;;) { }
}
/* Minimal C-runtime memory primitives for the link probe, authored independently. */
void *memcpy(void *destination,const void *source,size_t length) {
  unsigned char *d=destination;const unsigned char *s=source;
  for(size_t i=0;i<length;i++){d[i]=s[i];}return destination;
}
void *memmove(void *destination,const void *source,size_t length) {
  unsigned char *d=destination;const unsigned char *s=source;
  if((uintptr_t)d<(uintptr_t)s) {for(size_t i=0;i<length;i++)d[i]=s[i];}
  else {for(size_t i=length;i>0;i--)d[i-1]=s[i-1];}return destination;
}
void *memset(void *destination,int value,size_t length) {
  unsigned char *d=destination;for(size_t i=0;i<length;i++)d[i]=(unsigned char)value;return destination;
}
int memcmp(const void *left,const void *right,size_t length) {
  const unsigned char *a=left,*b=right;for(size_t i=0;i<length;i++)if(a[i]!=b[i])return (int)a[i]-(int)b[i];return 0;
}
