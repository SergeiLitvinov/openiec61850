/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Observe bytes actually consumed by the external client's TCP socket. */
#include "hal_socket.h"
#include <stdio.h>
#include <stdlib.h>

int __real_Socket_read(Socket socket, uint8_t *bytes, int size);
int __real_Socket_write(Socket socket, uint8_t *bytes, int size);

static void capture(const char *prefix, const uint8_t *bytes, int count)
{
    if (count <= 0 || !getenv("OPENIEC61850_STATUS_WIRE")) return;
    const char hex[]="0123456789abcdef";
    while (count > 0) {
        char line[513];
        int n=count>256?256:count;
        for (int i=0;i<n;i++) {
            line[2*i]=hex[bytes[i]>>4];
            line[2*i+1]=hex[bytes[i]&15];
        }
        line[2*n]=0;
        fprintf(stderr,"%s %s\n",prefix,line);
        bytes+=n; count-=n;
    }
}
int __wrap_Socket_read(Socket socket, uint8_t *bytes, int size)
{
    int n=__real_Socket_read(socket,bytes,size);
    capture("RX",bytes,n);
    return n;
}
int __wrap_Socket_write(Socket socket, uint8_t *bytes, int size)
{
    int n=__real_Socket_write(socket,bytes,size);
    capture("TX",bytes,n);
    return n;
}
