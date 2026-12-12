/* SPDX-License-Identifier: MIT OR Apache-2.0 */
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <poll.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
typedef int SOCKET;
#define INVALID_SOCKET (-1)
#define WSAGetLastError() errno
#define WSAEWOULDBLOCK EWOULDBLOCK
#define closesocket close
#define ioctlsocket ioctl
#define WSACleanup() ((void)0)
static uint64_t GetTickCount64(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC,&t)) abort();
    return (uint64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static inline void Sleep(unsigned ms)
{
    struct timespec t={ms/1000,(ms%1000)*1000000L};
    while(nanosleep(&t,&t) && errno==EINTR) {}
}
static inline char command(void)
{
    struct pollfd fd={STDIN_FILENO,POLLIN,0};
    int ready=poll(&fd,1,0);
    if (!ready || (ready<0 && errno==EINTR)) return 0;
    char value;
    return ready>0 && read(fd.fd,&value,1)==1 ? value : 'x';
}
#endif
