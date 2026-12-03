#ifndef IEC_EXAMPLE_COMMON_H
#define IEC_EXAMPLE_COMMON_H
#include "openiec61850.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static inline OpenIec61850Bytes span(const char *s) {
    OpenIec61850Bytes value = {(const uint8_t *)s, strlen(s)}; return value;
}
static inline void idle(void) {
#ifdef _WIN32
    Sleep(1);
#else
    struct timespec delay = {0, 1000000}; (void)nanosleep(&delay, NULL);
#endif
}
static inline uint64_t monotonic_ms(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec now; if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return UINT64_MAX;
    return (uint64_t)now.tv_sec * UINT64_C(1000) + (uint64_t)now.tv_nsec / UINT64_C(1000000);
#endif
}
#endif
