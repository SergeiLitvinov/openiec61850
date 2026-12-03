#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#include <time.h>
#else
#include <windows.h>
#endif
#include "common.h"
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <limits.h>
/* Optional OpenSSL 3 application adapter: credentials and trust remain outside the core ABI. */
typedef struct { BIO *bio; SSL_CTX *config; SSL *ssl; } Transport;
static ptrdiff_t receive_bytes(void *context, uint8_t *output, size_t capacity) {
    Transport *transport = context;
    if (capacity > (size_t)INT_MAX) return -2;
    ERR_clear_error();
    int count = SSL_read(transport->ssl, output, (int)capacity);
    if (count > 0) return (ptrdiff_t)count;
    int error = SSL_get_error(transport->ssl, count);
    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) return -1;
    if (error == SSL_ERROR_ZERO_RETURN) return 0;
    ERR_print_errors_fp(stderr);
    return -2;
}
static ptrdiff_t transmit_bytes(void *context, const uint8_t *input, size_t length) {
    Transport *transport = context;
    if (length > (size_t)INT_MAX) return -2;
    ERR_clear_error();
    int count = SSL_write(transport->ssl, input, (int)length);
    if (count > 0) return (ptrdiff_t)count;
    int error = SSL_get_error(transport->ssl, count);
    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) return -1;
    ERR_print_errors_fp(stderr);
    return -2;
}
static int32_t shutdown_stream(void *context) {
    Transport *transport = context;
    ERR_clear_error();
    int result = SSL_shutdown(transport->ssl);
    if (result == 1) return 0;
    if (result == 0) return 1;
    int error = SSL_get_error(transport->ssl, result);
    return (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) ? 1 : -1;
}
static void destroy_stream(void *context) {
    Transport *transport = context;
    if (transport != NULL) { BIO_free_all(transport->bio); SSL_CTX_free(transport->config); free(transport); }
}
int main(int argc, char **argv) {
    if (argc != 9) { fprintf(stderr, "usage: mutual_tls host:port expected-DNS-name ca.pem cert.pem key.pem IEC-reference FC timeout-ms\n"); return 2; }
    char *end = NULL; unsigned long timeout = strtoul(argv[8], &end, 10);
    if (end == argv[8] || *end != '\0' || timeout == 0 || timeout > 60000) return 2;
    Transport *transport = calloc(1, sizeof *transport); if (transport == NULL) return 1;
    transport->config = SSL_CTX_new(TLS_client_method());
    if (transport->config == NULL) { ERR_print_errors_fp(stderr); destroy_stream(transport); return 1; }
    SSL_CTX_set_verify(transport->config, SSL_VERIFY_PEER, NULL);
    if (SSL_CTX_set_min_proto_version(transport->config, TLS1_2_VERSION) != 1 ||
        SSL_CTX_load_verify_locations(transport->config, argv[3], NULL) != 1 ||
        SSL_CTX_use_certificate_chain_file(transport->config, argv[4]) != 1 ||
        SSL_CTX_use_PrivateKey_file(transport->config, argv[5], SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(transport->config) != 1) { ERR_print_errors_fp(stderr); destroy_stream(transport); return 1; }
    transport->bio = BIO_new_ssl_connect(transport->config);
    if (transport->bio == NULL) { ERR_print_errors_fp(stderr); destroy_stream(transport); return 1; }
    (void)BIO_get_ssl(transport->bio, &transport->ssl);
    if (transport->ssl == NULL || SSL_set_tlsext_host_name(transport->ssl, argv[2]) != 1 ||
        SSL_set1_host(transport->ssl, argv[2]) != 1 || BIO_set_conn_hostname(transport->bio, argv[1]) != 1 ||
        BIO_set_nbio(transport->bio, 1) != 1) { ERR_print_errors_fp(stderr); destroy_stream(transport); return 1; }
    uint64_t started = monotonic_ms();
    while (BIO_do_connect(transport->bio) <= 0) {
        if (!BIO_should_retry(transport->bio) || monotonic_ms() - started >= (uint64_t)timeout) { ERR_print_errors_fp(stderr); destroy_stream(transport); return 1; }
        idle();
    }
    while (BIO_do_handshake(transport->bio) <= 0) {
        if (!BIO_should_retry(transport->bio) || monotonic_ms() - started >= (uint64_t)timeout) { ERR_print_errors_fp(stderr); destroy_stream(transport); return 1; }
        idle();
    }
    if (SSL_get_verify_result(transport->ssl) != X509_V_OK) { ERR_print_errors_fp(stderr); destroy_stream(transport); return 1; }
    OpenIec61850Transport adapter = {transport, receive_bytes, transmit_bytes, shutdown_stream, destroy_stream};
    OpenIec61850IedClient *client = NULL;
    /* From this call onward the library owns transport even if association fails. */
    int32_t status = openiec61850_ied_client_connect_transport(adapter, (uint32_t)timeout, &client);
    if (status != 0) fprintf(stderr, "MMS associate failed: %d\n", (int)status);
    if (status == 0) {
        status = openiec61850_ied_client_read(client, span(argv[6]), span(argv[7]), (uint32_t)timeout);
        if (status != 0) fprintf(stderr, "MMS read failed: %d\n", (int)status);
    }
    if (client != NULL) { int32_t closed = openiec61850_ied_client_close(client, (uint32_t)timeout); if (closed != 0) fprintf(stderr, "MMS close failed: %d\n", (int)closed); if (status == 0) status = closed; }
    openiec61850_ied_client_destroy(client);
    if (status != 0) fprintf(stderr, "MMS operation failed: %d\n", (int)status);
    return status == 0 ? 0 : 1;
}
