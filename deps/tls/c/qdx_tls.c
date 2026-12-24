/*
 * qdx_tls.c - OpenSSL shim for the `qdx.tls` Blood package.
 *
 * The shim hands a socket the caller owns to libssl and drives the handshake, the
 * record layer and the shutdown over it. It opens no files and writes none: every
 * certificate and key is read from the memory the caller passes in. A connection
 * borrows its descriptor, never closes it, and puts back the blocking mode it
 * found, so the caller may shut the socket whenever it likes.
 *
 * Operations return QDX_TLS_OK (0) or a negative QDX_TLS_E_* code. A refused
 * handshake releases every OpenSSL object it made, so nothing is left behind.
 *
 * Blood declares these in `extern service qdx.tls.OpensslTls` (src/openssl_tls.blood).
 */

#define _POSIX_C_SOURCE 200809L
#define _DARWIN_C_SOURCE 1

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

enum {
    QDX_TLS_OK = 0,
    QDX_TLS_E_ARG = -1,
    QDX_TLS_E_CONFIG = -2,
    QDX_TLS_E_TRUST_STORE = -3,
    QDX_TLS_E_VERIFY = -4,
    QDX_TLS_E_HANDSHAKE = -5,
    QDX_TLS_E_IO = -6,
    QDX_TLS_E_TIMEOUT = -7,
    QDX_TLS_E_CLOSED = -8
};

/* The longest host name (RFC 1035), which is also OpenSSL's limit for SNI. */
#define QDX_TLS_MAX_HOST_LEN 255
/* Timeouts are capped at a year, so a deadline can never wrap. */
#define QDX_TLS_MAX_TIMEOUT_MS UINT64_C(31557600000)

/* Flags both sides share: TLS 1.2 at the least, SSL 3.0 to TLS 1.1 and renegotiation off. */
#define QDX_TLS_HARDENING \
    (SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1 | SSL_OP_NO_RENEGOTIATION)

typedef struct {
    SSL *ssl;
    SSL_CTX *ctx;
    int fd;
    int verify_peer;
    int peer_eof;  /* the peer sent close_notify: reads answer EOF, writes are refused */
    int shut_down; /* qdx_tls_shutdown ran: no more reads or writes */
} qdx_tls_conn;

static qdx_tls_conn *conn_from_handle(uint64_t handle)
{
    return handle == 0 ? NULL : (qdx_tls_conn *)(uintptr_t)handle;
}

static uint64_t now_ms(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static uint64_t deadline_after(uint64_t timeout_ms)
{
    return now_ms() + (timeout_ms > QDX_TLS_MAX_TIMEOUT_MS ? QDX_TLS_MAX_TIMEOUT_MS : timeout_ms);
}

/* Puts the socket in non-blocking mode and returns the flags it had, or -1. */
static int begin_nonblocking(int fd)
{
    int flags = fcntl(fd, F_GETFL);

    if (flags < 0) {
        return -1;
    }
    if ((flags & O_NONBLOCK) == 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        return -1;
    }
    return flags;
}

/* Puts back the flags `begin_nonblocking` returned. */
static void end_nonblocking(int fd, int saved_flags)
{
    if ((saved_flags & O_NONBLOCK) == 0) {
        (void)fcntl(fd, F_SETFL, saved_flags);
    }
}

/*
 * Waits for the socket to be ready in the direction OpenSSL just asked for, or
 * for the deadline to pass. A `timeout_ms` of 0 gives a single poll, so an
 * operation that cannot finish at once fails the timeout instead of blocking.
 */
static int wait_ready(int fd, int want_write, uint64_t deadline)
{
    for (;;) {
        struct pollfd pfd;
        uint64_t now = now_ms();
        uint64_t remaining = now < deadline ? deadline - now : 0;
        int ready;

        pfd.fd = fd;
        pfd.events = (short)(want_write ? POLLOUT : POLLIN);
        pfd.revents = 0;
        ready = poll(&pfd, 1, remaining > (uint64_t)INT_MAX ? INT_MAX : (int)remaining);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            return QDX_TLS_E_IO;
        }
        if (ready == 0) {
            return QDX_TLS_E_TIMEOUT;
        }
        if ((pfd.revents & (POLLERR | POLLNVAL)) != 0) {
            return QDX_TLS_E_IO;
        }
        return QDX_TLS_OK;
    }
}

/*
 * Sorts an `SSL_get_error` code. `protocol_error` is what a broken protocol step
 * counts as: a failed handshake, or a failed record layer once the session is up.
 * A client that refused the peer's certificate reports it through the verify
 * result, which is how that case is told apart.
 */
static int map_ssl_error(const qdx_tls_conn *conn, int err, int protocol_error)
{
    if (conn->shut_down || conn->peer_eof
        || (SSL_get_shutdown(conn->ssl) & SSL_RECEIVED_SHUTDOWN) != 0) {
        return QDX_TLS_E_CLOSED;
    }
    if (err == SSL_ERROR_SSL) {
        return SSL_get_verify_result(conn->ssl) != X509_V_OK ? QDX_TLS_E_VERIFY : protocol_error;
    }
    return QDX_TLS_E_IO;
}

static int handshake(qdx_tls_conn *conn, uint64_t deadline)
{
    for (;;) {
        int ret = SSL_do_handshake(conn->ssl);
        int err;
        int rc;

        if (ret == 1) {
            return QDX_TLS_OK;
        }
        err = SSL_get_error(conn->ssl, ret);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            return map_ssl_error(conn, err, QDX_TLS_E_HANDSHAKE);
        }
        rc = wait_ready(conn->fd, err == SSL_ERROR_WANT_WRITE, deadline);
        if (rc != QDX_TLS_OK) {
            return rc;
        }
    }
}

/* One SSL_read's worth of plaintext, or a clean EOF as 0 bytes. */
static int read_some(qdx_tls_conn *conn, uint8_t *out, size_t cap, uint64_t deadline, size_t *out_len)
{
    for (;;) {
        int ret = SSL_read(conn->ssl, out, (int)cap);
        int err;
        int rc;

        if (ret > 0) {
            *out_len = (size_t)ret;
            return QDX_TLS_OK;
        }
        err = SSL_get_error(conn->ssl, ret);
        if (err == SSL_ERROR_ZERO_RETURN) {
            conn->peer_eof = 1;
            *out_len = 0;
            return QDX_TLS_OK;
        }
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            return map_ssl_error(conn, err, QDX_TLS_E_IO);
        }
        rc = wait_ready(conn->fd, err == SSL_ERROR_WANT_WRITE, deadline);
        if (rc != QDX_TLS_OK) {
            return rc;
        }
    }
}

/*
 * One SSL_write. OpenSSL writes a buffer whole or not at all, retrying from where
 * it stopped, so the same pointer and length come back on every turn.
 */
static int write_some(qdx_tls_conn *conn, const uint8_t *data, size_t len, uint64_t deadline, size_t *written)
{
    for (;;) {
        int ret;
        int err;
        int rc;

        if (len == 0) {
            *written = 0;
            return QDX_TLS_OK;
        }
        ret = SSL_write(conn->ssl, data, (int)len);
        if (ret > 0) {
            *written = (size_t)ret;
            return QDX_TLS_OK;
        }
        err = SSL_get_error(conn->ssl, ret);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            return map_ssl_error(conn, err, QDX_TLS_E_IO);
        }
        rc = wait_ready(conn->fd, err == SSL_ERROR_WANT_WRITE, deadline);
        if (rc != QDX_TLS_OK) {
            return rc;
        }
    }
}

/* Releases what a refused connect or accept made. The socket is the caller's and stays open. */
static void discard(qdx_tls_conn *conn, SSL_CTX *ctx)
{
    ERR_clear_error();
    if (conn != NULL) {
        SSL_free(conn->ssl);
        free(conn);
    }
    SSL_CTX_free(ctx);
}

/*
 * Runs the handshake on `conn` over `fd`. A client that verifies its peer
 * (`require_peer_cert`) also demands a certificate: OpenSSL reports X509_V_OK
 * for a server that sent none, which is not the trust anybody asked for.
 */
static int open_session(qdx_tls_conn *conn, SSL_CTX *ctx, int fd, int require_peer_cert,
                        uint64_t timeout_ms, uint64_t *handle_out)
{
    int saved_flags = begin_nonblocking(fd);
    int rc;

    conn->fd = fd;
    if (saved_flags < 0) {
        rc = QDX_TLS_E_IO;
        goto refused;
    }
    rc = handshake(conn, deadline_after(timeout_ms));
    end_nonblocking(fd, saved_flags);
    if (rc != QDX_TLS_OK) {
        goto refused;
    }
    if (require_peer_cert) {
        X509 *peer = SSL_get1_peer_certificate(conn->ssl);
        long verify = SSL_get_verify_result(conn->ssl);

        X509_free(peer);
        if (peer == NULL || verify != X509_V_OK) {
            rc = QDX_TLS_E_VERIFY;
            goto refused;
        }
    }
    *handle_out = (uint64_t)(uintptr_t)conn;
    return QDX_TLS_OK;

refused:
    discard(conn, ctx);
    return rc;
}

/* Refuses every passphrase, so an encrypted key fails instead of prompting a terminal. */
static int refuse_passphrase(char *buf, int size, int rwflag, void *u)
{
    (void)rwflag;
    (void)u;
    if (buf != NULL && size > 0) {
        buf[0] = '\0';
    }
    return -1;
}

/*
 * Copies `name` to `out` (QDX_TLS_MAX_HOST_LEN + 1 bytes, NUL-terminated) after
 * checking it: no embedded NUL that would cut it short, no space, control
 * character or non-ASCII byte. Returns 0 when the name cannot be taken.
 */
static int copy_name(const uint8_t *name, size_t name_len, char *out)
{
    size_t i;

    if (name_len == 0 || name_len > QDX_TLS_MAX_HOST_LEN) {
        return 0;
    }
    for (i = 0; i < name_len; i++) {
        if (name[i] <= 0x20 || name[i] >= 0x7f) {
            return 0;
        }
    }
    memcpy(out, name, name_len);
    out[name_len] = '\0';
    return 1;
}

/*
 * Adds every PEM `CERTIFICATE` in `ca_pem` to the trust store of `ctx`, reading
 * it straight from memory. Returns QDX_TLS_E_CONFIG when the text holds no
 * certificate at all.
 */
static int add_custom_cas(SSL_CTX *ctx, const uint8_t *ca_pem, size_t ca_len)
{
    BIO *bio = NULL;
    STACK_OF(X509_INFO) *infos = NULL;
    X509_STORE *store = SSL_CTX_get_cert_store(ctx);
    int count = 0;
    int failed = 0;
    int i;

    if (ca_pem == NULL || ca_len == 0 || ca_len > (size_t)INT_MAX) {
        return QDX_TLS_E_CONFIG;
    }
    bio = BIO_new_mem_buf(ca_pem, (int)ca_len);
    infos = bio != NULL ? PEM_X509_INFO_read_bio(bio, NULL, NULL, NULL) : NULL;
    /* The reader records every line it could not use; those are not this shim's errors. */
    ERR_clear_error();
    BIO_free(bio);
    if (infos == NULL) {
        return QDX_TLS_E_CONFIG;
    }
    for (i = 0; i < sk_X509_INFO_num(infos) && !failed; i++) {
        X509_INFO *info = sk_X509_INFO_value(infos, i);
        unsigned long err;

        if (info->x509 == NULL) {
            continue;
        }
        if (X509_STORE_add_cert(store, info->x509) == 1) {
            count++;
            continue;
        }
        /* The same certificate twice in one PEM is not a broken trust store. */
        err = ERR_peek_last_error();
        ERR_clear_error();
        if (ERR_GET_REASON(err) == X509_R_CERT_ALREADY_IN_HASH_TABLE) {
            count++;
        } else {
            failed = 1;
        }
    }
    sk_X509_INFO_pop_free(infos, X509_INFO_free);
    return failed || count == 0 ? QDX_TLS_E_CONFIG : QDX_TLS_OK;
}

/*
 * A client context. Verifying peers (`verify_peer`) trust the system roots plus,
 * when `has_ca`, the certificates in `ca_pem`; the system roots stand down only
 * for a context that brought its own.
 */
static int new_client_context(int verify_peer, const uint8_t *ca_pem, size_t ca_len, int has_ca,
                              SSL_CTX **out)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    int rc = QDX_TLS_E_CONFIG;

    if (ctx == NULL) {
        goto refused;
    }
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) {
        goto refused;
    }
    SSL_CTX_set_options(ctx, QDX_TLS_HARDENING);
    if (has_ca) {
        rc = add_custom_cas(ctx, ca_pem, ca_len);
        if (rc != QDX_TLS_OK) {
            goto refused;
        }
    }
    if (verify_peer) {
        if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
            ERR_clear_error();
            if (!has_ca) {
                rc = QDX_TLS_E_TRUST_STORE;
                goto refused;
            }
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    }
    *out = ctx;
    return QDX_TLS_OK;

refused:
    ERR_clear_error();
    SSL_CTX_free(ctx);
    return rc;
}

/*
 * A server context over `cert_pem` and `key_pem`, both read straight from
 * memory. The certificate PEM starts with the leaf; any certificate after it
 * joins the chain the server presents.
 */
static int new_server_context(const uint8_t *cert_pem, size_t cert_len,
                              const uint8_t *key_pem, size_t key_len, SSL_CTX **out)
{
    SSL_CTX *ctx = NULL;
    BIO *bio = NULL;
    X509 *cert = NULL;
    EVP_PKEY *pkey = NULL;
    int rc = QDX_TLS_E_CONFIG;

    if (cert_pem == NULL || cert_len == 0 || key_pem == NULL || key_len == 0) {
        return QDX_TLS_E_CONFIG;
    }
    ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL || SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) {
        goto done;
    }
    SSL_CTX_set_options(ctx, QDX_TLS_HARDENING);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);

    bio = BIO_new_mem_buf(cert_pem, (int)cert_len);
    cert = bio != NULL ? PEM_read_bio_X509(bio, NULL, NULL, NULL) : NULL;
    /* The context keeps its own reference to the certificate; this one is released below. */
    if (cert == NULL || SSL_CTX_use_certificate(ctx, cert) != 1) {
        goto done;
    }
    for (;;) {
        X509 *extra = PEM_read_bio_X509(bio, NULL, NULL, NULL);
        int ok;

        if (extra == NULL) {
            break;
        }
        ok = SSL_CTX_add1_chain_cert(ctx, extra) == 1;
        X509_free(extra);
        if (!ok) {
            goto done;
        }
    }
    ERR_clear_error(); /* The end of the PEM is reported as a missing start line. */
    BIO_free(bio);
    bio = BIO_new_mem_buf(key_pem, (int)key_len);
    pkey = bio != NULL ? PEM_read_bio_PrivateKey(bio, NULL, refuse_passphrase, NULL) : NULL;
    if (pkey == NULL || SSL_CTX_use_PrivateKey(ctx, pkey) != 1
        || SSL_CTX_check_private_key(ctx) != 1) {
        goto done;
    }
    *out = ctx;
    rc = QDX_TLS_OK;
    goto done;

done:
    EVP_PKEY_free(pkey);
    X509_free(cert);
    BIO_free(bio);
    if (rc != QDX_TLS_OK) {
        ERR_clear_error();
        SSL_CTX_free(ctx);
    }
    return rc;
}

/*
 * Starts a client session on the connected socket `fd`: TLS 1.2 or newer, the
 * handshake bounded by `timeout_ms`, and the peer checked as `verify_peer` and
 * `verify_hostname` ask. A `server_name` that is an IP literal is matched against
 * the certificate's IP addresses; any other is sent as SNI and, when
 * `verify_hostname`, matched against its DNS names. Writes the connection handle
 * to `handle_out`.
 */
int qdx_tls_connect_fd(int fd, const uint8_t *server_name, size_t name_len,
                       int verify_peer, int verify_hostname,
                       const uint8_t *ca_pem, size_t ca_len, int has_ca,
                       uint64_t timeout_ms, uint64_t *handle_out)
{
    SSL_CTX *ctx = NULL;
    qdx_tls_conn *conn = NULL;
    X509_VERIFY_PARAM *param;
    struct in_addr addr4;
    struct in6_addr addr6;
    char name[QDX_TLS_MAX_HOST_LEN + 1];
    int rc;
    int is_ip = 0;

    if (fd < 0 || handle_out == NULL || name_len > QDX_TLS_MAX_HOST_LEN
        || (server_name == NULL && name_len != 0)
        || (verify_hostname && name_len == 0)
        || (has_ca && ca_pem == NULL)) {
        return QDX_TLS_E_ARG;
    }
    if (name_len != 0 && !copy_name(server_name, name_len, name)) {
        return QDX_TLS_E_ARG;
    }
    rc = new_client_context(verify_peer != 0, ca_pem, ca_len, has_ca != 0, &ctx);
    if (rc != QDX_TLS_OK) {
        return rc;
    }
    conn = calloc(1, sizeof(*conn));
    if (conn == NULL) {
        rc = QDX_TLS_E_CONFIG;
        goto refused;
    }
    conn->ssl = SSL_new(ctx);
    if (conn->ssl == NULL || SSL_set_fd(conn->ssl, fd) != 1) {
        rc = QDX_TLS_E_IO;
        goto refused;
    }
    /* What SSL_connect does before the handshake proper: this end is the client. */
    SSL_set_connect_state(conn->ssl);
    conn->ctx = ctx;
    if (name_len != 0) {
        if (inet_pton(AF_INET, name, &addr4) == 1 || inet_pton(AF_INET6, name, &addr6) == 1) {
            is_ip = 1;
        } else if (SSL_set_tlsext_host_name(conn->ssl, name) != 1) {
            /* SNI is how a server with several certificates picks one, so it goes out
             * whether or not the answer will be checked. */
            rc = QDX_TLS_E_ARG;
            goto refused;
        }
    }
    if (verify_hostname) {
        param = SSL_get0_param(conn->ssl);
        if ((is_ip ? X509_VERIFY_PARAM_set1_ip_asc(param, name) : SSL_set1_host(conn->ssl, name)) != 1) {
            rc = QDX_TLS_E_ARG;
            goto refused;
        }
    }
    conn->verify_peer = verify_peer != 0;
    return open_session(conn, ctx, fd, verify_peer != 0, timeout_ms, handle_out);

refused:
    discard(conn, ctx);
    return rc;
}

/*
 * Starts a server session on the connected socket `fd` over `cert_pem` and
 * `key_pem`, TLS 1.2 or newer, the handshake bounded by `timeout_ms`. No
 * certificate is asked of the client. Writes the handle to `handle_out`.
 */
int qdx_tls_accept_fd(int fd, const uint8_t *cert_pem, size_t cert_len,
                      const uint8_t *key_pem, size_t key_len,
                      uint64_t timeout_ms, uint64_t *handle_out)
{
    SSL_CTX *ctx = NULL;
    qdx_tls_conn *conn = NULL;
    int rc;

    if (fd < 0 || handle_out == NULL || cert_len > (size_t)INT_MAX || key_len > (size_t)INT_MAX) {
        return QDX_TLS_E_ARG;
    }
    rc = new_server_context(cert_pem, cert_len, key_pem, key_len, &ctx);
    if (rc != QDX_TLS_OK) {
        return rc;
    }
    conn = calloc(1, sizeof(*conn));
    if (conn == NULL) {
        rc = QDX_TLS_E_CONFIG;
        goto refused;
    }
    conn->ssl = SSL_new(ctx);
    if (conn->ssl == NULL || SSL_set_fd(conn->ssl, fd) != 1) {
        rc = QDX_TLS_E_IO;
        goto refused;
    }
    /* What SSL_accept does before the handshake proper: this end is the server. */
    SSL_set_accept_state(conn->ssl);
    conn->ctx = ctx;
    return open_session(conn, ctx, fd, 0, timeout_ms, handle_out);

refused:
    discard(conn, ctx);
    return rc;
}

/* Up to `out_cap` plaintext bytes, with 0 for a clean EOF; `*out_len` gets the count. */
int qdx_tls_read(uint64_t handle, uint8_t *out, size_t out_cap, uint64_t timeout_ms, size_t *out_len)
{
    qdx_tls_conn *conn = conn_from_handle(handle);
    int saved_flags;
    int rc;

    if (conn == NULL || out_len == NULL || out_cap == 0 || out_cap > (size_t)INT_MAX || out == NULL) {
        return QDX_TLS_E_ARG;
    }
    *out_len = 0;
    if (conn->shut_down) {
        return QDX_TLS_E_CLOSED;
    }
    if (conn->peer_eof) {
        return QDX_TLS_OK;
    }
    saved_flags = begin_nonblocking(conn->fd);
    if (saved_flags < 0) {
        return QDX_TLS_E_IO;
    }
    rc = read_some(conn, out, out_cap, deadline_after(timeout_ms), out_len);
    end_nonblocking(conn->fd, saved_flags);
    return rc;
}

/* One write of `data`; `*written` gets how many of its `len` bytes went out. */
int qdx_tls_write(uint64_t handle, const uint8_t *data, size_t len, uint64_t timeout_ms, size_t *written)
{
    qdx_tls_conn *conn = conn_from_handle(handle);
    int saved_flags;
    int rc;

    if (conn == NULL || written == NULL || len > (size_t)INT_MAX || (data == NULL && len != 0)) {
        return QDX_TLS_E_ARG;
    }
    *written = 0;
    if (conn->shut_down || conn->peer_eof) {
        return QDX_TLS_E_CLOSED;
    }
    saved_flags = begin_nonblocking(conn->fd);
    if (saved_flags < 0) {
        return QDX_TLS_E_IO;
    }
    rc = write_some(conn, data, len, deadline_after(timeout_ms), written);
    end_nonblocking(conn->fd, saved_flags);
    return rc;
}

/* Sends close_notify when the socket takes it at once. Never waits for the peer's. */
int qdx_tls_shutdown(uint64_t handle)
{
    qdx_tls_conn *conn = conn_from_handle(handle);

    if (conn == NULL) {
        return QDX_TLS_E_ARG;
    }
    if (!conn->shut_down) {
        conn->shut_down = 1;
        (void)SSL_shutdown(conn->ssl);
        ERR_clear_error();
    }
    return QDX_TLS_OK;
}

/* Frees the session and its context. The socket stays open, in its original blocking mode. */
int qdx_tls_close(uint64_t handle)
{
    qdx_tls_conn *conn = conn_from_handle(handle);

    if (conn == NULL) {
        return QDX_TLS_E_ARG;
    }
    SSL_free(conn->ssl);
    SSL_CTX_free(conn->ctx);
    free(conn);
    return QDX_TLS_OK;
}

/* A connected pair of stream sockets, for tests that need both ends of a TLS session. */
int qdx_tls_socketpair(int32_t *fds, size_t fds_cap)
{
    int raw[2] = { -1, -1 };

    if (fds == NULL || fds_cap < 2) {
        return QDX_TLS_E_ARG;
    }
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, raw) != 0) {
        return QDX_TLS_E_IO;
    }
    fds[0] = (int32_t)raw[0];
    fds[1] = (int32_t)raw[1];
    return QDX_TLS_OK;
}
