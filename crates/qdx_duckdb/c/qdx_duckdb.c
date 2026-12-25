/*
 * qdx_duckdb.c - DuckDB shim for the `qdx.duckdb` Blood package.
 *
 * Every export is a thin wrapper over the DuckDB C API (libduckdb). The shim
 * owns each connection and each prepared statement together with the one
 * result it is running; Blood only ever holds them as opaque u64 handles and
 * releases them with `qdx_duckdb_close` and `qdx_duckdb_finalize`, so nothing
 * is left behind when a driver is closed.
 *
 * The security invariants of the package are enforced HERE, on the engine side,
 * so no caller can skip them. Every connection, whatever the profile, is closed
 * down before it is handed out: `memory_limit = '256MB'`, `threads = 2` and
 * `max_temp_directory_size = '64MB'` go on first, then `enable_external_access =
 * false`, then `disabled_filesystems = 'LocalFileSystem'` on a readonly or an
 * in-memory connection, and only then `lock_configuration = true`. Each one is
 * read back from the engine, or probed, before the connection is used: a
 * connection the engine did not lock down as asked is refused. A readonly call
 * runs inside a transaction the engine itself holds read-only. Every call has a
 * deadline, watched by a thread of its own that interrupts the connection the
 * moment it passes (`duckdb_interrupt`).
 *
 * Cells are read straight out of the engine's vectors, so the size of a value
 * is known before any of it is copied: the caller charges its byte budget
 * against that size before it asks for the bytes. A composite value (a list, a
 * struct, a map, an array or a union) is measured by one walk that builds
 * nothing from it and recurses no deeper than a fixed stack of frames, and is
 * only ever spelled as JSON text into a buffer the caller bounds.
 *
 * Functions return QDX_DUCKDB_OK (0) on success and a negative QDX_DUCKDB_E_*
 * code on failure, writing a NUL-terminated description into the `err` buffer
 * when there is one. `qdx_duckdb_fetch_chunk` returns the rows of the next
 * chunk, 0 once the result is exhausted, and negative on failure. Slices arrive
 * as a pointer and a length, and are never NUL-terminated.
 *
 * Blood declares these in `extern service qdx.duckdb.Engine` (src/ffi.blood).
 */

#define _DARWIN_C_SOURCE 1
#define _POSIX_C_SOURCE 200809L

#include <duckdb.h>

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if !defined(__SIZEOF_INT128__)
#error "qdx_duckdb.c needs a 128-bit integer type to spell DECIMAL and HUGEINT cells"
#endif

typedef __int128 qdx_i128;
typedef unsigned __int128 qdx_u128;

enum {
    QDX_DUCKDB_OK = 0,
    QDX_DUCKDB_E_ARG = -1,
    QDX_DUCKDB_E_TIMEOUT = -2,
    QDX_DUCKDB_E_DUCK = -3,
    QDX_DUCKDB_E_REFUSED = -4,
    QDX_DUCKDB_E_CLOSED = -5
};

/* How a cell is handed over, mirroring the `CELL_*` constants of `conn.blood`. */
enum {
    QDX_DUCKDB_CELL_NULL = 0,
    QDX_DUCKDB_CELL_BOOL = 1,
    QDX_DUCKDB_CELL_INT = 2,
    QDX_DUCKDB_CELL_FLOAT = 3,
    QDX_DUCKDB_CELL_DECIMAL = 4,
    QDX_DUCKDB_CELL_TEXT = 5,
    QDX_DUCKDB_CELL_TIMESTAMP = 6,
    QDX_DUCKDB_CELL_UUID = 7,
    QDX_DUCKDB_CELL_BYTES = 8,
    QDX_DUCKDB_CELL_JSON = 9,
    QDX_DUCKDB_CELL_COMPOSITE = 10
};

/* The limits, mirroring the constants of `conn.blood`. */
#define QDX_DUCKDB_MAX_CELL_BYTES UINT64_C(1048576)
#define QDX_DUCKDB_MAX_JSON_DEPTH 128
/* What one node of the JSON tree a cell is kept as takes in memory, by estimate. */
#define QDX_DUCKDB_JSON_NODE_BYTES UINT64_C(64)
#define QDX_DUCKDB_JSON_ALLOC_BYTES UINT64_C(32)
#define QDX_DUCKDB_JSON_ENTRY_BYTES UINT64_C(64)
#define QDX_DUCKDB_MAX_COMPOSITE_ELEMENTS (QDX_DUCKDB_MAX_CELL_BYTES / QDX_DUCKDB_JSON_NODE_BYTES)
/* Open containers one walk keeps room for: as deep as JSON is kept, and a few spare. */
#define QDX_DUCKDB_WALK_STACK (QDX_DUCKDB_MAX_JSON_DEPTH + 8)
#define QDX_DUCKDB_MAX_PATH 4096
#define QDX_DUCKDB_MAX_SETTING_NAME 64
#define QDX_DUCKDB_MAX_TEXT 256
#define QDX_DUCKDB_MEMORY_LIMIT_BYTES UINT64_C(268435456)
#define QDX_DUCKDB_TEMP_LIMIT_BYTES UINT64_C(67108864)
#define QDX_DUCKDB_THREADS 2
#define QDX_DUCKDB_MAGIC UINT64_C(0x7164786475636b64)
#define QDX_DUCKDB_STMT_MAGIC UINT64_C(0x7164786473746d74)

struct qdx_duckdb_conn {
    uint64_t magic;
    duckdb_database db;
    duckdb_connection conn;
    /* The profile may never change the database: a file is opened read-only and
     * every call is held to read-only, whatever mode it asks for. */
    int opened_read_only;
    int in_memory;
    int in_call;
    int timed_out;
    /* The guards as they were last read back from the engine (`qdx_duckdb_guards`). */
    int external_access_refused;
    int local_filesystem_disabled;
    int configuration_locked;
    char access_mode[32];
    /* The deadline of the running call, and the thread that watches it. */
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int armed;
    int stop;
    uint64_t deadline_ns;
    pthread_t watcher;
    int watcher_started;
};

struct qdx_duckdb_col {
    char *name;
    char *type_name;
    int kind;
    duckdb_type type;
    /* Owned for as long as the result lives: an ENUM label is spelled through it. */
    duckdb_logical_type ltype;
    /* The column's vector in the chunk being read: a flat copy of the engine's own. */
    duckdb_vector vec;
    int flat;
    void *data;
    uint64_t *validity;
};

struct qdx_duckdb_composite_size {
    /* Kept as a JSON tree: nothing of it past what a cell may hold. */
    int fits;
    uint64_t text_bytes;
    uint64_t tree_bytes;
    uint64_t elements;
    uint32_t depth;
};

struct qdx_duckdb_stmt {
    uint64_t magic;
    struct qdx_duckdb_conn *c;
    duckdb_prepared_statement ps;
    /* The one result the statement is running, and the chunk being read from it. */
    duckdb_result res;
    int has_res;
    duckdb_data_chunk chunk;
    idx_t chunk_rows;
    /* The selection that copies a chunk's columns whole, made the first time a chunk needs it. */
    duckdb_selection_vector sel;
    idx_t sel_cap;
    int done;
    int returns_rows;
    int64_t rows_changed;
    int statement_type;
    idx_t ncols;
    struct qdx_duckdb_col *cols;
    /* What the last measure of a composite cell found, for the cell about to be copied. */
    int cache_valid;
    idx_t cache_col;
    idx_t cache_row;
    struct qdx_duckdb_composite_size cache;
    /* Scratch a map key that is not a string is spelled into, made the first time one needs it. */
    uint8_t *scratch;
};

/* ---------------------------------------------------------------------- */
/* Small helpers                                                           */
/* ---------------------------------------------------------------------- */

static uint64_t now_ns(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static void set_err(uint8_t *err, size_t cap, const char *fmt, ...)
{
    va_list ap;

    if (err == NULL || cap == 0) {
        return;
    }
    va_start(ap, fmt);
    (void)vsnprintf((char *)err, cap, fmt, ap);
    va_end(ap);
    err[cap - 1] = '\0';
}

static void clear_err(uint8_t *err, size_t cap)
{
    if (err != NULL && cap > 0) {
        err[0] = '\0';
    }
}

static void copy_out(uint8_t *out, size_t out_cap, const void *src, size_t len)
{
    if (out != NULL && out_cap != 0) {
        memcpy(out, src, len < out_cap ? len : out_cap);
    }
}

static struct qdx_duckdb_conn *conn_of(uint64_t handle)
{
    struct qdx_duckdb_conn *c = (struct qdx_duckdb_conn *)(uintptr_t)handle;

    if (c == NULL || c->magic != QDX_DUCKDB_MAGIC || c->conn == NULL) {
        return NULL;
    }
    return c;
}

static struct qdx_duckdb_stmt *stmt_of(uint64_t handle)
{
    struct qdx_duckdb_stmt *s = (struct qdx_duckdb_stmt *)(uintptr_t)handle;

    if (s == NULL || s->magic != QDX_DUCKDB_STMT_MAGIC) {
        return NULL;
    }
    return s;
}

static int closed_err(uint8_t *err, size_t cap)
{
    set_err(err, cap, "the DuckDB connection is closed");
    return QDX_DUCKDB_E_CLOSED;
}

static int timeout_err(uint8_t *err, size_t cap)
{
    set_err(err, cap, "the statement did not finish before its deadline");
    return QDX_DUCKDB_E_TIMEOUT;
}

/* True once the clock has reached the deadline of the running call. */
static int deadline_passed(struct qdx_duckdb_conn *c)
{
    return c->in_call && now_ns() >= c->deadline_ns;
}

/* A connection that is fit for a call: open, with a call running on it, and before its deadline. */
static int check_call(struct qdx_duckdb_conn *c, uint8_t *err, size_t cap)
{
    if (c == NULL) {
        return closed_err(err, cap);
    }
    if (!c->in_call) {
        set_err(err, cap, "no call is running on the DuckDB connection");
        return QDX_DUCKDB_E_ARG;
    }
    if (deadline_passed(c)) {
        c->timed_out = 1;
        return timeout_err(err, cap);
    }
    return QDX_DUCKDB_OK;
}

/*
 * The status for an engine failure. A call the watcher interrupted at its
 * deadline, or one that failed past its deadline, is the timeout it was;
 * anything else is DuckDB's own failure.
 */
static int duck_status(struct qdx_duckdb_conn *c)
{
    if (c->timed_out || deadline_passed(c)) {
        c->timed_out = 1;
        return QDX_DUCKDB_E_TIMEOUT;
    }
    return QDX_DUCKDB_E_DUCK;
}

/* ---------------------------------------------------------------------- */
/* Watchdog                                                                */
/* ---------------------------------------------------------------------- */

/*
 * The wall-clock time that is `remaining_ns` from now, which is what a condition
 * variable waits until. The deadline itself is kept on the monotonic clock and
 * only the remaining time is ever handed to a wait, so a wall clock that jumps
 * cannot stretch a call: the watcher looks at the monotonic clock again when it
 * wakes.
 */
static struct timespec wall_time_after(uint64_t remaining_ns)
{
    struct timespec ts;

    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += (time_t)(remaining_ns / UINT64_C(1000000000));
    ts.tv_nsec += (long)(remaining_ns % UINT64_C(1000000000));
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    return ts;
}

/*
 * Watches the connection for the deadline of whichever call is running. An
 * interrupt is only ever delivered while `armed` is set, and `armed` is cleared
 * under the same mutex by the call when it ends, so an interrupt can only ever
 * reach the call it was armed for, never the next one.
 */
static void *watcher_main(void *ctx)
{
    struct qdx_duckdb_conn *c = (struct qdx_duckdb_conn *)ctx;

    pthread_mutex_lock(&c->mu);
    while (!c->stop) {
        while (!c->stop && !c->armed) {
            pthread_cond_wait(&c->cv, &c->mu);
        }
        if (c->stop) {
            break;
        }
        if (c->armed && now_ns() < c->deadline_ns) {
            struct timespec ts = wall_time_after(c->deadline_ns - now_ns());

            pthread_cond_timedwait(&c->cv, &c->mu, &ts);
            continue;
        }
        if (!c->armed) {
            continue;
        }
        /* The deadline passed while the call is still armed: interrupt it. */
        c->timed_out = 1;
        c->armed = 0;
        duckdb_interrupt(c->conn);
    }
    pthread_mutex_unlock(&c->mu);
    return NULL;
}

static int start_watcher(struct qdx_duckdb_conn *c)
{
    if (pthread_create(&c->watcher, NULL, watcher_main, c) != 0) {
        return -1;
    }
    c->watcher_started = 1;
    return 0;
}

static void stop_watcher(struct qdx_duckdb_conn *c)
{
    if (!c->watcher_started) {
        return;
    }
    pthread_mutex_lock(&c->mu);
    c->stop = 1;
    c->armed = 0;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
    pthread_join(c->watcher, NULL);
    c->watcher_started = 0;
}

/* ---------------------------------------------------------------------- */
/* Spelling values as text                                                 */
/* ---------------------------------------------------------------------- */

/* Appends formatted text to `out` at `at`, never past `cap`, and returns the stored length. */
static size_t appendf(char *out, size_t cap, size_t at, const char *fmt, ...)
{
    va_list ap;
    int n;

    if (at >= cap) {
        return at;
    }
    va_start(ap, fmt);
    n = vsnprintf(out + at, cap - at, fmt, ap);
    va_end(ap);
    if (n < 0) {
        return at;
    }
    if ((size_t)n >= cap - at) {
        return cap - 1;
    }
    return at + (size_t)n;
}

static size_t spell_u128(qdx_u128 v, char *out, size_t cap)
{
    char digits[48];
    size_t n = 0;
    size_t at = 0;
    size_t i;

    do {
        digits[n++] = (char)('0' + (int)(v % 10));
        v /= 10;
    } while (v != 0);
    for (i = 0; i < n && at < cap; i++) {
        out[at++] = digits[n - 1 - i];
    }
    if (at < cap) {
        out[at] = '\0';
    }
    return at;
}

/* The digits of a HUGEINT, with its sign. */
static size_t spell_hugeint_digits(duckdb_hugeint v, char *out, size_t cap)
{
    qdx_u128 raw = ((qdx_u128)(uint64_t)v.upper << 64) | (qdx_u128)v.lower;
    qdx_u128 magnitude;
    size_t at = 0;

    if (v.upper < 0) {
        magnitude = (qdx_u128)(-(qdx_i128)raw);
        if (cap > 0) {
            out[0] = '-';
        }
        at = 1 + spell_u128(magnitude, out + 1, cap > 0 ? cap - 1 : 0);
    } else {
        magnitude = raw;
        at = spell_u128(magnitude, out, cap);
    }
    return at;
}

/* The digits of a UHUGEINT. */
static size_t spell_uhugeint_digits(duckdb_uhugeint v, char *out, size_t cap)
{
    return spell_u128(((qdx_u128)v.upper << 64) | (qdx_u128)v.lower, out, cap);
}

/* A DECIMAL with its scale digits after the point, as DuckDB spells one. */
static size_t spell_decimal(unsigned scale, duckdb_hugeint v, char *out, size_t cap)
{
    qdx_u128 raw = ((qdx_u128)(uint64_t)v.upper << 64) | (qdx_u128)v.lower;
    qdx_u128 magnitude = v.upper < 0 ? (qdx_u128)(-(qdx_i128)raw) : raw;
    char digits[64];
    size_t n = 0;
    size_t at = 0;
    size_t int_digits;
    size_t frac_digits;
    size_t i;

    do {
        digits[n++] = (char)('0' + (int)(magnitude % 10));
        magnitude /= 10;
    } while (magnitude != 0);
    if (v.upper < 0 && at < cap) {
        out[at++] = '-';
    }
    if (scale == 0) {
        for (i = 0; i < n && at < cap; i++) {
            out[at++] = digits[n - 1 - i];
        }
    } else {
        int_digits = n > scale ? n - scale : 0;
        frac_digits = n > scale ? scale : n;
        if (int_digits == 0 && at < cap) {
            out[at++] = '0';
        }
        for (i = 0; i < int_digits && at < cap; i++) {
            out[at++] = digits[n - 1 - i];
        }
        if (at < cap) {
            out[at++] = '.';
        }
        for (i = 0; i < frac_digits && at < cap; i++) {
            out[at++] = digits[frac_digits - 1 - i];
        }
        for (i = frac_digits; i < scale && at < cap; i++) {
            out[at++] = '0';
        }
    }
    if (at < cap) {
        out[at] = '\0';
    }
    return at;
}

/* The shortest decimal that reads back as exactly `v`, as a JSON encoder spells one. */
static size_t spell_double(double v, char *out, size_t cap)
{
    int prec;

    if (isnan(v)) {
        return (size_t)snprintf(out, cap, "NaN");
    }
    if (isinf(v)) {
        return (size_t)snprintf(out, cap, v > 0 ? "inf" : "-inf");
    }
    for (prec = 15; prec <= 17; prec++) {
        char probe[64];

        snprintf(probe, sizeof(probe), "%.*g", prec, v);
        if (strtod(probe, NULL) == v || prec == 17) {
            return (size_t)snprintf(out, cap, "%s", probe);
        }
    }
    return (size_t)snprintf(out, cap, "%.17g", v);
}

/* `days` since 1970-01-01 as `YYYY-MM-DD`, on the proleptic Gregorian calendar. */
static size_t spell_date(int32_t days, char *out, size_t cap)
{
    int64_t z = (int64_t)days + 719468;
    int64_t era = z >= 0 ? z / 146097 : -((-z + 146096) / 146097);
    int64_t doe = z - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t y = yoe + era * 400;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153;
    int64_t d = doy - (153 * mp + 2) / 5 + 1;
    int64_t m = mp < 10 ? mp + 3 : mp - 9;

    if (m <= 2) {
        y += 1;
    }
    return (size_t)snprintf(out, cap, "%04" PRId64 "-%02" PRId64 "-%02" PRId64, y, m, d);
}

/* `micros` since midnight as `HH:MM:SS`, with a fraction when there is one. */
static size_t spell_time(int64_t micros, char *out, size_t cap)
{
    int64_t seconds = micros / 1000000;
    int64_t fraction = micros % 1000000;
    size_t n;

    n = appendf(out, cap, 0, "%02" PRId64 ":%02" PRId64 ":%02" PRId64, seconds / 3600, (seconds % 3600) / 60, seconds % 60);
    if (fraction != 0) {
        char digits[16];
        size_t len;

        snprintf(digits, sizeof(digits), "%06" PRId64, fraction);
        len = strlen(digits);
        while (len > 0 && digits[len - 1] == '0') {
            len--;
        }
        n = appendf(out, cap, n, ".%.*s", (int)len, digits);
    }
    return n;
}

/* `micros` since 1970-01-01 00:00:00 UTC as a timestamp, with its zone when asked. */
static size_t spell_timestamp(int64_t micros, int with_zone, char *out, size_t cap)
{
    int64_t days = micros / 86400000000;
    int64_t time_of_day = micros % 86400000000;
    char date[32];
    char time[32];
    size_t n;

    spell_date((int32_t)days, date, sizeof(date));
    spell_time(time_of_day, time, sizeof(time));
    n = appendf(out, cap, 0, "%s %s", date, time);
    if (with_zone) {
        n = appendf(out, cap, n, "+00");
    }
    return n;
}

/* An interval the way DuckDB spells one: `1 year 2 months 3 days 00:00:04`. */
static size_t spell_interval(int32_t months, int32_t days, int64_t micros, char *out, size_t cap)
{
    size_t n = 0;
    int64_t years = months / 12;
    int64_t rest = months % 12;
    int any = 0;

    if (years != 0) {
        n = appendf(out, cap, n, "%s%" PRId64 " year%s", any ? " " : "", years, (years == 1 || years == -1) ? "" : "s");
        any = 1;
    }
    if (rest != 0) {
        n = appendf(out, cap, n, "%s%" PRId64 " month%s", any ? " " : "", rest, (rest == 1 || rest == -1) ? "" : "s");
        any = 1;
    }
    if (days != 0) {
        n = appendf(out, cap, n, "%s%" PRId32 " day%s", any ? " " : "", days, (days == 1 || days == -1) ? "" : "s");
        any = 1;
    }
    if (micros != 0 || !any) {
        char time[32];

        spell_time(micros < 0 ? -micros : micros, time, sizeof(time));
        n = appendf(out, cap, n, "%s%s%s", any ? " " : "", micros < 0 ? "-" : "", time);
    }
    return n;
}

/* A UUID as DuckDB spells one: its 128 bits in the canonical 8-4-4-4-12 form. The engine keeps
 * a UUID with its sign bit flipped, so that it sorts as the HUGEINT it is stored in; it is
 * flipped back here. */
static size_t spell_uuid(duckdb_hugeint v, char *out, size_t cap)
{
    uint64_t hi = (uint64_t)v.upper ^ UINT64_C(0x8000000000000000);
    uint64_t lo = v.lower;

    return (size_t)snprintf(out, cap, "%08" PRIx64 "-%04" PRIx64 "-%04" PRIx64 "-%04" PRIx64 "-%012" PRIx64, hi >> 32,
                            (hi >> 16) & 0xffff, hi & 0xffff, lo >> 48, lo & 0xffffffffffffULL);
}

/* How many digits a BIT spells: its bits, less the padding its first byte counts. */
static uint64_t bit_length(const uint8_t *bytes, size_t n)
{
    if (n == 0 || bytes[0] > 7) {
        return 0;
    }
    return (uint64_t)(n - 1) * 8 - (uint64_t)bytes[0];
}

/* The digits of a BIT, at most `cap` of them, into `out`; returns how many were stored. */
static size_t spell_bit(const uint8_t *bytes, size_t n, char *out, size_t cap)
{
    size_t at = 0;
    size_t i;
    int bit;

    if (n == 0 || bytes[0] > 7) {
        return 0;
    }
    for (i = 1; i < n && at < cap; i++) {
        for (bit = 7; bit >= 0 && at < cap; bit--) {
            if (i == 1 && (uint64_t)bit + bytes[0] >= 8) {
                continue;
            }
            out[at++] = (bytes[i] & (1u << bit)) != 0 ? '1' : '0';
        }
    }
    return at;
}

static int valid_utf8(const uint8_t *p, size_t n)
{
    size_t i = 0;

    while (i < n) {
        uint8_t b = p[i];
        size_t extra;
        uint32_t cp;
        uint32_t min;
        size_t k;

        if (b < 0x80) {
            i += 1;
            continue;
        }
        if ((b & 0xe0) == 0xc0) {
            extra = 1;
            cp = b & 0x1f;
            min = 0x80;
        } else if ((b & 0xf0) == 0xe0) {
            extra = 2;
            cp = b & 0x0f;
            min = 0x800;
        } else if ((b & 0xf8) == 0xf0) {
            extra = 3;
            cp = b & 0x07;
            min = 0x10000;
        } else {
            return 0;
        }
        if (n - i - 1 < extra) {
            return 0;
        }
        for (k = 1; k <= extra; k++) {
            if ((p[i + k] & 0xc0) != 0x80) {
                return 0;
            }
            cp = (cp << 6) | (uint32_t)(p[i + k] & 0x3f);
        }
        if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
            return 0;
        }
        i += extra + 1;
    }
    return 1;
}

static int hugeint_fits_i64(duckdb_hugeint v, int64_t *out)
{
    if ((v.upper == 0 && v.lower <= (uint64_t)INT64_MAX) || (v.upper == -1 && v.lower >= (uint64_t)INT64_MAX + 1)) {
        *out = (int64_t)v.lower;
        return 1;
    }
    return 0;
}

static int uhugeint_fits_i64(duckdb_uhugeint v, int64_t *out)
{
    if (v.upper == 0 && v.lower <= (uint64_t)INT64_MAX) {
        *out = (int64_t)v.lower;
        return 1;
    }
    return 0;
}

static int row_valid_vec(duckdb_vector vec, idx_t row)
{
    uint64_t *validity = duckdb_vector_get_validity(vec);

    return validity == NULL || duckdb_validity_row_is_valid(validity, row);
}

static int row_valid_col(const struct qdx_duckdb_col *col, idx_t row)
{
    return col->validity == NULL || duckdb_validity_row_is_valid(col->validity, row);
}

/* The VARCHAR or BLOB in row `row` of `vec`, as the engine stores it. */
static void string_at(duckdb_vector vec, idx_t row, const uint8_t **ptr, size_t *len)
{
    duckdb_string_t *str = &((duckdb_string_t *)duckdb_vector_get_data(vec))[row];

    *ptr = (const uint8_t *)duckdb_string_t_data(str);
    *len = duckdb_string_t_length(*str);
}

/* ---------------------------------------------------------------------- */
/* Sinks and JSON text                                                     */
/* ---------------------------------------------------------------------- */

/* A bounded buffer text is spelled into; `len` counts everything spelled, past the cap too. */
struct qdx_sink {
    uint8_t *buf;
    size_t cap;
    size_t len;
    /* The buffer is full: what followed was let go. */
    int stopped;
};

static void sink_init(struct qdx_sink *s, uint8_t *buf, size_t cap)
{
    s->buf = buf;
    s->cap = cap;
    s->len = 0;
    s->stopped = 0;
}

static void sink_put(struct qdx_sink *s, const void *p, size_t n)
{
    if (n == 0) {
        return;
    }
    if (!s->stopped) {
        if (s->len < s->cap) {
            size_t take = n < s->cap - s->len ? n : s->cap - s->len;

            memcpy(s->buf + s->len, p, take);
        }
        if (s->len + n > s->cap) {
            s->stopped = 1;
        }
    }
    s->len += n;
}

static void sink_puts(struct qdx_sink *s, const char *text)
{
    sink_put(s, text, strlen(text));
}

/* The bytes `text` takes inside a JSON string: `"` and `\` as two, the controls
 * below 0x20 as two or six, and every other byte as itself. */
static uint64_t escaped_len(const void *text, size_t n)
{
    const uint8_t *p = (const uint8_t *)text;
    uint64_t total = 0;
    size_t i;

    for (i = 0; i < n; i++) {
        uint8_t b = p[i];

        if (b == '"' || b == '\\' || b == 0x08 || b == 0x09 || b == 0x0a || b == 0x0c || b == 0x0d) {
            total += 2;
        } else if (b < 0x20) {
            total += 6;
        } else {
            total += 1;
        }
    }
    return total;
}

/* The body of a JSON string: `text` escaped, without its quotes, straight into `s`. */
static void sink_json_body(struct qdx_sink *s, const void *text, size_t n)
{
    static const char hex[] = "0123456789abcdef";
    const uint8_t *p = (const uint8_t *)text;
    size_t i;

    for (i = 0; i < n && !s->stopped; i++) {
        uint8_t b = p[i];
        char six[6];

        switch (b) {
        case '"':
            sink_puts(s, "\\\"");
            break;
        case '\\':
            sink_puts(s, "\\\\");
            break;
        case 0x08:
            sink_puts(s, "\\b");
            break;
        case 0x09:
            sink_puts(s, "\\t");
            break;
        case 0x0a:
            sink_puts(s, "\\n");
            break;
        case 0x0c:
            sink_puts(s, "\\f");
            break;
        case 0x0d:
            sink_puts(s, "\\r");
            break;
        default:
            if (b < 0x20) {
                six[0] = '\\';
                six[1] = 'u';
                six[2] = '0';
                six[3] = '0';
                six[4] = hex[b >> 4];
                six[5] = hex[b & 0x0f];
                sink_put(s, six, 6);
            } else {
                sink_put(s, &b, 1);
            }
            break;
        }
    }
}

/* `text` as a JSON string, quoted and escaped, straight into `s`. */
static void sink_json_string(struct qdx_sink *s, const void *text, size_t n)
{
    sink_puts(s, "\"");
    sink_json_body(s, text, n);
    sink_puts(s, "\"");
}

/* ---------------------------------------------------------------------- */
/* Types                                                                   */
/* ---------------------------------------------------------------------- */

static const char *type_name_of(duckdb_type id)
{
    switch (id) {
    case DUCKDB_TYPE_INVALID:
    case DUCKDB_TYPE_SQLNULL:
    case DUCKDB_TYPE_ANY:
        return "";
    case DUCKDB_TYPE_BOOLEAN:
        return "BOOLEAN";
    case DUCKDB_TYPE_TINYINT:
        return "TINYINT";
    case DUCKDB_TYPE_SMALLINT:
        return "SMALLINT";
    case DUCKDB_TYPE_INTEGER:
        return "INTEGER";
    case DUCKDB_TYPE_BIGINT:
        return "BIGINT";
    case DUCKDB_TYPE_HUGEINT:
        return "HUGEINT";
    case DUCKDB_TYPE_UHUGEINT:
        return "UHUGEINT";
    case DUCKDB_TYPE_UTINYINT:
        return "UTINYINT";
    case DUCKDB_TYPE_USMALLINT:
        return "USMALLINT";
    case DUCKDB_TYPE_UINTEGER:
        return "UINTEGER";
    case DUCKDB_TYPE_UBIGINT:
        return "UBIGINT";
    case DUCKDB_TYPE_FLOAT:
        return "FLOAT";
    case DUCKDB_TYPE_DOUBLE:
        return "DOUBLE";
    case DUCKDB_TYPE_DECIMAL:
        return "DECIMAL";
    case DUCKDB_TYPE_VARCHAR:
        return "VARCHAR";
    case DUCKDB_TYPE_BLOB:
        return "BLOB";
    case DUCKDB_TYPE_GEOMETRY:
        return "GEOMETRY";
    case DUCKDB_TYPE_BIGNUM:
        return "BIGNUM";
    case DUCKDB_TYPE_DATE:
        return "DATE";
    case DUCKDB_TYPE_TIME:
        return "TIME";
    case DUCKDB_TYPE_TIME_NS:
        return "TIME_NS";
    case DUCKDB_TYPE_TIME_TZ:
        return "TIME WITH TIME ZONE";
    case DUCKDB_TYPE_TIMESTAMP:
        return "TIMESTAMP";
    case DUCKDB_TYPE_TIMESTAMP_S:
        return "TIMESTAMP_S";
    case DUCKDB_TYPE_TIMESTAMP_MS:
        return "TIMESTAMP_MS";
    case DUCKDB_TYPE_TIMESTAMP_NS:
        return "TIMESTAMP_NS";
    case DUCKDB_TYPE_TIMESTAMP_TZ:
        return "TIMESTAMP WITH TIME ZONE";
    case DUCKDB_TYPE_TIMESTAMP_TZ_NS:
        return "TIMESTAMP WITH TIME ZONE";
    case DUCKDB_TYPE_INTERVAL:
        return "INTERVAL";
    case DUCKDB_TYPE_ENUM:
        return "ENUM";
    case DUCKDB_TYPE_UUID:
        return "UUID";
    case DUCKDB_TYPE_BIT:
        return "BIT";
    case DUCKDB_TYPE_LIST:
        return "LIST";
    case DUCKDB_TYPE_STRUCT:
        return "STRUCT";
    case DUCKDB_TYPE_MAP:
        return "MAP";
    case DUCKDB_TYPE_ARRAY:
        return "ARRAY";
    case DUCKDB_TYPE_UNION:
        return "UNION";
    case DUCKDB_TYPE_INTEGER_LITERAL:
        return "INTEGER";
    case DUCKDB_TYPE_STRING_LITERAL:
        return "VARCHAR";
    case DUCKDB_TYPE_VARIANT:
        return "VARIANT";
    default:
        return "UNKNOWN";
    }
}

/* How the cells of a column of type `id` (with the alias `alias`) are handed over. */
static int kind_of(duckdb_type id, const char *alias)
{
    if (alias != NULL && alias[0] != '\0' && strcasecmp(alias, "JSON") == 0) {
        return QDX_DUCKDB_CELL_JSON;
    }
    switch (id) {
    case DUCKDB_TYPE_INVALID:
    case DUCKDB_TYPE_SQLNULL:
    case DUCKDB_TYPE_ANY:
        return QDX_DUCKDB_CELL_NULL;
    case DUCKDB_TYPE_BOOLEAN:
        return QDX_DUCKDB_CELL_BOOL;
    case DUCKDB_TYPE_TINYINT:
    case DUCKDB_TYPE_SMALLINT:
    case DUCKDB_TYPE_INTEGER:
    case DUCKDB_TYPE_BIGINT:
    case DUCKDB_TYPE_UTINYINT:
    case DUCKDB_TYPE_USMALLINT:
    case DUCKDB_TYPE_UINTEGER:
    case DUCKDB_TYPE_UBIGINT:
    case DUCKDB_TYPE_HUGEINT:
    case DUCKDB_TYPE_UHUGEINT:
    case DUCKDB_TYPE_INTEGER_LITERAL:
        return QDX_DUCKDB_CELL_INT;
    case DUCKDB_TYPE_FLOAT:
    case DUCKDB_TYPE_DOUBLE:
        return QDX_DUCKDB_CELL_FLOAT;
    case DUCKDB_TYPE_DECIMAL:
        return QDX_DUCKDB_CELL_DECIMAL;
    case DUCKDB_TYPE_VARCHAR:
    case DUCKDB_TYPE_STRING_LITERAL:
        return QDX_DUCKDB_CELL_TEXT;
    case DUCKDB_TYPE_BLOB:
    case DUCKDB_TYPE_GEOMETRY:
    case DUCKDB_TYPE_BIGNUM:
        return QDX_DUCKDB_CELL_BYTES;
    case DUCKDB_TYPE_DATE:
    case DUCKDB_TYPE_TIME:
    case DUCKDB_TYPE_TIME_NS:
    case DUCKDB_TYPE_TIME_TZ:
    case DUCKDB_TYPE_INTERVAL:
    case DUCKDB_TYPE_ENUM:
    case DUCKDB_TYPE_BIT:
        return QDX_DUCKDB_CELL_TEXT;
    case DUCKDB_TYPE_TIMESTAMP:
    case DUCKDB_TYPE_TIMESTAMP_S:
    case DUCKDB_TYPE_TIMESTAMP_MS:
    case DUCKDB_TYPE_TIMESTAMP_NS:
    case DUCKDB_TYPE_TIMESTAMP_TZ:
    case DUCKDB_TYPE_TIMESTAMP_TZ_NS:
        return QDX_DUCKDB_CELL_TIMESTAMP;
    case DUCKDB_TYPE_UUID:
        return QDX_DUCKDB_CELL_UUID;
    case DUCKDB_TYPE_LIST:
    case DUCKDB_TYPE_STRUCT:
    case DUCKDB_TYPE_MAP:
    case DUCKDB_TYPE_ARRAY:
    case DUCKDB_TYPE_UNION:
        return QDX_DUCKDB_CELL_COMPOSITE;
    default:
        return QDX_DUCKDB_CELL_TEXT;
    }
}

static char *dup_cstr(const char *s)
{
    size_t n = s != NULL ? strlen(s) : 0;
    char *out = (char *)malloc(n + 1);

    if (out == NULL) {
        return NULL;
    }
    if (n > 0) {
        memcpy(out, s, n);
    }
    out[n] = '\0';
    return out;
}

/* ---------------------------------------------------------------------- */
/* Settings and guards                                                     */
/* ---------------------------------------------------------------------- */

/* Runs a batch of the driver's own control statements, which answer no rows. */
static int run_simple(struct qdx_duckdb_conn *c, const char *sql, uint8_t *err, size_t err_cap)
{
    duckdb_result res;
    duckdb_state state;
    int rc = QDX_DUCKDB_OK;

    memset(&res, 0, sizeof(res));
    clear_err(err, err_cap);
    state = duckdb_query(c->conn, sql, &res);
    if (state == DuckDBError) {
        const char *msg = duckdb_result_error(&res);

        if (duckdb_result_error_type(&res) == DUCKDB_ERROR_INTERRUPT) {
            c->timed_out = 1;
        }
        rc = duck_status(c);
        set_err(err, err_cap, "%s", msg != NULL ? msg : "DuckDB reported no error message");
    }
    duckdb_destroy_result(&res);
    return rc;
}

/* Ends a transaction left open on the connection, best effort; -1 when that failed for another reason. */
static int rollback_if_open(struct qdx_duckdb_conn *c, uint8_t *err, size_t err_cap)
{
    duckdb_result res;
    duckdb_state state;

    memset(&res, 0, sizeof(res));
    state = duckdb_query(c->conn, "ROLLBACK", &res);
    if (state == DuckDBError) {
        const char *msg = duckdb_result_error(&res);

        if (msg == NULL || strstr(msg, "no transaction is active") == NULL) {
            set_err(err, err_cap, "DuckDB could not roll back the transaction an earlier call left open: %s",
                    msg != NULL ? msg : "unknown error");
            duckdb_destroy_result(&res);
            return -1;
        }
    }
    duckdb_destroy_result(&res);
    return 0;
}

/*
 * The value of the setting `name` as the engine holds it, read through
 * `current_setting`. The name is spelled into the statement, so it must be a
 * plain identifier: nothing a caller wrote ever reaches here.
 */
static int read_setting(struct qdx_duckdb_conn *c, const char *name, char *out, size_t out_cap, uint8_t *err,
                        size_t err_cap)
{
    char sql[128];
    duckdb_prepared_statement ps = NULL;
    duckdb_result res;
    duckdb_data_chunk chunk = NULL;
    int rc = QDX_DUCKDB_E_DUCK;

    memset(&res, 0, sizeof(res));
    if (out == NULL || out_cap == 0) {
        return QDX_DUCKDB_E_ARG;
    }
    out[0] = '\0';
    snprintf(sql, sizeof(sql), "SELECT CAST(current_setting('%s') AS VARCHAR)", name);
    if (duckdb_prepare(c->conn, sql, &ps) == DuckDBError) {
        const char *msg = duckdb_prepare_error(ps);

        set_err(err, err_cap, "DuckDB could not read the setting '%s': %s", name, msg != NULL ? msg : "unknown error");
        duckdb_destroy_prepare(&ps);
        return QDX_DUCKDB_E_DUCK;
    }
    if (duckdb_execute_prepared(ps, &res) == DuckDBError) {
        const char *msg = duckdb_result_error(&res);

        if (duckdb_result_error_type(&res) == DUCKDB_ERROR_INTERRUPT) {
            c->timed_out = 1;
        }
        rc = duck_status(c);
        set_err(err, err_cap, "DuckDB could not read the setting '%s': %s", name, msg != NULL ? msg : "unknown error");
        duckdb_destroy_result(&res);
        duckdb_destroy_prepare(&ps);
        return rc;
    }
    chunk = duckdb_fetch_chunk(res);
    if (chunk == NULL || duckdb_data_chunk_get_size(chunk) == 0) {
        set_err(err, err_cap, "DuckDB reported no value for the setting '%s'", name);
        if (chunk != NULL) {
            duckdb_destroy_data_chunk(&chunk);
        }
        duckdb_destroy_result(&res);
        duckdb_destroy_prepare(&ps);
        return QDX_DUCKDB_E_DUCK;
    }
    {
        duckdb_vector vec = duckdb_data_chunk_get_vector(chunk, 0);
        const uint8_t *text;
        size_t len;

        string_at(vec, 0, &text, &len);
        if (len > out_cap - 1) {
            len = out_cap - 1;
        }
        memcpy(out, text, len);
        out[len] = '\0';
    }
    duckdb_destroy_data_chunk(&chunk);
    duckdb_destroy_result(&res);
    duckdb_destroy_prepare(&ps);
    return QDX_DUCKDB_OK;
}

/* A boolean setting as the engine spells it: 1, 0, or -1 when it is neither. */
static int parse_bool_setting(const char *text)
{
    if (strcasecmp(text, "true") == 0 || strcmp(text, "1") == 0 || strcasecmp(text, "on") == 0 ||
        strcasecmp(text, "yes") == 0) {
        return 1;
    }
    if (strcasecmp(text, "false") == 0 || strcmp(text, "0") == 0 || strcasecmp(text, "off") == 0 ||
        strcasecmp(text, "no") == 0) {
        return 0;
    }
    return -1;
}

/* A size as the engine spells it (`256.0MiB`, `64MiB`, `1GB`): its bytes, or UINT64_MAX when unreadable. */
static uint64_t parse_byte_size(const char *text)
{
    char *end = NULL;
    double number = strtod(text, &end);
    double unit;
    double bytes;

    if (end == text) {
        return UINT64_MAX;
    }
    while (*end == ' ') {
        end++;
    }
    if (end[0] == '\0' || strcasecmp(end, "B") == 0) {
        unit = 1.0;
    } else if (strcasecmp(end, "KB") == 0) {
        unit = 1e3;
    } else if (strcasecmp(end, "MB") == 0) {
        unit = 1e6;
    } else if (strcasecmp(end, "GB") == 0) {
        unit = 1e9;
    } else if (strcasecmp(end, "TB") == 0) {
        unit = 1e12;
    } else if (strcasecmp(end, "KiB") == 0) {
        unit = 1024.0;
    } else if (strcasecmp(end, "MiB") == 0) {
        unit = 1048576.0;
    } else if (strcasecmp(end, "GiB") == 0) {
        unit = 1073741824.0;
    } else if (strcasecmp(end, "TiB") == 0) {
        unit = 1099511627776.0;
    } else {
        return UINT64_MAX;
    }
    bytes = number * unit;
    if (!(bytes >= 0.0) || bytes > 1.0e18) {
        return UINT64_MAX;
    }
    return (uint64_t)bytes;
}

/*
 * Whether the engine refuses the local file system. DuckDB does not read the
 * setting back, so it is asked for a file that does not exist: with the file
 * system disabled it refuses before it looks.
 */
static int local_filesystem_disabled(struct qdx_duckdb_conn *c)
{
    duckdb_result res;
    duckdb_state state;
    int disabled = 0;

    memset(&res, 0, sizeof(res));
    state = duckdb_query(c->conn, "SELECT * FROM glob('__qdx__')", &res);
    if (state == DuckDBError) {
        const char *msg = duckdb_result_error(&res);

        if (msg != NULL && strstr(msg, "has been disabled by configuration") != NULL) {
            disabled = 1;
        }
    }
    duckdb_destroy_result(&res);
    return disabled;
}

/* Reads the guards back from the engine and keeps them on the connection. */
static int read_guards(struct qdx_duckdb_conn *c, uint8_t *err, size_t err_cap)
{
    char value[64];
    int rc;

    rc = read_setting(c, "access_mode", value, sizeof(value), err, err_cap);
    if (rc != QDX_DUCKDB_OK) {
        return rc;
    }
    snprintf(c->access_mode, sizeof(c->access_mode), "%s", value);
    rc = read_setting(c, "enable_external_access", value, sizeof(value), err, err_cap);
    if (rc != QDX_DUCKDB_OK) {
        return rc;
    }
    c->external_access_refused = parse_bool_setting(value) == 0;
    rc = read_setting(c, "lock_configuration", value, sizeof(value), err, err_cap);
    if (rc != QDX_DUCKDB_OK) {
        return rc;
    }
    c->configuration_locked = parse_bool_setting(value) == 1;
    c->local_filesystem_disabled = local_filesystem_disabled(c);
    return QDX_DUCKDB_OK;
}

/* ---------------------------------------------------------------------- */
/* Connection                                                              */
/* ---------------------------------------------------------------------- */

static void discard(struct qdx_duckdb_conn *c)
{
    stop_watcher(c);
    if (c->conn != NULL) {
        duckdb_disconnect(&c->conn);
    }
    if (c->db != NULL) {
        duckdb_close(&c->db);
    }
    pthread_cond_destroy(&c->cv);
    pthread_mutex_destroy(&c->mu);
    c->magic = 0;
    free(c);
}

/*
 * Opens the database file `path`, or a private in-memory database when `path`
 * is `:memory:`: read-only when `read_only` is set (a file is then opened with
 * the engine's own read-only access mode), and read-write (creating the file
 * if it does not exist) otherwise.
 *
 * The connection is handed out only once it is closed down and the engine has
 * confirmed every guard: `memory_limit`, `threads` and `max_temp_directory_size`
 * first, then no external access, the local file system disabled on a readonly
 * or in-memory connection, and the configuration locked last of all, so none of
 * it can be undone, not by a `SET`, a `RESET` or a `PRAGMA`. Writes the handle
 * to `handle`, or `0` with the reason in `err`.
 */
int qdx_duckdb_open(const uint8_t *path, size_t path_len, int read_only, uint64_t *handle, uint8_t *err,
                    size_t err_cap)
{
    struct qdx_duckdb_conn *c;
    char name[QDX_DUCKDB_MAX_PATH + 1];
    duckdb_config config = NULL;
    char *open_error = NULL;
    duckdb_state state;
    static const char *steps[] = {
        "SET memory_limit = '256MB'",
        "SET threads = 2",
        "SET max_temp_directory_size = '64MB'",
        "SET enable_external_access = false",
    };
    uint8_t why[QDX_DUCKDB_MAX_TEXT];
    char value[64];
    int rc;
    size_t i;

    if (handle != NULL) {
        *handle = 0;
    }
    clear_err(err, err_cap);
    if (path == NULL || path_len == 0 || path_len > QDX_DUCKDB_MAX_PATH || memchr(path, 0, path_len) != NULL ||
        handle == NULL) {
        set_err(err, err_cap, "the DuckDB database path is empty, too long, or holds a NUL byte");
        return QDX_DUCKDB_E_ARG;
    }
    memcpy(name, path, path_len);
    name[path_len] = '\0';
    c = (struct qdx_duckdb_conn *)calloc(1, sizeof(*c));
    if (c == NULL) {
        set_err(err, err_cap, "out of memory");
        return QDX_DUCKDB_E_DUCK;
    }
    c->magic = QDX_DUCKDB_MAGIC;
    c->opened_read_only = read_only != 0;
    c->in_memory = path_len == 8 && strcasecmp(name, ":memory:") == 0;
    if (pthread_mutex_init(&c->mu, NULL) != 0 || pthread_cond_init(&c->cv, NULL) != 0) {
        free(c);
        set_err(err, err_cap, "the connection's watchdog could not be started");
        return QDX_DUCKDB_E_DUCK;
    }
    if (!c->in_memory && c->opened_read_only) {
        if (duckdb_create_config(&config) == DuckDBError) {
            set_err(err, err_cap, "DuckDB could not create its configuration");
            discard(c);
            return QDX_DUCKDB_E_DUCK;
        }
        if (duckdb_set_config(config, "access_mode", "READ_ONLY") == DuckDBError) {
            duckdb_destroy_config(&config);
            set_err(err, err_cap, "DuckDB could not configure the database to open read-only");
            discard(c);
            return QDX_DUCKDB_E_DUCK;
        }
    }
    state = duckdb_open_ext(name, &c->db, config, &open_error);
    duckdb_destroy_config(&config);
    if (state == DuckDBError) {
        set_err(err, err_cap, "DuckDB could not open the database: %s", open_error != NULL ? open_error : "unknown error");
        if (open_error != NULL) {
            duckdb_free(open_error);
        }
        discard(c);
        return QDX_DUCKDB_E_DUCK;
    }
    state = duckdb_connect(c->db, &c->conn);
    if (state == DuckDBError) {
        set_err(err, err_cap, "DuckDB could not connect to the database");
        discard(c);
        return QDX_DUCKDB_E_DUCK;
    }

    /* The lockdown, in this order and before the configuration is locked. */
    for (i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
        rc = run_simple(c, steps[i], why, sizeof(why));
        if (rc != QDX_DUCKDB_OK) {
            set_err(err, err_cap, "DuckDB could not lock down the connection: it refused `%s`: %s", steps[i],
                    (const char *)why);
            discard(c);
            return QDX_DUCKDB_E_DUCK;
        }
    }
    if (c->opened_read_only || c->in_memory) {
        rc = run_simple(c, "SET disabled_filesystems = 'LocalFileSystem'", why, sizeof(why));
        if (rc != QDX_DUCKDB_OK) {
            set_err(err, err_cap,
                    "DuckDB could not lock down the connection: it refused `SET disabled_filesystems = 'LocalFileSystem'`: %s",
                    (const char *)why);
            discard(c);
            return QDX_DUCKDB_E_DUCK;
        }
    }
    rc = run_simple(c, "SET lock_configuration = true", why, sizeof(why));
    if (rc != QDX_DUCKDB_OK) {
        set_err(err, err_cap,
                "DuckDB could not lock down the connection: it refused `SET lock_configuration = true`: %s",
                (const char *)why);
        discard(c);
        return QDX_DUCKDB_E_DUCK;
    }

    /* The engine proves every one of them. */
    rc = read_setting(c, "threads", value, sizeof(value), err, err_cap);
    if (rc != QDX_DUCKDB_OK) {
        discard(c);
        return rc;
    }
    {
        char *end = NULL;
        long threads = strtol(value, &end, 10);

        if (end == NULL || end == value || *end != '\0' || threads < 1 || threads > QDX_DUCKDB_THREADS) {
            set_err(err, err_cap,
                    "DuckDB did not take its thread limit (it reports '%s'); refusing to use the connection", value);
            discard(c);
            return QDX_DUCKDB_E_DUCK;
        }
    }
    rc = read_setting(c, "memory_limit", value, sizeof(value), err, err_cap);
    if (rc != QDX_DUCKDB_OK) {
        discard(c);
        return rc;
    }
    {
        uint64_t bytes = parse_byte_size(value);

        if (bytes > QDX_DUCKDB_MEMORY_LIMIT_BYTES || bytes < QDX_DUCKDB_MEMORY_LIMIT_BYTES / 2) {
            set_err(err, err_cap,
                    "DuckDB did not take its memory limit (it reports '%s'); refusing to use the connection", value);
            discard(c);
            return QDX_DUCKDB_E_DUCK;
        }
    }
    rc = read_setting(c, "max_temp_directory_size", value, sizeof(value), err, err_cap);
    if (rc != QDX_DUCKDB_OK) {
        discard(c);
        return rc;
    }
    {
        uint64_t bytes = parse_byte_size(value);

        if (bytes > QDX_DUCKDB_TEMP_LIMIT_BYTES || bytes < QDX_DUCKDB_TEMP_LIMIT_BYTES / 2) {
            set_err(err, err_cap,
                    "DuckDB did not take its temporary-directory limit (it reports '%s'); refusing to use the connection",
                    value);
            discard(c);
            return QDX_DUCKDB_E_DUCK;
        }
    }
    rc = read_setting(c, "enable_external_access", value, sizeof(value), err, err_cap);
    if (rc != QDX_DUCKDB_OK) {
        discard(c);
        return rc;
    }
    if (parse_bool_setting(value) != 0) {
        set_err(err, err_cap, "DuckDB did not refuse external access (it reports '%s'); refusing to use the connection",
                value);
        discard(c);
        return QDX_DUCKDB_E_DUCK;
    }
    rc = read_setting(c, "lock_configuration", value, sizeof(value), err, err_cap);
    if (rc != QDX_DUCKDB_OK) {
        discard(c);
        return rc;
    }
    if (parse_bool_setting(value) != 1) {
        set_err(err, err_cap, "DuckDB did not lock its configuration (it reports '%s'); refusing to use the connection",
                value);
        discard(c);
        return QDX_DUCKDB_E_DUCK;
    }
    if ((c->opened_read_only || c->in_memory) && !local_filesystem_disabled(c)) {
        set_err(err, err_cap, "DuckDB did not disable its local file system; refusing to use the connection");
        discard(c);
        return QDX_DUCKDB_E_DUCK;
    }
    if (!c->in_memory && c->opened_read_only) {
        rc = read_setting(c, "access_mode", value, sizeof(value), err, err_cap);
        if (rc != QDX_DUCKDB_OK) {
            discard(c);
            return rc;
        }
        if (strcasecmp(value, "read_only") != 0) {
            set_err(err, err_cap,
                    "DuckDB did not open the database read-only (it reports '%s'); refusing to use the connection", value);
            discard(c);
            return QDX_DUCKDB_E_DUCK;
        }
    }
    rc = read_guards(c, err, err_cap);
    if (rc != QDX_DUCKDB_OK) {
        discard(c);
        return rc;
    }
    if (start_watcher(c) != 0) {
        set_err(err, err_cap, "the connection's watchdog could not be started");
        discard(c);
        return QDX_DUCKDB_E_DUCK;
    }
    *handle = (uint64_t)(uintptr_t)c;
    return QDX_DUCKDB_OK;
}

/* Releases the connection. The one release a connection has. */
int qdx_duckdb_close(uint64_t handle)
{
    struct qdx_duckdb_conn *c = conn_of(handle);

    if (c == NULL) {
        return QDX_DUCKDB_E_ARG;
    }
    discard(c);
    return QDX_DUCKDB_OK;
}

/*
 * Gets the connection ready for a call: nothing running for longer than
 * `timeout_ms`, and a readonly call inside a transaction the engine itself
 * holds read-only. A connection opened read-only is never put back: it stays
 * read-only whatever mode is asked for. A transaction an earlier call failed to
 * end is rolled back first. Fails closed (QDX_DUCKDB_E_REFUSED) when DuckDB
 * does not open the read-only transaction.
 */
int qdx_duckdb_begin_call(uint64_t handle, int read_only, uint64_t timeout_ms, uint8_t *err, size_t err_cap)
{
    struct qdx_duckdb_conn *c = conn_of(handle);
    int held_read_only;
    uint8_t why[QDX_DUCKDB_MAX_TEXT];

    clear_err(err, err_cap);
    if (c == NULL) {
        return closed_err(err, err_cap);
    }
    if (c->in_call) {
        set_err(err, err_cap, "a call is already running on the DuckDB connection");
        return QDX_DUCKDB_E_ARG;
    }
    if (rollback_if_open(c, err, err_cap) < 0) {
        return QDX_DUCKDB_E_DUCK;
    }
    held_read_only = c->opened_read_only || read_only != 0;
    clear_err(why, sizeof(why));
    if (held_read_only) {
        if (run_simple(c, "BEGIN TRANSACTION READ ONLY", why, sizeof(why)) != QDX_DUCKDB_OK) {
            set_err(err, err_cap, "DuckDB did not open a read-only transaction for the call; refusing to run it: %s",
                    (const char *)why);
            return QDX_DUCKDB_E_REFUSED;
        }
    }
    pthread_mutex_lock(&c->mu);
    c->timed_out = 0;
    c->deadline_ns = now_ns() + timeout_ms * UINT64_C(1000000);
    c->in_call = 1;
    c->armed = 1;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
    return QDX_DUCKDB_OK;
}

/*
 * Ends the call running on the connection: the deadline is disarmed, so its
 * interrupt can only ever have reached the call it was armed for, and a
 * transaction the call left open is rolled back here and now.
 */
int qdx_duckdb_end_call(uint64_t handle, uint8_t *err, size_t err_cap)
{
    struct qdx_duckdb_conn *c = conn_of(handle);

    clear_err(err, err_cap);
    if (c == NULL) {
        return closed_err(err, err_cap);
    }
    if (!c->in_call) {
        return QDX_DUCKDB_OK;
    }
    pthread_mutex_lock(&c->mu);
    c->in_call = 0;
    c->armed = 0;
    c->timed_out = 0;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
    if (rollback_if_open(c, err, err_cap) < 0) {
        return QDX_DUCKDB_E_DUCK;
    }
    return QDX_DUCKDB_OK;
}

/*
 * Ends a transaction the batch left open, and says whether there was one (1),
 * so the caller can report it; 0 when none was open, negative when that failed.
 */
int qdx_duckdb_rollback_if_open(uint64_t handle, uint8_t *err, size_t err_cap)
{
    struct qdx_duckdb_conn *c = conn_of(handle);
    duckdb_result res;
    duckdb_state state;

    clear_err(err, err_cap);
    if (c == NULL) {
        return closed_err(err, err_cap);
    }
    memset(&res, 0, sizeof(res));
    state = duckdb_query(c->conn, "ROLLBACK", &res);
    if (state == DuckDBError) {
        const char *msg = duckdb_result_error(&res);

        if (msg == NULL || strstr(msg, "no transaction is active") == NULL) {
            set_err(err, err_cap, "DuckDB could not roll back the transaction the batch left open: %s",
                    msg != NULL ? msg : "unknown error");
            duckdb_destroy_result(&res);
            return QDX_DUCKDB_E_DUCK;
        }
        duckdb_destroy_result(&res);
        return 0;
    }
    duckdb_destroy_result(&res);
    return 1;
}

/* Reads the guards back from the engine, on a connection inside a call. */
int qdx_duckdb_guards(uint64_t handle, uint8_t *err, size_t err_cap)
{
    struct qdx_duckdb_conn *c = conn_of(handle);
    int rc;

    clear_err(err, err_cap);
    rc = check_call(c, err, err_cap);
    if (rc != QDX_DUCKDB_OK) {
        return rc;
    }
    return read_guards(c, err, err_cap);
}

/* A guard as the last `qdx_duckdb_guards` read it: 1 external access refused, 2 local file system disabled, 3 configuration locked. */
int qdx_duckdb_guard(uint64_t handle, int which)
{
    struct qdx_duckdb_conn *c = conn_of(handle);

    if (c == NULL) {
        return 0;
    }
    if (which == 1) {
        return c->external_access_refused;
    }
    if (which == 2) {
        return c->local_filesystem_disabled;
    }
    if (which == 3) {
        return c->configuration_locked;
    }
    return 0;
}

/* Copies the access mode as the last `qdx_duckdb_guards` read it and returns its length; negative when there is none. */
int64_t qdx_duckdb_access_mode(uint64_t handle, uint8_t *out, size_t out_cap)
{
    struct qdx_duckdb_conn *c = conn_of(handle);
    size_t len;

    if (c == NULL) {
        return -1;
    }
    len = strlen(c->access_mode);
    copy_out(out, out_cap, c->access_mode, len);
    return (int64_t)len;
}

/*
 * The value of the setting `name` as the engine holds it, read inside a call.
 * The name must be a plain identifier. Copies at most `out_cap` bytes to `out`
 * and returns the value's whole length; negative when there is no such setting.
 */
int64_t qdx_duckdb_setting(uint64_t handle, const uint8_t *name, size_t name_len, uint8_t *out, size_t out_cap)
{
    struct qdx_duckdb_conn *c = conn_of(handle);
    char setting[QDX_DUCKDB_MAX_SETTING_NAME + 1];
    char value[QDX_DUCKDB_MAX_TEXT];
    size_t i;

    if (c == NULL || name == NULL || name_len == 0 || name_len > QDX_DUCKDB_MAX_SETTING_NAME) {
        return -1;
    }
    for (i = 0; i < name_len; i++) {
        uint8_t b = name[i];

        if (!((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_')) {
            return -1;
        }
    }
    memcpy(setting, name, name_len);
    setting[name_len] = '\0';
    if (read_setting(c, setting, value, sizeof(value), NULL, 0) != QDX_DUCKDB_OK) {
        return -1;
    }
    {
        size_t len = strlen(value);

        copy_out(out, out_cap, value, len);
        return (int64_t)len;
    }
}

/* Runs `sql` to the end, every statement in it, answering no rows: what the driver's own control statements go through. */
int qdx_duckdb_exec(uint64_t handle, const uint8_t *sql, size_t sql_len, uint8_t *err, size_t err_cap)
{
    struct qdx_duckdb_conn *c = conn_of(handle);
    char *text;
    int rc;

    clear_err(err, err_cap);
    rc = check_call(c, err, err_cap);
    if (rc != QDX_DUCKDB_OK) {
        return rc;
    }
    if (sql == NULL || sql_len == 0 || sql_len > (size_t)INT_MAX || memchr(sql, 0, sql_len) != NULL) {
        set_err(err, err_cap, "the statement is empty, too long, or holds a NUL byte");
        return QDX_DUCKDB_E_ARG;
    }
    text = (char *)malloc(sql_len + 1);
    if (text == NULL) {
        set_err(err, err_cap, "out of memory");
        return QDX_DUCKDB_E_DUCK;
    }
    memcpy(text, sql, sql_len);
    text[sql_len] = '\0';
    rc = run_simple(c, text, err, err_cap);
    free(text);
    return rc;
}

/* ---------------------------------------------------------------------- */
/* Statements                                                              */
/* ---------------------------------------------------------------------- */

/* Releases the chunk being read, with the flat copies of its columns. */
static void drop_chunk(struct qdx_duckdb_stmt *s)
{
    idx_t i;

    for (i = 0; i < s->ncols; i++) {
        if (s->cols != NULL && s->cols[i].flat && s->cols[i].vec != NULL) {
            duckdb_destroy_vector(&s->cols[i].vec);
        }
        if (s->cols != NULL) {
            s->cols[i].flat = 0;
            s->cols[i].data = NULL;
            s->cols[i].validity = NULL;
        }
    }
    if (s->chunk != NULL) {
        duckdb_destroy_data_chunk(&s->chunk);
        s->chunk = NULL;
    }
    s->chunk_rows = 0;
}

static void drop_result(struct qdx_duckdb_stmt *s)
{
    idx_t i;

    drop_chunk(s);
    if (s->has_res) {
        duckdb_destroy_result(&s->res);
        s->has_res = 0;
    }
    for (i = 0; i < s->ncols; i++) {
        if (s->cols[i].ltype != NULL) {
            duckdb_destroy_logical_type(&s->cols[i].ltype);
        }
        free(s->cols[i].name);
        free(s->cols[i].type_name);
    }
    free(s->cols);
    s->cols = NULL;
    s->ncols = 0;
    s->chunk_rows = 0;
    s->done = 0;
    s->cache_valid = 0;
}

/* Reads the columns of the result: their names, their types as SQL spells them, and how their cells are handed over. */
static int collect_columns(struct qdx_duckdb_stmt *s, uint8_t *err, size_t err_cap)
{
    idx_t count = duckdb_column_count(&s->res);
    idx_t i;

    s->cols = (struct qdx_duckdb_col *)calloc(count > 0 ? count : 1, sizeof(*s->cols));
    if (s->cols == NULL) {
        set_err(err, err_cap, "out of memory");
        return QDX_DUCKDB_E_DUCK;
    }
    s->ncols = count;
    for (i = 0; i < count; i++) {
        struct qdx_duckdb_col *col = &s->cols[i];
        const char *name = duckdb_column_name(&s->res, i);
        duckdb_logical_type ltype = duckdb_column_logical_type(&s->res, i);
        duckdb_type id = duckdb_get_type_id(ltype);
        char *alias = duckdb_logical_type_get_alias(ltype);
        char type_name[64];

        snprintf(type_name, sizeof(type_name), "%s", alias != NULL && alias[0] != '\0' ? alias : type_name_of(id));
        col->name = dup_cstr(name != NULL ? name : "");
        col->type_name = dup_cstr(type_name);
        col->kind = kind_of(id, alias);
        col->type = id;
        col->ltype = ltype;
        if (alias != NULL) {
            duckdb_free(alias);
        }
        if (col->name == NULL || col->type_name == NULL) {
            set_err(err, err_cap, "out of memory");
            return QDX_DUCKDB_E_DUCK;
        }
    }
    return QDX_DUCKDB_OK;
}

/* Prepares the one statement in `sql` and writes its handle to `stmt`. DuckDB itself refuses more than one statement as one. */
int qdx_duckdb_prepare(uint64_t handle, const uint8_t *sql, size_t sql_len, uint64_t *stmt, uint8_t *err, size_t err_cap)
{
    struct qdx_duckdb_conn *c = conn_of(handle);
    struct qdx_duckdb_stmt *s;
    char *text;
    int rc;

    if (stmt != NULL) {
        *stmt = 0;
    }
    clear_err(err, err_cap);
    rc = check_call(c, err, err_cap);
    if (rc != QDX_DUCKDB_OK) {
        return rc;
    }
    if (sql == NULL || stmt == NULL || sql_len == 0 || sql_len > (size_t)INT_MAX || memchr(sql, 0, sql_len) != NULL) {
        set_err(err, err_cap, "the statement is empty, too long, or holds a NUL byte");
        return QDX_DUCKDB_E_ARG;
    }
    s = (struct qdx_duckdb_stmt *)calloc(1, sizeof(*s));
    text = (char *)malloc(sql_len + 1);
    if (s == NULL || text == NULL) {
        free(s);
        free(text);
        set_err(err, err_cap, "out of memory");
        return QDX_DUCKDB_E_DUCK;
    }
    s->magic = QDX_DUCKDB_STMT_MAGIC;
    s->c = c;
    memcpy(text, sql, sql_len);
    text[sql_len] = '\0';
    if (duckdb_prepare(c->conn, text, &s->ps) == DuckDBError) {
        const char *msg = duckdb_prepare_error(s->ps);

        if (msg != NULL && strstr(msg, "INTERRUPT Error") == msg) {
            c->timed_out = 1;
        }
        rc = duck_status(c);
        set_err(err, err_cap, "%s", msg != NULL ? msg : "DuckDB reported no error message");
        duckdb_destroy_prepare(&s->ps);
        free(text);
        free(s);
        return rc;
    }
    free(text);
    s->statement_type = (int)duckdb_prepared_statement_type(s->ps);
    *stmt = (uint64_t)(uintptr_t)s;
    return QDX_DUCKDB_OK;
}

/* Releases a prepared statement, with the result it is running. */
int qdx_duckdb_finalize(uint64_t handle, uint64_t stmt)
{
    struct qdx_duckdb_stmt *s = stmt_of(stmt);

    (void)handle;
    if (s == NULL) {
        return QDX_DUCKDB_E_ARG;
    }
    drop_result(s);
    if (s->sel != NULL) {
        duckdb_destroy_selection_vector(s->sel);
        s->sel = NULL;
    }
    duckdb_destroy_prepare(&s->ps);
    free(s->scratch);
    s->magic = 0;
    free(s);
    return QDX_DUCKDB_OK;
}

/* How many parameters the statement takes; negative when there is no such statement. */
int qdx_duckdb_nparams(uint64_t stmt)
{
    struct qdx_duckdb_stmt *s = stmt_of(stmt);

    return s == NULL ? -1 : (int)duckdb_nparams(s->ps);
}

static int param_ok(struct qdx_duckdb_stmt *s, int64_t index)
{
    return s != NULL && index >= 1 && index <= (int64_t)duckdb_nparams(s->ps);
}

int qdx_duckdb_bind_null(uint64_t stmt, int64_t index)
{
    struct qdx_duckdb_stmt *s = stmt_of(stmt);

    if (!param_ok(s, index)) {
        return QDX_DUCKDB_E_ARG;
    }
    return duckdb_bind_null(s->ps, (idx_t)index) == DuckDBSuccess ? QDX_DUCKDB_OK : QDX_DUCKDB_E_DUCK;
}

int qdx_duckdb_bind_boolean(uint64_t stmt, int64_t index, int value)
{
    struct qdx_duckdb_stmt *s = stmt_of(stmt);

    if (!param_ok(s, index)) {
        return QDX_DUCKDB_E_ARG;
    }
    return duckdb_bind_boolean(s->ps, (idx_t)index, value != 0) == DuckDBSuccess ? QDX_DUCKDB_OK : QDX_DUCKDB_E_DUCK;
}

int qdx_duckdb_bind_int64(uint64_t stmt, int64_t index, int64_t value)
{
    struct qdx_duckdb_stmt *s = stmt_of(stmt);

    if (!param_ok(s, index)) {
        return QDX_DUCKDB_E_ARG;
    }
    return duckdb_bind_int64(s->ps, (idx_t)index, value) == DuckDBSuccess ? QDX_DUCKDB_OK : QDX_DUCKDB_E_DUCK;
}

int qdx_duckdb_bind_double(uint64_t stmt, int64_t index, double value)
{
    struct qdx_duckdb_stmt *s = stmt_of(stmt);

    if (!param_ok(s, index)) {
        return QDX_DUCKDB_E_ARG;
    }
    return duckdb_bind_double(s->ps, (idx_t)index, value) == DuckDBSuccess ? QDX_DUCKDB_OK : QDX_DUCKDB_E_DUCK;
}

/* Binds `text` as a VARCHAR value; an empty one is a value, not a NULL. */
int qdx_duckdb_bind_varchar(uint64_t stmt, int64_t index, const uint8_t *text, size_t len)
{
    struct qdx_duckdb_stmt *s = stmt_of(stmt);
    duckdb_state state;

    if (!param_ok(s, index) || (text == NULL && len != 0) || len > (size_t)INT_MAX) {
        return QDX_DUCKDB_E_ARG;
    }
    if (len == 0) {
        state = duckdb_bind_varchar(s->ps, (idx_t)index, "");
    } else {
        state = duckdb_bind_varchar_length(s->ps, (idx_t)index, (const char *)text, (idx_t)len);
    }
    return state == DuckDBSuccess ? QDX_DUCKDB_OK : QDX_DUCKDB_E_DUCK;
}

/* Binds `data` as a BLOB; an empty one is a value, not a NULL. */
int qdx_duckdb_bind_blob(uint64_t stmt, int64_t index, const uint8_t *data, size_t len)
{
    struct qdx_duckdb_stmt *s = stmt_of(stmt);
    duckdb_state state;

    if (!param_ok(s, index) || (data == NULL && len != 0) || len > (size_t)INT_MAX) {
        return QDX_DUCKDB_E_ARG;
    }
    state = duckdb_bind_blob(s->ps, (idx_t)index, data != NULL ? (const void *)data : (const void *)"", (idx_t)len);
    return state == DuckDBSuccess ? QDX_DUCKDB_OK : QDX_DUCKDB_E_DUCK;
}

/*
 * Runs the prepared statement and keeps its result streaming: rows are produced
 * in chunks as they are read, and the statement is abandoned the moment the
 * result is released. The columns of the result are read here, once.
 */
int qdx_duckdb_execute(uint64_t handle, uint64_t stmt, uint8_t *err, size_t err_cap)
{
    struct qdx_duckdb_conn *c = conn_of(handle);
    struct qdx_duckdb_stmt *s = stmt_of(stmt);
    duckdb_state state;
    int rc;

    clear_err(err, err_cap);
    rc = check_call(c, err, err_cap);
    if (rc != QDX_DUCKDB_OK) {
        return rc;
    }
    if (s == NULL || s->c != c) {
        set_err(err, err_cap, "no statement of this connection was handed over to run");
        return QDX_DUCKDB_E_ARG;
    }
    drop_result(s);
    memset(&s->res, 0, sizeof(s->res));
    state = duckdb_execute_prepared_streaming(s->ps, &s->res);
    if (state == DuckDBError) {
        const char *msg = duckdb_result_error(&s->res);

        if (duckdb_result_error_type(&s->res) == DUCKDB_ERROR_INTERRUPT) {
            c->timed_out = 1;
        }
        rc = duck_status(c);
        set_err(err, err_cap, "%s", msg != NULL ? msg : "DuckDB reported no error message");
        duckdb_destroy_result(&s->res);
        return rc;
    }
    s->has_res = 1;
    s->returns_rows = duckdb_result_return_type(s->res) == DUCKDB_RESULT_TYPE_QUERY_RESULT;
    s->rows_changed = (int64_t)duckdb_rows_changed(&s->res);
    rc = collect_columns(s, err, err_cap);
    if (rc != QDX_DUCKDB_OK) {
        drop_result(s);
        return rc;
    }
    return QDX_DUCKDB_OK;
}

/* How many rows the statement changed, as the engine counts them. */
int64_t qdx_duckdb_rows_changed(uint64_t stmt)
{
    struct qdx_duckdb_stmt *s = stmt_of(stmt);

    return s == NULL ? 0 : s->rows_changed;
}

/* 1 when the statement returns rows (a query, or a write with `RETURNING`), 0 when it only reports a count. */
int qdx_duckdb_returns_rows(uint64_t stmt)
{
    struct qdx_duckdb_stmt *s = stmt_of(stmt);

    return s == NULL ? 0 : s->returns_rows;
}

/* The statement type of the prepared statement: SELECT is 1, INSERT 2, UPDATE 3, DELETE 5, ... */
int qdx_duckdb_statement_type(uint64_t stmt)
{
    struct qdx_duckdb_stmt *s = stmt_of(stmt);

    return s == NULL ? 0 : s->statement_type;
}

/* How many columns each row of the statement has; 0 for a statement that answers no rows. */
int qdx_duckdb_column_count(uint64_t stmt)
{
    struct qdx_duckdb_stmt *s = stmt_of(stmt);

    return s == NULL ? -1 : (int)s->ncols;
}

/* Copies the name of column `index` to `out` and returns its length; negative when there is no such column. */
int64_t qdx_duckdb_column_name(uint64_t stmt, int index, uint8_t *out, size_t out_cap)
{
    struct qdx_duckdb_stmt *s = stmt_of(stmt);
    size_t len;

    if (s == NULL || index < 0 || (idx_t)index >= s->ncols) {
        return -1;
    }
    len = strlen(s->cols[index].name);
    copy_out(out, out_cap, s->cols[index].name, len);
    return (int64_t)len;
}

/* Copies the SQL name of the type of column `index` to `out` and returns its length; negative when there is no such column. */
int64_t qdx_duckdb_column_type(uint64_t stmt, int index, uint8_t *out, size_t out_cap)
{
    struct qdx_duckdb_stmt *s = stmt_of(stmt);
    size_t len;

    if (s == NULL || index < 0 || (idx_t)index >= s->ncols) {
        return -1;
    }
    len = strlen(s->cols[index].type_name);
    copy_out(out, out_cap, s->cols[index].type_name, len);
    return (int64_t)len;
}

/* How the cells of column `index` are handed over (a `QDX_DUCKDB_CELL_*` kind); negative when there is no such column. */
int qdx_duckdb_column_kind(uint64_t stmt, int index)
{
    struct qdx_duckdb_stmt *s = stmt_of(stmt);

    if (s == NULL || index < 0 || (idx_t)index >= s->ncols) {
        return -1;
    }
    return s->cols[index].kind;
}

/*
 * Advances to the next chunk of the result and returns how many rows it holds:
 * 0 once the result is exhausted, negative on failure. The chunk stays owned by
 * the statement until the next call. The engine returns no chunk once a result
 * is exhausted and also when it failed, so an error is read back here.
 */
int64_t qdx_duckdb_fetch_chunk(uint64_t handle, uint64_t stmt, uint8_t *err, size_t err_cap)
{
    struct qdx_duckdb_conn *c = conn_of(handle);
    struct qdx_duckdb_stmt *s = stmt_of(stmt);
    duckdb_data_chunk chunk;
    idx_t size;
    idx_t i;
    int rc;

    clear_err(err, err_cap);
    rc = check_call(c, err, err_cap);
    if (rc != QDX_DUCKDB_OK) {
        return rc;
    }
    if (s == NULL || s->c != c || !s->has_res) {
        set_err(err, err_cap, "the statement is not running a result");
        return QDX_DUCKDB_E_ARG;
    }
    drop_chunk(s);
    s->cache_valid = 0;
    if (s->done) {
        return 0;
    }
    chunk = duckdb_fetch_chunk(s->res);
    if (chunk == NULL) {
        const char *msg = duckdb_result_error(&s->res);

        s->done = 1;
        if (msg != NULL) {
            if (duckdb_result_error_type(&s->res) == DUCKDB_ERROR_INTERRUPT) {
                c->timed_out = 1;
            }
            rc = duck_status(c);
            set_err(err, err_cap, "%s", msg);
            return rc;
        }
        /* The statement is complete: its final count is known now. */
        s->rows_changed = (int64_t)duckdb_rows_changed(&s->res);
        return 0;
    }
    size = duckdb_data_chunk_get_size(chunk);
    if (size == 0) {
        duckdb_destroy_data_chunk(&chunk);
        s->done = 1;
        s->rows_changed = (int64_t)duckdb_rows_changed(&s->res);
        return 0;
    }
    s->chunk = chunk;
    s->chunk_rows = size;
    /*
     * Each column is copied, once, into a flat vector of its own: the engine
     * flattens the vectors it hands over at the top level only, and the children
     * of a nested value may still be dictionary-encoded, which must not be read
     * as flat data. The copy flattens the whole value.
     */
    if (s->sel == NULL || s->sel_cap < size) {
        duckdb_selection_vector sel;
        sel_t *entries;
        idx_t k;

        if (s->sel != NULL) {
            duckdb_destroy_selection_vector(s->sel);
            s->sel = NULL;
        }
        sel = duckdb_create_selection_vector(size);
        if (sel == NULL) {
            set_err(err, err_cap, "out of memory");
            return QDX_DUCKDB_E_DUCK;
        }
        entries = duckdb_selection_vector_get_data_ptr(sel);
        for (k = 0; k < size; k++) {
            entries[k] = (sel_t)k;
        }
        s->sel = sel;
        s->sel_cap = size;
    }
    for (i = 0; i < s->ncols; i++) {
        duckdb_vector source = duckdb_data_chunk_get_vector(chunk, i);
        duckdb_logical_type ltype = duckdb_vector_get_column_type(source);
        duckdb_vector flat = duckdb_create_vector(ltype, size);

        duckdb_destroy_logical_type(&ltype);
        if (flat == NULL) {
            set_err(err, err_cap, "out of memory");
            return QDX_DUCKDB_E_DUCK;
        }
        duckdb_vector_copy_sel(source, flat, s->sel, size, 0, 0);
        s->cols[i].vec = flat;
        s->cols[i].flat = 1;
        s->cols[i].data = duckdb_vector_get_data(flat);
        s->cols[i].validity = duckdb_vector_get_validity(flat);
    }
    return (int64_t)size;
}

/* ---------------------------------------------------------------------- */
/* Cells: how a leaf spells itself                                         */
/* ---------------------------------------------------------------------- */

/* What a leaf of a composite value spells, and how JSON keeps it. */
struct qdx_leaf {
    /* 0: a number or a constant, as itself; 1: a string; 2: `\x` and hex digits, as a string; 3: a BIT's digits, as a string. */
    int as_string;
    const uint8_t *ptr;
    size_t len;
    /* How many digits a BIT spells, which is more than the bytes it is kept in. */
    uint64_t digits;
};

/* Spells the leaf at `node` into `small` (or points at the engine's own bytes); 0 on success, -1 on failure. */
static int leaf_text(const duckdb_vector vec, idx_t row, duckdb_type type, duckdb_logical_type ltype, struct qdx_leaf *leaf,
                     char *small, size_t small_cap)
{
    void *data = duckdb_vector_get_data(vec);
    int64_t small_int;
    size_t n;

    leaf->as_string = 0;
    leaf->ptr = (const uint8_t *)small;
    leaf->len = 0;
    leaf->digits = 0;
    switch (type) {
    case DUCKDB_TYPE_BOOLEAN:
        if (((const bool *)data)[row]) {
            leaf->ptr = (const uint8_t *)"true";
            leaf->len = 4;
        } else {
            leaf->ptr = (const uint8_t *)"false";
            leaf->len = 5;
        }
        return 0;
    case DUCKDB_TYPE_TINYINT:
        n = appendf(small, small_cap, 0, "%" PRId8, ((const int8_t *)data)[row]);
        break;
    case DUCKDB_TYPE_SMALLINT:
        n = appendf(small, small_cap, 0, "%" PRId16, ((const int16_t *)data)[row]);
        break;
    case DUCKDB_TYPE_INTEGER:
        n = appendf(small, small_cap, 0, "%" PRId32, ((const int32_t *)data)[row]);
        break;
    case DUCKDB_TYPE_BIGINT:
    case DUCKDB_TYPE_INTEGER_LITERAL:
        n = appendf(small, small_cap, 0, "%" PRId64, ((const int64_t *)data)[row]);
        break;
    case DUCKDB_TYPE_UTINYINT:
        n = appendf(small, small_cap, 0, "%" PRIu8, ((const uint8_t *)data)[row]);
        break;
    case DUCKDB_TYPE_USMALLINT:
        n = appendf(small, small_cap, 0, "%" PRIu16, ((const uint16_t *)data)[row]);
        break;
    case DUCKDB_TYPE_UINTEGER:
        n = appendf(small, small_cap, 0, "%" PRIu32, ((const uint32_t *)data)[row]);
        break;
    case DUCKDB_TYPE_UBIGINT: {
        uint64_t v = ((const uint64_t *)data)[row];

        /* Wider than JSON's own integers: its digits, as a string. */
        leaf->as_string = v > (uint64_t)INT64_MAX ? 1 : 0;
        n = spell_u128((qdx_u128)v, small, small_cap);
        break;
    }
    case DUCKDB_TYPE_HUGEINT: {
        duckdb_hugeint v = ((const duckdb_hugeint *)data)[row];

        if (hugeint_fits_i64(v, &small_int)) {
            n = appendf(small, small_cap, 0, "%" PRId64, small_int);
        } else {
            leaf->as_string = 1;
            n = spell_hugeint_digits(v, small, small_cap);
        }
        break;
    }
    case DUCKDB_TYPE_UHUGEINT: {
        duckdb_uhugeint v = ((const duckdb_uhugeint *)data)[row];

        if (uhugeint_fits_i64(v, &small_int)) {
            n = appendf(small, small_cap, 0, "%" PRId64, small_int);
        } else {
            leaf->as_string = 1;
            n = spell_uhugeint_digits(v, small, small_cap);
        }
        break;
    }
    case DUCKDB_TYPE_FLOAT:
        if (!isfinite((double)((const float *)data)[row])) {
            leaf->as_string = 1;
        }
        n = spell_double((double)((const float *)data)[row], small, small_cap);
        break;
    case DUCKDB_TYPE_DOUBLE:
        if (!isfinite(((const double *)data)[row])) {
            leaf->as_string = 1;
        }
        n = spell_double(((const double *)data)[row], small, small_cap);
        break;
    case DUCKDB_TYPE_DECIMAL: {
        duckdb_hugeint v;
        duckdb_type inner = duckdb_decimal_internal_type(ltype);

        leaf->as_string = 1;
        switch (inner) {
        case DUCKDB_TYPE_SMALLINT:
            v.upper = ((const int16_t *)data)[row] < 0 ? -1 : 0;
            v.lower = (uint64_t)(int64_t)((const int16_t *)data)[row];
            break;
        case DUCKDB_TYPE_INTEGER:
            v.upper = ((const int32_t *)data)[row] < 0 ? -1 : 0;
            v.lower = (uint64_t)(int64_t)((const int32_t *)data)[row];
            break;
        case DUCKDB_TYPE_BIGINT:
            v.upper = ((const int64_t *)data)[row] < 0 ? -1 : 0;
            v.lower = (uint64_t)((const int64_t *)data)[row];
            break;
        default:
            v = ((const duckdb_hugeint *)data)[row];
            break;
        }
        n = spell_decimal(duckdb_decimal_scale(ltype), v, small, small_cap);
        break;
    }
    case DUCKDB_TYPE_VARCHAR:
    case DUCKDB_TYPE_STRING_LITERAL:
        string_at(vec, row, &leaf->ptr, &leaf->len);
        leaf->as_string = 1;
        return 0;
    case DUCKDB_TYPE_BLOB:
    case DUCKDB_TYPE_GEOMETRY:
    case DUCKDB_TYPE_BIGNUM:
        string_at(vec, row, &leaf->ptr, &leaf->len);
        leaf->as_string = 2;
        return 0;
    case DUCKDB_TYPE_BIT:
        string_at(vec, row, &leaf->ptr, &leaf->len);
        leaf->as_string = 3;
        leaf->digits = bit_length(leaf->ptr, leaf->len);
        return 0;
    case DUCKDB_TYPE_DATE: {
        duckdb_date date = ((const duckdb_date *)data)[row];

        leaf->as_string = 1;
        if (!duckdb_is_finite_date(date)) {
            if (date.days < 0) {
                leaf->ptr = (const uint8_t *)"-infinity";
                leaf->len = 10;
            } else {
                leaf->ptr = (const uint8_t *)"infinity";
                leaf->len = 8;
            }
            return 0;
        }
        n = spell_date(date.days, small, small_cap);
        break;
    }
    case DUCKDB_TYPE_TIME:
        leaf->as_string = 1;
        n = spell_time(((const duckdb_time *)data)[row].micros, small, small_cap);
        break;
    case DUCKDB_TYPE_TIME_NS:
        leaf->as_string = 1;
        n = spell_time(((const int64_t *)data)[row] / 1000, small, small_cap);
        break;
    case DUCKDB_TYPE_TIME_TZ: {
        uint64_t bits = ((const duckdb_time_tz *)data)[row].bits;
        int64_t micros = (int64_t)(bits & UINT64_C(0xffffffffff));
        int64_t offset = (int64_t)(bits >> 40);
        char time[32];

        if (offset >= 8388608) {
            offset -= 16777216;
        }
        leaf->as_string = 1;
        spell_time(micros, time, sizeof(time));
        if (offset % 3600 == 0) {
            n = appendf(small, small_cap, 0, "%s%+03" PRId64, time, offset / 3600);
        } else {
            int64_t abs_offset = offset < 0 ? -offset : offset;

            n = appendf(small, small_cap, 0, "%s%s%02" PRId64 ":%02" PRId64, time, offset < 0 ? "-" : "+", abs_offset / 3600,
                        (abs_offset % 3600) / 60);
        }
        break;
    }
    case DUCKDB_TYPE_TIMESTAMP:
        leaf->as_string = 1;
        n = spell_timestamp(((const duckdb_timestamp *)data)[row].micros, 0, small, small_cap);
        break;
    case DUCKDB_TYPE_TIMESTAMP_TZ:
        leaf->as_string = 1;
        n = spell_timestamp(((const duckdb_timestamp *)data)[row].micros, 1, small, small_cap);
        break;
    case DUCKDB_TYPE_TIMESTAMP_S:
        leaf->as_string = 1;
        n = spell_timestamp(((const duckdb_timestamp_s *)data)[row].seconds * 1000000, 0, small, small_cap);
        break;
    case DUCKDB_TYPE_TIMESTAMP_MS:
        leaf->as_string = 1;
        n = spell_timestamp(((const duckdb_timestamp_ms *)data)[row].millis * 1000, 0, small, small_cap);
        break;
    case DUCKDB_TYPE_TIMESTAMP_NS:
        leaf->as_string = 1;
        n = spell_timestamp(((const duckdb_timestamp_ns *)data)[row].nanos / 1000, 0, small, small_cap);
        break;
    case DUCKDB_TYPE_TIMESTAMP_TZ_NS:
        leaf->as_string = 1;
        n = spell_timestamp(((const int64_t *)data)[row] / 1000, 1, small, small_cap);
        break;
    case DUCKDB_TYPE_INTERVAL: {
        duckdb_interval v = ((const duckdb_interval *)data)[row];

        leaf->as_string = 1;
        n = spell_interval(v.months, v.days, v.micros, small, small_cap);
        break;
    }
    case DUCKDB_TYPE_UUID:
        leaf->as_string = 1;
        n = spell_uuid(((const duckdb_hugeint *)data)[row], small, small_cap);
        break;
    case DUCKDB_TYPE_ENUM: {
        duckdb_type inner = duckdb_enum_internal_type(ltype);
        idx_t index;
        char *label;

        switch (inner) {
        case DUCKDB_TYPE_UTINYINT:
            index = ((const uint8_t *)data)[row];
            break;
        case DUCKDB_TYPE_USMALLINT:
            index = ((const uint16_t *)data)[row];
            break;
        default:
            index = ((const uint32_t *)data)[row];
            break;
        }
        label = duckdb_enum_dictionary_value(ltype, index);
        if (label == NULL) {
            return -1;
        }
        n = strlen(label);
        if (n > small_cap - 1) {
            n = small_cap - 1;
        }
        memcpy(small, label, n);
        small[n] = '\0';
        duckdb_free(label);
        leaf->as_string = 1;
        break;
    }
    case DUCKDB_TYPE_SQLNULL:
    case DUCKDB_TYPE_ANY:
    case DUCKDB_TYPE_INVALID:
        leaf->ptr = (const uint8_t *)"null";
        leaf->len = 4;
        return 0;
    default:
        /* A kind of value this build of qdx does not know: its type's name, as a string. */
        leaf->as_string = 1;
        n = appendf(small, small_cap, 0, "<%s>", type_name_of(type));
        break;
    }
    leaf->len = n;
    return 0;
}

/* What a leaf costs: its text, and the node of the JSON tree that keeps it. */
static void leaf_bytes(const struct qdx_leaf *leaf, uint64_t *text, uint64_t *tree)
{
    switch (leaf->as_string) {
    case 2:
        *text = 5 + 2 * (uint64_t)leaf->len;
        *tree = QDX_DUCKDB_JSON_NODE_BYTES + QDX_DUCKDB_JSON_ALLOC_BYTES + 2 + 2 * (uint64_t)leaf->len;
        break;
    case 3:
        *text = 2 + leaf->digits;
        *tree = QDX_DUCKDB_JSON_NODE_BYTES + QDX_DUCKDB_JSON_ALLOC_BYTES + leaf->digits;
        break;
    case 1:
        *text = escaped_len(leaf->ptr, leaf->len) + 2;
        *tree = QDX_DUCKDB_JSON_NODE_BYTES + QDX_DUCKDB_JSON_ALLOC_BYTES + (uint64_t)leaf->len;
        break;
    default:
        *text = (uint64_t)leaf->len;
        *tree = QDX_DUCKDB_JSON_NODE_BYTES;
        break;
    }
}

/* The digits of a BIT, as many as the sink takes, and `stopped` once it took only some. */
static void sink_bit(struct qdx_sink *s, const uint8_t *bytes, size_t n)
{
    uint64_t digits = bit_length(bytes, n);
    size_t stored = 0;

    if (!s->stopped && s->buf != NULL && s->len < s->cap) {
        stored = spell_bit(bytes, n, (char *)s->buf + s->len, s->cap - s->len);
    }
    s->len += digits;
    if (stored < digits) {
        s->stopped = 1;
    }
}

/* Spells a leaf the way JSON keeps it, straight into `s`. */
static void leaf_spell(struct qdx_sink *s, const struct qdx_leaf *leaf)
{
    static const char hex[] = "0123456789abcdef";
    size_t i;

    switch (leaf->as_string) {
    case 2:
        /* `\x`, escaped, then two digits per byte, none spelled beyond what `s` takes. */
        sink_puts(s, "\"\\\\x");
        for (i = 0; i < leaf->len && !s->stopped; i++) {
            char two[2];

            two[0] = hex[leaf->ptr[i] >> 4];
            two[1] = hex[leaf->ptr[i] & 0x0f];
            sink_put(s, two, 2);
        }
        sink_puts(s, "\"");
        break;
    case 3:
        sink_puts(s, "\"");
        sink_bit(s, leaf->ptr, leaf->len);
        sink_puts(s, "\"");
        break;
    case 1:
        sink_json_string(s, leaf->ptr, leaf->len);
        break;
    default:
        sink_put(s, leaf->ptr, leaf->len);
        break;
    }
}

/* ---------------------------------------------------------------------- */
/* Composite values: measured by one walk, spelled by another              */
/* ---------------------------------------------------------------------- */

/* One value of a composite, as it sits in the engine's vectors. */
struct qdx_node {
    duckdb_vector vec;
    idx_t row;
    duckdb_type type;
    /* The value's logical type; destroyed at `owned` when it was made for the value. */
    duckdb_logical_type ltype;
    int owned;
    int depth;
};

static void node_clear(struct qdx_node *n)
{
    if (n->owned && n->ltype != NULL) {
        duckdb_destroy_logical_type(&n->ltype);
    }
    n->ltype = NULL;
    n->owned = 0;
}

enum { FRAME_LIST = 0, FRAME_STRUCT = 1, FRAME_MAP = 2, FRAME_KEY = 3 };

/* What is still to walk of one container, or (FRAME_KEY) a key being spelled into a scratch of its own. */
struct qdx_frame {
    int kind;
    int depth;
    duckdb_vector vec;
    idx_t row;
    /* The container's type, owned when `type_owned` (a struct reads its field names through it). */
    duckdb_logical_type type;
    int type_owned;
    /* The next child or entry, and how many there are. */
    idx_t index;
    idx_t count;
    /* A list or an array: the child vector, and the rows of it that belong to the value. */
    duckdb_vector child;
    duckdb_logical_type child_type;
    idx_t child_row;
    idx_t child_row_end;
    /* A map: the keys and the values, as two lists with the same entries. */
    duckdb_vector keys_child;
    duckdb_vector values_child;
    duckdb_logical_type key_type;
    duckdb_logical_type value_type;
    idx_t map_base;
    int value_waits;
    /* A key: the sink to spell it back into. */
    struct qdx_sink *parent;
};

static void frame_clear(struct qdx_frame *f)
{
    if (f->type_owned && f->type != NULL) {
        duckdb_destroy_logical_type(&f->type);
    }
    if (f->child_type != NULL) {
        duckdb_destroy_logical_type(&f->child_type);
    }
    if (f->key_type != NULL) {
        duckdb_destroy_logical_type(&f->key_type);
    }
    if (f->value_type != NULL) {
        duckdb_destroy_logical_type(&f->value_type);
    }
    f->type = NULL;
    f->child_type = NULL;
    f->key_type = NULL;
    f->value_type = NULL;
    f->type_owned = 0;
}

struct qdx_walk {
    /* 1 while measuring, 0 while spelling. */
    int measure;
    /* The sink in use: the caller's, or the scratch a key is spelled into. */
    struct qdx_sink *sink;
    /* The caller's sink while spelling (nothing while measuring), and the scratch of a key. */
    struct qdx_sink *main;
    struct qdx_sink out;
    struct qdx_sink scratch;
    struct qdx_duckdb_composite_size size;
    int failed;
};

static void walk_account(struct qdx_walk *w, uint64_t text, uint64_t tree)
{
    if (w->measure) {
        w->size.text_bytes += text;
        w->size.tree_bytes += tree;
    }
}

/* Whether the walk has seen enough: a measure past any bound, or a sink that is full. */
static int walk_over(const struct qdx_walk *w)
{
    if (!w->measure) {
        return w->sink->stopped;
    }
    if (w->size.text_bytes > QDX_DUCKDB_MAX_CELL_BYTES || w->size.tree_bytes > QDX_DUCKDB_MAX_CELL_BYTES ||
        w->size.elements > QDX_DUCKDB_MAX_COMPOSITE_ELEMENTS) {
        return 1;
    }
    return w->sink != w->main && w->scratch.stopped;
}

/* Spells the text of a leaf into the sink when the walk is spelling, or inside a key. */
static void walk_leaf(struct qdx_walk *w, const struct qdx_leaf *leaf)
{
    uint64_t text = 0;
    uint64_t tree = 0;

    if (w->measure) {
        leaf_bytes(leaf, &text, &tree);
    }
    walk_account(w, text, tree);
    if (!w->measure || w->sink != w->main) {
        leaf_spell(w->sink, leaf);
    }
}

/*
 * Walks the composite value at `root` without recursion, through a fixed stack
 * of frames, building nothing from it. Measuring, it counts the bytes of the
 * JSON text the value spells, the memory its JSON tree takes by estimate, how
 * many elements it holds and how deep it nests. Spelling, it writes that same
 * text into the caller's sink and stops once the sink is full. A map key that
 * is not a string is spelled into a scratch sink of its own, by the same walk,
 * and quoted into its place. Returns 0, or -1 when the walk could not finish.
 */
static int walk_composite(struct qdx_duckdb_stmt *s, struct qdx_node root, struct qdx_walk *w)
{
    struct qdx_frame stack[QDX_DUCKDB_WALK_STACK];
    int top = -1;
    struct qdx_node node = root;
    char small[QDX_DUCKDB_MAX_TEXT];
    int rc = 0;

    memset(stack, 0, sizeof(stack));
    memset(small, 0, sizeof(small));
    for (;;) {
        /* A union is spelled as the value it wraps, one level in, and keeps no node of its own. */
        while (node.type == DUCKDB_TYPE_UNION && node.depth <= QDX_DUCKDB_MAX_JSON_DEPTH) {
            duckdb_vector tags = duckdb_struct_vector_get_child(node.vec, 0);
            const uint8_t *tag_data = (const uint8_t *)duckdb_vector_get_data(tags);
            uint8_t tag = tag_data[node.row];
            duckdb_vector member = duckdb_struct_vector_get_child(node.vec, (idx_t)tag + 1);
            duckdb_logical_type mtype = duckdb_vector_get_column_type(member);

            node_clear(&node);
            node.vec = member;
            node.type = duckdb_get_type_id(mtype);
            node.ltype = mtype;
            node.owned = 1;
            node.depth += 1;
        }
        if (node.depth > QDX_DUCKDB_MAX_JSON_DEPTH) {
            w->failed = 1;
            goto done;
        }
        w->size.elements += 1;
        if (node.depth > (int)w->size.depth) {
            w->size.depth = (uint32_t)node.depth;
        }
        if (!row_valid_vec(node.vec, node.row)) {
            walk_account(w, 4, QDX_DUCKDB_JSON_NODE_BYTES);
            if (!w->measure || w->sink != w->main) {
                sink_puts(w->sink, "null");
            }
            node_clear(&node);
        } else {
            switch (node.type) {
            case DUCKDB_TYPE_LIST:
            case DUCKDB_TYPE_ARRAY: {
                duckdb_list_entry entry;
                duckdb_vector child;
                duckdb_logical_type ctype;
                idx_t first;
                idx_t count;

                if (node.type == DUCKDB_TYPE_LIST) {
                    entry = ((const duckdb_list_entry *)duckdb_vector_get_data(node.vec))[node.row];
                    child = duckdb_list_vector_get_child(node.vec);
                    first = entry.offset;
                    count = entry.length;
                } else {
                    idx_t array_size = duckdb_array_type_array_size(node.ltype);

                    child = duckdb_array_vector_get_child(node.vec);
                    first = node.row * array_size;
                    count = array_size;
                }
                ctype = duckdb_vector_get_column_type(child);
                walk_account(w, 2 + (count > 0 ? count - 1 : 0), QDX_DUCKDB_JSON_NODE_BYTES + QDX_DUCKDB_JSON_ALLOC_BYTES);
                if (!w->measure || w->sink != w->main) {
                    sink_puts(w->sink, "[");
                }
                if (top + 1 >= QDX_DUCKDB_WALK_STACK) {
                    w->failed = 1;
                    duckdb_destroy_logical_type(&ctype);
                    node_clear(&node);
                    goto done;
                }
                top++;
                stack[top].kind = FRAME_LIST;
                stack[top].depth = node.depth + 1;
                stack[top].child = child;
                stack[top].child_type = ctype;
                stack[top].child_row = first;
                stack[top].child_row_end = first + count;
                stack[top].index = 0;
                stack[top].count = count;
                node_clear(&node);
                break;
            }
            case DUCKDB_TYPE_STRUCT: {
                idx_t count = duckdb_struct_type_child_count(node.ltype);
                idx_t i;

                walk_account(w, 2 + (count > 0 ? count - 1 : 0), QDX_DUCKDB_JSON_NODE_BYTES + QDX_DUCKDB_JSON_ALLOC_BYTES);
                if (!w->measure || w->sink != w->main) {
                    sink_puts(w->sink, "{");
                }
                for (i = 0; i < count; i++) {
                    char *name = duckdb_struct_type_child_name(node.ltype, i);

                    if (name == NULL) {
                        w->failed = 1;
                        node_clear(&node);
                        goto done;
                    }
                    walk_account(w, escaped_len(name, strlen(name)) + 3, strlen(name) + QDX_DUCKDB_JSON_ENTRY_BYTES);
                    duckdb_free(name);
                }
                if (top + 1 >= QDX_DUCKDB_WALK_STACK) {
                    w->failed = 1;
                    node_clear(&node);
                    goto done;
                }
                top++;
                stack[top].kind = FRAME_STRUCT;
                stack[top].depth = node.depth + 1;
                stack[top].vec = node.vec;
                stack[top].row = node.row;
                stack[top].type = node.ltype;
                stack[top].type_owned = node.owned;
                stack[top].index = 0;
                stack[top].count = count;
                node.owned = 0;
                node_clear(&node);
                break;
            }
            case DUCKDB_TYPE_MAP: {
                /* A map is a list of entries, each a struct of a key and a value. */
                duckdb_list_entry entry = ((const duckdb_list_entry *)duckdb_vector_get_data(node.vec))[node.row];
                duckdb_vector entries = duckdb_list_vector_get_child(node.vec);
                duckdb_vector keys_child = duckdb_struct_vector_get_child(entries, 0);
                duckdb_vector values_child = duckdb_struct_vector_get_child(entries, 1);
                duckdb_logical_type key_type = duckdb_vector_get_column_type(keys_child);
                duckdb_logical_type value_type = duckdb_vector_get_column_type(values_child);

                walk_account(w, 2 + (entry.length > 0 ? entry.length - 1 : 0),
                             QDX_DUCKDB_JSON_NODE_BYTES + QDX_DUCKDB_JSON_ALLOC_BYTES);
                if (!w->measure || w->sink != w->main) {
                    sink_puts(w->sink, "{");
                }
                if (top + 1 >= QDX_DUCKDB_WALK_STACK) {
                    w->failed = 1;
                    duckdb_destroy_logical_type(&key_type);
                    duckdb_destroy_logical_type(&value_type);
                    node_clear(&node);
                    goto done;
                }
                top++;
                stack[top].kind = FRAME_MAP;
                stack[top].depth = node.depth + 1;
                stack[top].index = 0;
                stack[top].count = entry.length;
                stack[top].keys_child = keys_child;
                stack[top].values_child = values_child;
                stack[top].key_type = key_type;
                stack[top].value_type = value_type;
                stack[top].map_base = entry.offset;
                stack[top].value_waits = 0;
                node_clear(&node);
                break;
            }
            default: {
                struct qdx_leaf leaf;

                if (leaf_text(node.vec, node.row, node.type, node.ltype, &leaf, small, sizeof(small)) != 0) {
                    w->failed = 1;
                    node_clear(&node);
                    goto done;
                }
                walk_leaf(w, &leaf);
                node_clear(&node);
                break;
            }
            }
        }
        if (walk_over(w)) {
            goto done;
        }
        /* On to the next value: the next one inside the innermost container not yet done. */
        for (;;) {
            struct qdx_frame *f;

            if (top < 0) {
                goto done;
            }
            f = &stack[top];
            if (f->kind == FRAME_LIST) {
                int spelling = !w->measure || w->sink != w->main;

                if (f->child_row < f->child_row_end) {
                    if (spelling && f->index > 0) {
                        sink_puts(w->sink, ",");
                    }
                    node.vec = f->child;
                    node.row = f->child_row;
                    node.type = duckdb_get_type_id(f->child_type);
                    node.ltype = f->child_type;
                    node.owned = 0;
                    node.depth = f->depth;
                    f->child_row++;
                    f->index++;
                    break;
                }
                if (spelling) {
                    sink_puts(w->sink, "]");
                }
            } else if (f->kind == FRAME_STRUCT) {
                int spelling = !w->measure || w->sink != w->main;

                if (f->index < f->count) {
                    duckdb_vector child = duckdb_struct_vector_get_child(f->vec, f->index);
                    duckdb_logical_type ctype = duckdb_vector_get_column_type(child);

                    if (spelling) {
                        char *name = duckdb_struct_type_child_name(f->type, f->index);

                        if (name == NULL) {
                            w->failed = 1;
                            duckdb_destroy_logical_type(&ctype);
                            goto done;
                        }
                        if (f->index > 0) {
                            sink_puts(w->sink, ",");
                        }
                        sink_json_string(w->sink, name, strlen(name));
                        sink_puts(w->sink, ":");
                        duckdb_free(name);
                    }
                    node.vec = child;
                    node.row = f->row;
                    node.type = duckdb_get_type_id(ctype);
                    node.ltype = ctype;
                    node.owned = 1;
                    node.depth = f->depth;
                    f->index++;
                    break;
                }
                if (spelling) {
                    sink_puts(w->sink, "}");
                }
            } else if (f->kind == FRAME_MAP) {
                int spelling = !w->measure || w->sink != w->main;

                if (f->value_waits) {
                    /* The value of the entry whose key was just spelled. */
                    node.vec = f->values_child;
                    node.row = f->map_base + f->index - 1;
                    node.type = duckdb_get_type_id(f->value_type);
                    node.ltype = f->value_type;
                    node.owned = 0;
                    node.depth = f->depth;
                    f->value_waits = 0;
                    break;
                }
                if (f->index < f->count) {
                    idx_t key_row = f->map_base + f->index;
                    duckdb_type key_type = duckdb_get_type_id(f->key_type);

                    if (spelling) {
                        if (f->index > 0) {
                            sink_puts(w->sink, ",");
                        }
                    }
                    walk_account(w, 0, QDX_DUCKDB_JSON_ENTRY_BYTES);
                    if (key_type == DUCKDB_TYPE_VARCHAR || key_type == DUCKDB_TYPE_STRING_LITERAL) {
                        const uint8_t *ptr;
                        size_t len;

                        /* A string key is spelled as the string it is, and counts as a value. */
                        string_at(f->keys_child, key_row, &ptr, &len);
                        w->size.elements += 1;
                        walk_account(w, escaped_len(ptr, len) + 3,
                                     QDX_DUCKDB_JSON_NODE_BYTES + QDX_DUCKDB_JSON_ALLOC_BYTES + len);
                        if (spelling) {
                            sink_json_string(w->sink, ptr, len);
                            sink_puts(w->sink, ":");
                        }
                        f->index++;
                        f->value_waits = 1;
                        continue;
                    }
                    /* A key that is not a string: its JSON, spelled into a scratch, quoted into its place. */
                    if (s->scratch == NULL) {
                        s->scratch = (uint8_t *)malloc(QDX_DUCKDB_MAX_CELL_BYTES);
                        if (s->scratch == NULL) {
                            w->failed = 1;
                            goto done;
                        }
                    }
                    if (top + 1 >= QDX_DUCKDB_WALK_STACK) {
                        w->failed = 1;
                        goto done;
                    }
                    top++;
                    stack[top].kind = FRAME_KEY;
                    stack[top].parent = w->sink;
                    sink_init(&w->scratch, s->scratch, QDX_DUCKDB_MAX_CELL_BYTES);
                    w->sink = &w->scratch;
                    node.vec = f->keys_child;
                    node.row = key_row;
                    node.type = key_type;
                    node.ltype = f->key_type;
                    node.owned = 0;
                    node.depth = f->depth;
                    f->index++;
                    f->value_waits = 1;
                    break;
                }
                if (spelling) {
                    sink_puts(w->sink, "}");
                }
            } else {
                /* The key is spelled: quote it into its place. Its own JSON was counted and
                 * spelled as it was visited; what the quotes and the colon add is counted here. */
                size_t spelled = w->scratch.len < QDX_DUCKDB_MAX_CELL_BYTES ? w->scratch.len : QDX_DUCKDB_MAX_CELL_BYTES;

                w->sink = f->parent;
                if (w->scratch.stopped) {
                    w->failed = 1;
                    goto done;
                }
                walk_account(w, escaped_len(s->scratch, spelled) - spelled + 3,
                             QDX_DUCKDB_JSON_NODE_BYTES + QDX_DUCKDB_JSON_ALLOC_BYTES);
                if (!w->measure) {
                    sink_puts(w->sink, "\"");
                    sink_json_body(w->sink, s->scratch, spelled);
                    sink_puts(w->sink, "\":");
                }
            }
            /* The frame is done. */
            frame_clear(f);
            top--;
            if (walk_over(w)) {
                goto done;
            }
        }
        if (walk_over(w)) {
            goto done;
        }
    }
done:
    /* Ending inside a key means the key never closed: its JSON did not fit a cell. */
    if (w->sink != w->main) {
        w->failed = 1;
    }
    if (w->failed) {
        rc = -1;
    }
    while (top >= 0) {
        frame_clear(&stack[top]);
        top--;
    }
    node_clear(&node);
    return rc;
}

/* Measures the composite cell of column `col`, row `row`, and keeps what it found for the copy that follows. */
static int measure_composite(struct qdx_duckdb_stmt *s, idx_t col, idx_t row)
{
    struct qdx_walk w;
    struct qdx_node root;
    int rc;

    memset(&w, 0, sizeof(w));
    w.measure = 1;
    root.vec = s->cols[col].vec;
    root.row = row;
    root.type = s->cols[col].type;
    /* The column's own type, which lives as long as the result: borrowed, never destroyed. */
    root.ltype = s->cols[col].ltype;
    root.owned = 0;
    root.depth = 1;
    rc = walk_composite(s, root, &w);
    s->cache = w.size;
    s->cache.fits = rc == 0 && w.size.text_bytes <= QDX_DUCKDB_MAX_CELL_BYTES && w.size.tree_bytes <= QDX_DUCKDB_MAX_CELL_BYTES &&
                    w.size.elements <= QDX_DUCKDB_MAX_COMPOSITE_ELEMENTS && w.size.depth <= QDX_DUCKDB_MAX_JSON_DEPTH;
    s->cache_valid = 1;
    s->cache_col = col;
    s->cache_row = row;
    return rc;
}

/* Spells the composite cell of column `col`, row `row` as JSON into `out`, at most `out_cap` bytes of it. */
static int64_t spell_composite(struct qdx_duckdb_stmt *s, idx_t col, idx_t row, uint8_t *out, size_t out_cap)
{
    struct qdx_walk w;
    struct qdx_node root;
    int64_t spelled;

    memset(&w, 0, sizeof(w));
    w.measure = 0;
    w.main = &w.out;
    sink_init(w.main, out, out_cap);
    w.sink = w.main;
    root.vec = s->cols[col].vec;
    root.row = row;
    root.type = s->cols[col].type;
    root.ltype = s->cols[col].ltype;
    root.owned = 0;
    root.depth = 1;
    if (walk_composite(s, root, &w) != 0) {
        return -1;
    }
    spelled = w.out.len < out_cap ? (int64_t)w.out.len : (int64_t)out_cap;
    return spelled;
}

/* ---------------------------------------------------------------------- */
/* Cells                                                                   */
/* ---------------------------------------------------------------------- */

static int cell_bounds(const struct qdx_duckdb_stmt *s, int col, idx_t row)
{
    return s->chunk != NULL && col >= 0 && (idx_t)col < s->ncols && row < s->chunk_rows;
}

/* The spelled text of a cell of a kind that is handed over as text, and its length. */
static int cell_leaf(const struct qdx_duckdb_stmt *s, int col, idx_t row, struct qdx_leaf *leaf, char *small, size_t small_cap)
{
    const struct qdx_duckdb_col *column = &s->cols[col];

    return leaf_text(column->vec, (idx_t)row, column->type, column->ltype, leaf, small, small_cap);
}

/* How a cell is handed over (a `QDX_DUCKDB_CELL_*` kind); `QDX_DUCKDB_CELL_NULL` for a NULL or a cell that is not there. */
int qdx_duckdb_cell_kind(uint64_t stmt, int col, int64_t row)
{
    struct qdx_duckdb_stmt *s = stmt_of(stmt);
    struct qdx_duckdb_col *column;
    void *data;
    idx_t r;

    if (s == NULL || row < 0 || !cell_bounds(s, col, (idx_t)row)) {
        return QDX_DUCKDB_CELL_NULL;
    }
    column = &s->cols[col];
    r = (idx_t)row;
    if (!row_valid_col(column, r)) {
        return QDX_DUCKDB_CELL_NULL;
    }
    data = column->data;
    switch (column->kind) {
    case QDX_DUCKDB_CELL_INT:
        /* An integer wider than a cell keeps is handed over as its digits. */
        switch (column->type) {
        case DUCKDB_TYPE_UBIGINT:
            if (((const uint64_t *)data)[r] > (uint64_t)INT64_MAX) {
                return QDX_DUCKDB_CELL_DECIMAL;
            }
            break;
        case DUCKDB_TYPE_HUGEINT: {
            int64_t small;

            if (!hugeint_fits_i64(((const duckdb_hugeint *)data)[r], &small)) {
                return QDX_DUCKDB_CELL_DECIMAL;
            }
            break;
        }
        case DUCKDB_TYPE_UHUGEINT: {
            int64_t small;

            if (!uhugeint_fits_i64(((const duckdb_uhugeint *)data)[r], &small)) {
                return QDX_DUCKDB_CELL_DECIMAL;
            }
            break;
        }
        default:
            break;
        }
        return QDX_DUCKDB_CELL_INT;
    case QDX_DUCKDB_CELL_TEXT:
        if (column->type == DUCKDB_TYPE_VARCHAR || column->type == DUCKDB_TYPE_STRING_LITERAL) {
            const uint8_t *ptr;
            size_t len;

            string_at(column->vec, r, &ptr, &len);
            /* Text that is not UTF-8 is handed over as bytes, as the column holds it. */
            if (!valid_utf8(ptr, len)) {
                return QDX_DUCKDB_CELL_BYTES;
            }
        }
        return QDX_DUCKDB_CELL_TEXT;
    default:
        return column->kind;
    }
}

/* The integer in a BOOL or INT cell (a boolean as 0 or 1). */
int64_t qdx_duckdb_cell_int(uint64_t stmt, int col, int64_t row)
{
    struct qdx_duckdb_stmt *s = stmt_of(stmt);
    struct qdx_duckdb_col *column;
    void *data;
    idx_t r;

    if (s == NULL || row < 0 || !cell_bounds(s, col, (idx_t)row)) {
        return 0;
    }
    column = &s->cols[col];
    r = (idx_t)row;
    if (!row_valid_col(column, r)) {
        return 0;
    }
    data = column->data;
    switch (column->type) {
    case DUCKDB_TYPE_BOOLEAN:
        return ((const bool *)data)[r] ? 1 : 0;
    case DUCKDB_TYPE_TINYINT:
        return ((const int8_t *)data)[r];
    case DUCKDB_TYPE_SMALLINT:
        return ((const int16_t *)data)[r];
    case DUCKDB_TYPE_INTEGER:
        return ((const int32_t *)data)[r];
    case DUCKDB_TYPE_BIGINT:
    case DUCKDB_TYPE_INTEGER_LITERAL:
        return ((const int64_t *)data)[r];
    case DUCKDB_TYPE_UTINYINT:
        return (int64_t)((const uint8_t *)data)[r];
    case DUCKDB_TYPE_USMALLINT:
        return (int64_t)((const uint16_t *)data)[r];
    case DUCKDB_TYPE_UINTEGER:
        return (int64_t)((const uint32_t *)data)[r];
    case DUCKDB_TYPE_UBIGINT:
        return (int64_t)((const uint64_t *)data)[r];
    case DUCKDB_TYPE_HUGEINT: {
        int64_t small;

        return hugeint_fits_i64(((const duckdb_hugeint *)data)[r], &small) ? small : 0;
    }
    case DUCKDB_TYPE_UHUGEINT: {
        int64_t small;

        return uhugeint_fits_i64(((const duckdb_uhugeint *)data)[r], &small) ? small : 0;
    }
    default:
        return 0;
    }
}

/* The number in a FLOAT cell. */
double qdx_duckdb_cell_double(uint64_t stmt, int col, int64_t row)
{
    struct qdx_duckdb_stmt *s = stmt_of(stmt);
    struct qdx_duckdb_col *column;
    idx_t r;

    if (s == NULL || row < 0 || !cell_bounds(s, col, (idx_t)row)) {
        return 0.0;
    }
    column = &s->cols[col];
    r = (idx_t)row;
    if (!row_valid_col(column, r)) {
        return 0.0;
    }
    if (column->type == DUCKDB_TYPE_FLOAT) {
        return (double)((const float *)column->data)[r];
    }
    if (column->type == DUCKDB_TYPE_DOUBLE) {
        return ((const double *)column->data)[r];
    }
    return 0.0;
}

/*
 * The bytes of the cell's content, known before any of it is copied: what the
 * caller charges against its byte budget. A composite is measured first, by a
 * walk that builds nothing; negative when that walk failed.
 */
int64_t qdx_duckdb_cell_len(uint64_t stmt, int col, int64_t row)
{
    struct qdx_duckdb_stmt *s = stmt_of(stmt);
    struct qdx_leaf leaf;
    char small[QDX_DUCKDB_MAX_TEXT];
    int kind;

    if (s == NULL) {
        return -1;
    }
    kind = qdx_duckdb_cell_kind(stmt, col, row);
    switch (kind) {
    case QDX_DUCKDB_CELL_NULL:
    case QDX_DUCKDB_CELL_BOOL:
    case QDX_DUCKDB_CELL_INT:
    case QDX_DUCKDB_CELL_FLOAT:
        return 0;
    case QDX_DUCKDB_CELL_BYTES:
    case QDX_DUCKDB_CELL_JSON: {
        const uint8_t *ptr;
        size_t len;

        string_at(s->cols[col].vec, (idx_t)row, &ptr, &len);
        return (int64_t)len;
    }
    case QDX_DUCKDB_CELL_DECIMAL:
    case QDX_DUCKDB_CELL_TEXT:
    case QDX_DUCKDB_CELL_TIMESTAMP:
    case QDX_DUCKDB_CELL_UUID:
        if (cell_leaf(s, col, (idx_t)row, &leaf, small, sizeof(small)) != 0) {
            return -1;
        }
        /* A BIT spells more digits than the bytes it is kept in. */
        return leaf.as_string == 3 ? (int64_t)leaf.digits : (int64_t)leaf.len;
    case QDX_DUCKDB_CELL_COMPOSITE:
        if (s->cache_valid && s->cache_col == (idx_t)col && s->cache_row == (idx_t)row) {
            return (int64_t)s->cache.text_bytes;
        }
        if (measure_composite(s, (idx_t)col, (idx_t)row) != 0) {
            return -1;
        }
        return (int64_t)s->cache.text_bytes;
    default:
        return -1;
    }
}

/* Whether a composite cell is kept as a JSON tree (1) or as its cut text (0); 1 for any other cell. */
int qdx_duckdb_cell_fits(uint64_t stmt, int col, int64_t row)
{
    struct qdx_duckdb_stmt *s = stmt_of(stmt);

    if (s == NULL || !cell_bounds(s, col, (idx_t)row)) {
        return 1;
    }
    if (qdx_duckdb_cell_kind(stmt, col, row) != QDX_DUCKDB_CELL_COMPOSITE) {
        return 1;
    }
    if (qdx_duckdb_cell_len(stmt, col, row) < 0) {
        return 0;
    }
    return s->cache.fits;
}

/* The memory the JSON tree of a composite cell takes, by estimate, as its last measure found it; 0 for any other cell. */
int64_t qdx_duckdb_cell_tree_bytes(uint64_t stmt, int col, int64_t row)
{
    struct qdx_duckdb_stmt *s = stmt_of(stmt);

    if (s == NULL || !cell_bounds(s, col, (idx_t)row)) {
        return 0;
    }
    if (qdx_duckdb_cell_kind(stmt, col, row) != QDX_DUCKDB_CELL_COMPOSITE) {
        return 0;
    }
    if (qdx_duckdb_cell_len(stmt, col, row) < 0) {
        return 0;
    }
    return (int64_t)s->cache.tree_bytes;
}

/*
 * Copies at most `out_cap` bytes of the cell's content to `out` and returns
 * the value's whole length, so a caller can tell that it cut some. A composite
 * is spelled as its JSON text, into the room there is and no more.
 */
int64_t qdx_duckdb_cell_copy(uint64_t stmt, int col, int64_t row, uint8_t *out, size_t out_cap)
{
    struct qdx_duckdb_stmt *s = stmt_of(stmt);
    struct qdx_leaf leaf;
    char small[QDX_DUCKDB_MAX_TEXT];
    int kind;

    if (s == NULL) {
        return -1;
    }
    kind = qdx_duckdb_cell_kind(stmt, col, row);
    switch (kind) {
    case QDX_DUCKDB_CELL_NULL:
    case QDX_DUCKDB_CELL_BOOL:
    case QDX_DUCKDB_CELL_INT:
    case QDX_DUCKDB_CELL_FLOAT:
        return 0;
    case QDX_DUCKDB_CELL_BYTES:
    case QDX_DUCKDB_CELL_JSON: {
        const uint8_t *ptr;
        size_t len;

        string_at(s->cols[col].vec, (idx_t)row, &ptr, &len);
        copy_out(out, out_cap, ptr, len);
        return (int64_t)len;
    }
    case QDX_DUCKDB_CELL_DECIMAL:
    case QDX_DUCKDB_CELL_TEXT:
    case QDX_DUCKDB_CELL_TIMESTAMP:
    case QDX_DUCKDB_CELL_UUID:
        if (cell_leaf(s, col, (idx_t)row, &leaf, small, sizeof(small)) != 0) {
            return -1;
        }
        if (leaf.as_string == 3) {
            /* A BIT: its digits, as many as fit. */
            spell_bit(leaf.ptr, leaf.len, (char *)out, out_cap);
            return (int64_t)leaf.digits;
        }
        copy_out(out, out_cap, leaf.ptr, leaf.len);
        return (int64_t)leaf.len;
    case QDX_DUCKDB_CELL_COMPOSITE:
        return spell_composite(s, (idx_t)col, (idx_t)row, out, out_cap);
    default:
        return -1;
    }
}
