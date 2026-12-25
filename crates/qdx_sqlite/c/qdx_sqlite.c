/*
 * qdx_sqlite.c - SQLite shim for the `qdx.sqlite` Blood package.
 *
 * Every export is a thin wrapper over the system SQLite library. The shim owns
 * each connection and each prepared statement; Blood only ever holds them as
 * opaque u64 handles and releases them with `qdx_sqlite_close` and
 * `qdx_sqlite_finalize`, so nothing is left behind when a driver is closed.
 *
 * The security invariants of the package are enforced HERE, on the engine side,
 * so no caller can skip them. Every connection is opened with the defensive
 * switch on, the trusted-schema switch off and extension loading off, with no
 * database attachable (SQLITE_LIMIT_ATTACHED = 0), a value bound to twice the
 * cell cap (SQLITE_LIMIT_LENGTH = 2 MiB + 1), a row bound to 256 columns
 * (SQLITE_LIMIT_COLUMN) and the engine heap bound to 64 MiB (PRAGMA
 * hard_heap_limit). All of these are re-asserted and read back at the start of
 * EVERY call (`qdx_sqlite_begin_call`), together with the mode of the call
 * (`PRAGMA query_only` for a readonly call), and a call that outlives its
 * deadline is interrupted by the progress handler, or given up on by the busy
 * handler when it waits for a lock.
 *
 * One bound depends on how the engine was built. SQLite never enforces a heap
 * limit on an engine compiled with DEFAULT_MEMSTATUS=0, which keeps no memory
 * accounting; `PRAGMA hard_heap_limit` reads back 0 there whatever one sets,
 * and the macOS system library is built that way. The PRAGMA is put on for
 * every call all the same (it binds on any engine that can take it), and where
 * the engine has accounting it must read back as set or the connection is
 * refused. `qdx_sqlite_heap_enforced` says which of the two it is.
 *
 * Functions return QDX_SQLITE_OK (0) on success and a negative QDX_SQLITE_E_*
 * code on failure, writing a NUL-terminated description into the `err` buffer
 * when there is one. `qdx_sqlite_step` returns QDX_SQLITE_ROW (1) for a row,
 * QDX_SQLITE_DONE (0) once the statement is finished, and negative on failure.
 * Slices arrive as a pointer and a length, and are never NUL-terminated.
 *
 * Blood declares these in `extern service qdx.sqlite.Engine` (src/ffi.blood).
 */

#define _DARWIN_C_SOURCE 1
#define _POSIX_C_SOURCE 200809L

#include <sqlite3.h>

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum {
    QDX_SQLITE_OK = 0,
    QDX_SQLITE_E_ARG = -1,
    QDX_SQLITE_E_TIMEOUT = -2,
    QDX_SQLITE_E_SQLITE = -3,
    QDX_SQLITE_E_REFUSED = -4,
    QDX_SQLITE_E_CLOSED = -5
};

/*
 * The limits, mirroring the constants of `conn.blood`.
 */
#define QDX_SQLITE_MAX_CELL_BYTES (1024 * 1024)
/* Still enough for per-cell truncation over QDX_SQLITE_MAX_CELL_BYTES. */
#define QDX_SQLITE_MAX_LENGTH (2 * QDX_SQLITE_MAX_CELL_BYTES + 1)
#define QDX_SQLITE_MAX_COLUMNS 256
#define QDX_SQLITE_HARD_HEAP_LIMIT_NUM 67108864
#define QDX_SQLITE_HARD_HEAP_LIMIT "67108864"
/*
 * An engine compiled this way keeps no memory accounting, and SQLite documents
 * that its heap limits are then never enforced: `PRAGMA hard_heap_limit` reads
 * back 0 whatever one sets. The macOS system library is built this way.
 */
#define QDX_SQLITE_NO_MEMSTATS "DEFAULT_MEMSTATUS=0"
#define QDX_SQLITE_NO_ATTACHED 0
/* The progress handler looks at the clock once per this many VM instructions. */
#define QDX_SQLITE_PROGRESS_OPS 1000
/* How long the busy handler waits before it looks at the deadline again. */
#define QDX_SQLITE_BUSY_POLL_MS 10
/* Waits a call that is bounded by no deadline may spend on a lock. */
#define QDX_SQLITE_MAX_UNBOUNDED_WAITS 100
#define QDX_SQLITE_MAX_PATH 4096
#define QDX_SQLITE_MAGIC UINT64_C(0x71647873716c6974)

struct qdx_sqlite_conn {
    uint64_t magic;
    sqlite3 *db;
    int opened_read_only;
    int in_call;
    int timed_out;
    int unbounded_waits;
    /* True when this engine has memory accounting, and so can hold a hard heap limit. */
    int heap_enforced;
    /* Monotonic instant the running call must end by; only read while in_call. */
    uint64_t deadline_ns;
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

static int fail(struct qdx_sqlite_conn *c, uint8_t *err, size_t cap, const char *fmt, ...)
{
    va_list ap;

    (void)c;
    if (err != NULL && cap > 0) {
        va_start(ap, fmt);
        (void)vsnprintf((char *)err, cap, fmt, ap);
        va_end(ap);
        err[cap - 1] = '\0';
    }
    return QDX_SQLITE_E_SQLITE;
}

static struct qdx_sqlite_conn *conn_of(uint64_t handle)
{
    struct qdx_sqlite_conn *c = (struct qdx_sqlite_conn *)(uintptr_t)handle;

    if (c == NULL || c->magic != QDX_SQLITE_MAGIC || c->db == NULL) {
        return NULL;
    }
    return c;
}

static sqlite3_stmt *stmt_of(uint64_t handle)
{
    return handle == 0 ? NULL : (sqlite3_stmt *)(uintptr_t)handle;
}

static int closed_err(uint8_t *err, size_t cap)
{
    set_err(err, cap, "the SQLite connection is closed");
    return QDX_SQLITE_E_CLOSED;
}

/* True once the clock has reached the deadline of the running call. */
static int deadline_passed(struct qdx_sqlite_conn *c)
{
    return c->in_call && now_ns() >= c->deadline_ns;
}

static int timeout_err(uint8_t *err, size_t cap)
{
    set_err(err, cap, "the statement did not finish before its deadline");
    return QDX_SQLITE_E_TIMEOUT;
}

/*
 * A connection that is fit for a call: open, with a call running on it, and
 * before its deadline.
 */
static int check_call(struct qdx_sqlite_conn *c, uint8_t *err, size_t cap)
{
    if (c == NULL) {
        return closed_err(err, cap);
    }
    if (!c->in_call) {
        set_err(err, cap, "no call is running on the SQLite connection");
        return QDX_SQLITE_E_ARG;
    }
    if (deadline_passed(c)) {
        c->timed_out = 1;
        return timeout_err(err, cap);
    }
    return QDX_SQLITE_OK;
}

/* Interrupts the statement that is running once the deadline of the call passes. */
static int on_progress(void *ctx)
{
    struct qdx_sqlite_conn *c = (struct qdx_sqlite_conn *)ctx;

    if (deadline_passed(c)) {
        c->timed_out = 1;
        return 1;
    }
    return 0;
}

static void pause_ms(long ms)
{
    struct timespec want;
    struct timespec left;

    want.tv_sec = 0;
    want.tv_nsec = ms * 1000000L;
    while (nanosleep(&want, &left) == -1 && errno == EINTR) {
        want = left;
    }
}

/*
 * Waits for a lock held by another connection until the deadline of the running
 * call, and no longer. A call bounded by no deadline (closing the connection)
 * gives up after QDX_SQLITE_MAX_UNBOUNDED_WAITS polls.
 */
static int on_busy(void *ctx, int count)
{
    struct qdx_sqlite_conn *c = (struct qdx_sqlite_conn *)ctx;

    (void)count;
    if (c->in_call) {
        if (deadline_passed(c)) {
            c->timed_out = 1;
            return 0;
        }
    } else if (c->unbounded_waits >= QDX_SQLITE_MAX_UNBOUNDED_WAITS) {
        return 0;
    } else {
        c->unbounded_waits++;
    }
    pause_ms(QDX_SQLITE_BUSY_POLL_MS);
    if (c->in_call && deadline_passed(c)) {
        c->timed_out = 1;
        return 0;
    }
    return 1;
}

/*
 * The qdx error for an engine failure. An operation SQLite gave up because it
 * was interrupted, or a lock it could not get before the deadline, is reported
 * as the timeout it was; anything else keeps SQLite's own words.
 */
static int fail_sqlite(struct qdx_sqlite_conn *c, uint8_t *err, size_t cap)
{
    int code = sqlite3_extended_errcode(c->db);
    int primary = code & 0xff;
    const char *msg;

    if (c->timed_out
        && (primary == SQLITE_INTERRUPT || primary == SQLITE_BUSY || primary == SQLITE_LOCKED)) {
        return timeout_err(err, cap);
    }
    msg = sqlite3_errmsg(c->db);
    set_err(err, cap, "%s", msg != NULL ? msg : "SQLite reported no error message");
    return QDX_SQLITE_E_SQLITE;
}

/* Runs a NUL-terminated statement of the driver's own, which answers no rows. */
static int run_simple(struct qdx_sqlite_conn *c, const char *sql)
{
    return sqlite3_exec(c->db, sql, NULL, NULL, NULL) == SQLITE_OK ? QDX_SQLITE_OK : -1;
}

/* The whole number in the first cell of a statement of the driver's own that answers one row. */
static int scalar_int(struct qdx_sqlite_conn *c, const char *sql, int64_t *out)
{
    sqlite3_stmt *s = NULL;
    int rc;

    *out = 0;
    rc = sqlite3_prepare_v2(c->db, sql, -1, &s, NULL);
    if (rc != SQLITE_OK) {
        return -1;
    }
    rc = sqlite3_step(s);
    if (rc != SQLITE_ROW) {
        sqlite3_finalize(s);
        return -1;
    }
    *out = sqlite3_column_int64(s, 0);
    rc = sqlite3_finalize(s);
    return rc == SQLITE_OK ? QDX_SQLITE_OK : -1;
}

/*
 * Puts every bound of the connection back on: no database attachable, a value
 * of at most 2 MiB + 1, a row of at most 256 columns, and 64 MiB of engine heap.
 */
static int harden_limits(struct qdx_sqlite_conn *c, uint8_t *err, size_t cap)
{
    /* No second database can ever be attached: ATTACH, and the one VACUUM INTO
     * makes for its copy, are refused by the engine from here on. */
    if (sqlite3_limit(c->db, SQLITE_LIMIT_ATTACHED, QDX_SQLITE_NO_ATTACHED) < 0) {
        return fail(c, err, cap, "SQLite could not set its attached-database limit");
    }
    /* The engine runs inside qdx's own process, so a value it builds is qdx's
     * memory: cap each value at 2 MiB (still enough for per-cell truncation over
     * the 1 MiB a cell may keep). */
    if (sqlite3_limit(c->db, SQLITE_LIMIT_LENGTH, QDX_SQLITE_MAX_LENGTH) < 0) {
        return fail(c, err, cap, "SQLite could not set its value length limit");
    }
    /* No row is wider than 256 columns: its cells are copied out one by one as
     * it is decoded, so the engine is not asked for a row of its default 2,000. */
    if (sqlite3_limit(c->db, SQLITE_LIMIT_COLUMN, QDX_SQLITE_MAX_COLUMNS) < 0) {
        return fail(c, err, cap, "SQLite could not set its column limit");
    }
    /* The engine heap, at 64 MiB so a wide row cannot allocate gigabytes. The
     * PRAGMA is put on whatever the engine: where it has no memory accounting
     * this is the one bound it cannot take, which `limits_hold` knows. */
    if (run_simple(c, "PRAGMA hard_heap_limit = " QDX_SQLITE_HARD_HEAP_LIMIT ";") != QDX_SQLITE_OK) {
        return fail(c, err, cap, "SQLite could not set its hard heap limit: %s", sqlite3_errmsg(c->db));
    }
    return QDX_SQLITE_OK;
}

/* True when the engine was built with exactly the compile option `option` ("NAME=value"). */
static int compiled_with(sqlite3 *db, const char *option)
{
    int i;

    (void)db;
    for (i = 0;; i++) {
        const char *got = sqlite3_compileoption_get(i);
        if (got == NULL) {
            return 0;
        }
        if (strcmp(got, option) == 0) {
            return 1;
        }
    }
}

/*
 * True when every bound of the connection is still exactly what was put on.
 * `offending` names the first one that is not. The heap limit is looked at on
 * an engine that has memory accounting only: on one built without it the PRAGMA
 * is still put on, but there is nothing there to read back.
 */
static int limits_hold(struct qdx_sqlite_conn *c, const char **offending)
{
    int64_t heap = 0;

    if (sqlite3_limit(c->db, SQLITE_LIMIT_ATTACHED, -1) != QDX_SQLITE_NO_ATTACHED) {
        *offending = "the attached-database limit";
        return 0;
    }
    if (sqlite3_limit(c->db, SQLITE_LIMIT_LENGTH, -1) != QDX_SQLITE_MAX_LENGTH) {
        *offending = "the value length limit";
        return 0;
    }
    if (sqlite3_limit(c->db, SQLITE_LIMIT_COLUMN, -1) != QDX_SQLITE_MAX_COLUMNS) {
        *offending = "the column limit";
        return 0;
    }
    if (c->heap_enforced
        && (scalar_int(c, "PRAGMA hard_heap_limit", &heap) != QDX_SQLITE_OK
            || heap != QDX_SQLITE_HARD_HEAP_LIMIT_NUM)) {
        *offending = "the hard heap limit";
        return 0;
    }
    return 1;
}

/* The value of `PRAGMA query_only` as the engine holds it (0 or 1), or -1. */
static int64_t query_only(struct qdx_sqlite_conn *c)
{
    int64_t value = 0;

    if (scalar_int(c, "PRAGMA query_only", &value) != QDX_SQLITE_OK) {
        return -1;
    }
    return value;
}

/* Ends a transaction left open on the connection, best effort. */
static int rollback_if_open(struct qdx_sqlite_conn *c)
{
    int rc;

    if (sqlite3_get_autocommit(c->db)) {
        return QDX_SQLITE_OK;
    }
    rc = sqlite3_exec(c->db, "ROLLBACK", NULL, NULL, NULL);
    return rc == SQLITE_OK || sqlite3_get_autocommit(c->db) ? QDX_SQLITE_OK : -1;
}

static void discard(struct qdx_sqlite_conn *c)
{
    sqlite3_stmt *stmt;

    while ((stmt = sqlite3_next_stmt(c->db, NULL)) != NULL) {
        sqlite3_finalize(stmt);
    }
    sqlite3_close_v2(c->db);
    c->magic = 0;
    c->db = NULL;
    free(c);
}

/* ---------------------------------------------------------------------- */
/* Connection                                                              */
/* ---------------------------------------------------------------------- */

/*
 * Opens the database file `path` (a plain file name, or `:memory:` for a
 * private in-memory database): read-only when `read_only` is set, and
 * read-write (creating the file if it does not exist) otherwise.
 *
 * The file is never opened as a SQLite `file:` URI, so none of SQLite's own URI
 * parameters (`vfs`, `mode`, ...) can reach the engine. The connection is
 * handed out only once it is hardened and every bound was read back as set.
 * Writes the handle to `handle`, or `0` with the reason in `err`.
 */
int qdx_sqlite_open(const uint8_t *path, size_t path_len, int read_only,
                    uint64_t *handle, uint8_t *err, size_t err_cap)
{
    struct qdx_sqlite_conn *c;
    char name[QDX_SQLITE_MAX_PATH + 1];
    const char *offending = "";
    int flags;
    int rc;

    if (handle != NULL) {
        *handle = 0;
    }
    if (err != NULL && err_cap > 0) {
        err[0] = '\0';
    }
    if (path == NULL || path_len == 0 || path_len > QDX_SQLITE_MAX_PATH
        || memchr(path, 0, path_len) != NULL || handle == NULL) {
        set_err(err, err_cap, "the SQLite database path is empty, too long, or holds a NUL byte");
        return QDX_SQLITE_E_ARG;
    }
    memcpy(name, path, path_len);
    name[path_len] = '\0';
    c = calloc(1, sizeof(*c));
    if (c == NULL) {
        set_err(err, err_cap, "out of memory");
        return QDX_SQLITE_E_SQLITE;
    }
    c->magic = QDX_SQLITE_MAGIC;
    /* SQLITE_OPEN_URI is deliberately absent. */
    flags = read_only ? SQLITE_OPEN_READONLY : (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE);
    rc = sqlite3_open_v2(name, &c->db, flags, NULL);
    if (rc != SQLITE_OK) {
        const char *msg = c->db != NULL ? sqlite3_errmsg(c->db) : "out of memory";

        set_err(err, err_cap, "SQLite could not open the database: %s", msg != NULL ? msg : "unknown error");
        if (c->db != NULL) {
            sqlite3_close_v2(c->db);
        }
        free(c);
        return QDX_SQLITE_E_SQLITE;
    }
    c->opened_read_only = read_only != 0;
    /* Only an engine with memory accounting can hold the hard heap limit; on one
     * without it the PRAGMA is a no-op that reads back 0, and is still put on. */
    c->heap_enforced = !compiled_with(c->db, QDX_SQLITE_NO_MEMSTATS);
    sqlite3_extended_result_codes(c->db, 1);
    /* A lock held by another connection is waited for until the deadline of the
     * call that wants it, and no longer. */
    sqlite3_busy_handler(c->db, on_busy, c);

    /* The defensive switch turns off the legacy ways of corrupting a database
     * from SQL: writing `sqlite_master` directly, `PRAGMA writable_schema`, and
     * `PRAGMA journal_mode = OFF`. */
    if (sqlite3_db_config(c->db, SQLITE_DBCONFIG_DEFENSIVE, 1, NULL) != SQLITE_OK) {
        set_err(err, err_cap, "SQLite could not harden the connection: it refused its defensive mode");
        discard(c);
        return QDX_SQLITE_E_SQLITE;
    }
    /* Functions and virtual tables that were never security audited may not run
     * from a view, a trigger or a schema expression. */
    if (sqlite3_db_config(c->db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, NULL) != SQLITE_OK) {
        set_err(err, err_cap, "SQLite could not harden the connection: it refused to distrust its schema");
        discard(c);
        return QDX_SQLITE_E_SQLITE;
    }
    /* Loading extensions stays disabled on every connection: nothing here ever
     * turns it on, neither the C API nor the SQL function. An engine built
     * without the loader at all (SQLITE_OMIT_LOAD_EXTENSION, as the macOS system
     * library is) refuses the option, having nothing to switch off; anywhere else
     * a refusal to switch it off is a connection not hardened. */
    rc = sqlite3_db_config(c->db, SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION, 0, NULL);
    if (rc != SQLITE_OK && sqlite3_compileoption_used("SQLITE_OMIT_LOAD_EXTENSION") == 0) {
        set_err(err, err_cap, "SQLite could not harden the connection: it refused to keep extension loading off");
        discard(c);
        return QDX_SQLITE_E_SQLITE;
    }
    /* The engine proves it: a connection on which `load_extension()` can be called is
     * not handed out, whichever way the switch above went. */
    if (run_simple(c, "SELECT load_extension('')") == QDX_SQLITE_OK) {
        set_err(err, err_cap, "SQLite could not harden the connection: load_extension() is authorized");
        discard(c);
        return QDX_SQLITE_E_SQLITE;
    }
    if (harden_limits(c, err, err_cap) != QDX_SQLITE_OK) {
        discard(c);
        return QDX_SQLITE_E_SQLITE;
    }
    if (!limits_hold(c, &offending)) {
        set_err(err, err_cap, "SQLite could not harden the connection: it did not take %s", offending);
        discard(c);
        return QDX_SQLITE_E_SQLITE;
    }
    /* A connection that must not change the database is closed down a second
     * time over: SQLite is also told to refuse every change. */
    if (c->opened_read_only) {
        if (run_simple(c, "PRAGMA query_only = ON") != QDX_SQLITE_OK || query_only(c) != 1) {
            set_err(err, err_cap, "SQLite could not harden the connection: it did not switch to read-only mode");
            discard(c);
            return QDX_SQLITE_E_SQLITE;
        }
    }
    *handle = (uint64_t)(uintptr_t)c;
    return QDX_SQLITE_OK;
}

/* Releases the connection with every statement still open on it. The one release a connection has. */
int qdx_sqlite_close(uint64_t handle)
{
    struct qdx_sqlite_conn *c = conn_of(handle);

    if (c == NULL) {
        return QDX_SQLITE_E_ARG;
    }
    discard(c);
    return QDX_SQLITE_OK;
}

/*
 * Gets the connection ready for a call in `mode`: nothing running for longer
 * than `timeout_ms`, and SQLite confirming every switch.
 *
 * The mode is re-asserted by every call rather than left on the connection, so
 * it is always the one of the call in progress. A connection opened read-only
 * is never put back: it stays `query_only` whatever mode is asked for. The
 * attached-database, length, column and heap limits are put on again rather than
 * trusted to have survived the last call, and a transaction an earlier call
 * failed to end is rolled back. Fails closed (QDX_SQLITE_E_REFUSED) when SQLite
 * does not confirm any of it.
 */
int qdx_sqlite_begin_call(uint64_t handle, int read_only, uint64_t timeout_ms,
                          uint8_t *err, size_t err_cap)
{
    struct qdx_sqlite_conn *c = conn_of(handle);
    const char *offending = "";
    int held_read_only;
    int64_t reported;

    if (c == NULL) {
        return closed_err(err, err_cap);
    }
    if (c->in_call) {
        set_err(err, err_cap, "a call is already running on the SQLite connection");
        return QDX_SQLITE_E_ARG;
    }
    if (rollback_if_open(c) != QDX_SQLITE_OK) {
        set_err(err, err_cap, "SQLite could not roll back the transaction an earlier call left open");
        return QDX_SQLITE_E_REFUSED;
    }
    /* The busy handler is armed before the deadline exists: it must not wait on a lock forever. */
    c->unbounded_waits = 0;
    c->deadline_ns = 0;
    c->timed_out = 0;

    held_read_only = c->opened_read_only || read_only;
    if (run_simple(c, held_read_only ? "PRAGMA query_only = ON" : "PRAGMA query_only = OFF") != QDX_SQLITE_OK) {
        return fail_sqlite(c, err, err_cap);
    }
    reported = query_only(c);
    if (harden_limits(c, err, err_cap) != QDX_SQLITE_OK) {
        return QDX_SQLITE_E_SQLITE;
    }
    if ((reported != 0) != (held_read_only != 0)) {
        set_err(err, err_cap, "SQLite did not switch to %s mode; refusing to run the call",
                held_read_only ? "read-only" : "read-write");
        return QDX_SQLITE_E_REFUSED;
    }
    if (!limits_hold(c, &offending)) {
        set_err(err, err_cap, "SQLite did not take back %s; refusing to run the call", offending);
        return QDX_SQLITE_E_REFUSED;
    }

    c->deadline_ns = now_ns() + timeout_ms * UINT64_C(1000000);
    sqlite3_progress_handler(c->db, QDX_SQLITE_PROGRESS_OPS, on_progress, c);
    c->in_call = 1;
    return QDX_SQLITE_OK;
}

/*
 * Ends the call running on the connection: its deadline is disarmed, so the
 * interrupt can only ever have reached the call it was armed for, and a
 * transaction the call left open is rolled back here and now: it must not hold
 * the database for the next call, which starts afresh.
 */
int qdx_sqlite_end_call(uint64_t handle, uint8_t *err, size_t err_cap)
{
    struct qdx_sqlite_conn *c = conn_of(handle);

    if (c == NULL) {
        return closed_err(err, err_cap);
    }
    if (!c->in_call) {
        return QDX_SQLITE_OK;
    }
    c->in_call = 0;
    c->deadline_ns = 0;
    c->timed_out = 0;
    sqlite3_progress_handler(c->db, 0, NULL, NULL);
    if (rollback_if_open(c) != QDX_SQLITE_OK) {
        return fail(c, err, err_cap, "SQLite could not roll back the transaction the call left open: %s", sqlite3_errmsg(c->db));
    }
    return QDX_SQLITE_OK;
}

/* The current value of the `sqlite3_limit` bound `limit_id`, or -1 when there is no such bound. */
int qdx_sqlite_get_limit(uint64_t handle, int limit_id)
{
    struct qdx_sqlite_conn *c = conn_of(handle);

    if (c == NULL) {
        return -1;
    }
    return sqlite3_limit(c->db, limit_id, -1);
}

/* 1 when the engine was built with memory accounting and so can hold `PRAGMA hard_heap_limit`; 0 otherwise. */
int qdx_sqlite_heap_enforced(uint64_t handle)
{
    struct qdx_sqlite_conn *c = conn_of(handle);

    return c == NULL ? 0 : c->heap_enforced;
}

/* How many rows every statement on the connection has changed, as a running total. */
int64_t qdx_sqlite_total_changes(uint64_t handle)
{
    struct qdx_sqlite_conn *c = conn_of(handle);

    return c == NULL ? 0 : (int64_t)sqlite3_total_changes(c->db);
}

/* 1 when no transaction is open on the connection, 0 when one is. */
int qdx_sqlite_autocommit(uint64_t handle)
{
    struct qdx_sqlite_conn *c = conn_of(handle);

    return c == NULL ? 1 : sqlite3_get_autocommit(c->db);
}

/* ---------------------------------------------------------------------- */
/* Statements                                                              */
/* ---------------------------------------------------------------------- */

/*
 * Runs `sql` to the end, every statement in it, answering no rows: what the
 * driver's own control statements go through (`BEGIN IMMEDIATE`, `COMMIT`,
 * `ROLLBACK`).
 */
int qdx_sqlite_exec(uint64_t handle, const uint8_t *sql, size_t sql_len,
                    uint8_t *err, size_t err_cap)
{
    struct qdx_sqlite_conn *c = conn_of(handle);
    const char *at;
    size_t left;
    int rc;

    rc = check_call(c, err, err_cap);
    if (rc != QDX_SQLITE_OK) {
        return rc;
    }
    if (sql == NULL || sql_len == 0 || sql_len > (size_t)INT_MAX || memchr(sql, 0, sql_len) != NULL) {
        set_err(err, err_cap, "the statement is empty, too long, or holds a NUL byte");
        return QDX_SQLITE_E_ARG;
    }
    at = (const char *)sql;
    left = sql_len;
    while (left > 0) {
        sqlite3_stmt *s = NULL;
        const char *tail = NULL;

        rc = sqlite3_prepare_v2(c->db, at, (int)left, &s, &tail);
        if (rc != SQLITE_OK) {
            sqlite3_finalize(s);
            return fail_sqlite(c, err, err_cap);
        }
        if (s != NULL) {
            do {
                rc = sqlite3_step(s);
            } while (rc == SQLITE_ROW);
            if (rc != SQLITE_DONE) {
                rc = fail_sqlite(c, err, err_cap);
                sqlite3_finalize(s);
                return rc;
            }
            sqlite3_finalize(s);
        }
        if (tail == NULL || (size_t)(tail - at) > left) {
            break;
        }
        left -= (size_t)(tail - at);
        at = tail;
    }
    return QDX_SQLITE_OK;
}

/*
 * Prepares the one statement in `sql` and writes its handle to `stmt`. Text
 * after the first statement, other than whitespace and semicolons, is refused:
 * a caller's batch is split and validated statement by statement before it gets
 * here, so two statements in one text would be one that was never validated on
 * its own.
 */
int qdx_sqlite_prepare(uint64_t handle, const uint8_t *sql, size_t sql_len,
                       uint64_t *stmt, uint8_t *err, size_t err_cap)
{
    struct qdx_sqlite_conn *c = conn_of(handle);
    sqlite3_stmt *s = NULL;
    const char *tail = NULL;
    size_t used;
    size_t i;
    int rc;

    if (stmt != NULL) {
        *stmt = 0;
    }
    rc = check_call(c, err, err_cap);
    if (rc != QDX_SQLITE_OK) {
        return rc;
    }
    if (sql == NULL || stmt == NULL || sql_len == 0 || sql_len > (size_t)INT_MAX
        || memchr(sql, 0, sql_len) != NULL) {
        set_err(err, err_cap, "the statement is empty, too long, or holds a NUL byte");
        return QDX_SQLITE_E_ARG;
    }
    rc = sqlite3_prepare_v2(c->db, (const char *)sql, (int)sql_len, &s, &tail);
    if (rc != SQLITE_OK) {
        sqlite3_finalize(s);
        return fail_sqlite(c, err, err_cap);
    }
    if (s == NULL) {
        set_err(err, err_cap, "the statement is empty");
        return QDX_SQLITE_E_ARG;
    }
    used = (size_t)(tail - (const char *)sql);
    for (i = used; i < sql_len; i++) {
        if (sql[i] != ' ' && sql[i] != '\t' && sql[i] != '\n' && sql[i] != '\r' && sql[i] != ';') {
            sqlite3_finalize(s);
            set_err(err, err_cap, "more than one statement was handed over as one");
            return QDX_SQLITE_E_ARG;
        }
    }
    *stmt = (uint64_t)(uintptr_t)s;
    return QDX_SQLITE_OK;
}

/* Releases a prepared statement. The status of its last step was already reported by `step`. */
int qdx_sqlite_finalize(uint64_t handle, uint64_t stmt)
{
    sqlite3_stmt *s = stmt_of(stmt);

    (void)handle;
    if (s == NULL) {
        return QDX_SQLITE_E_ARG;
    }
    sqlite3_finalize(s);
    return QDX_SQLITE_OK;
}

/* Puts a prepared statement back to its start, without its bound values. */
int qdx_sqlite_reset(uint64_t stmt)
{
    sqlite3_stmt *s = stmt_of(stmt);

    if (s == NULL) {
        return QDX_SQLITE_E_ARG;
    }
    (void)sqlite3_reset(s);
    (void)sqlite3_clear_bindings(s);
    return QDX_SQLITE_OK;
}

/*
 * Advances `stmt` to its next row (QDX_SQLITE_ROW), or to its end
 * (QDX_SQLITE_DONE). A statement that runs past the deadline of the call, or
 * waits for a lock past it, fails QDX_SQLITE_E_TIMEOUT.
 */
int qdx_sqlite_step(uint64_t handle, uint64_t stmt, uint8_t *err, size_t err_cap)
{
    struct qdx_sqlite_conn *c = conn_of(handle);
    sqlite3_stmt *s = stmt_of(stmt);
    int rc;

    rc = check_call(c, err, err_cap);
    if (rc != QDX_SQLITE_OK) {
        return rc;
    }
    if (s == NULL) {
        set_err(err, err_cap, "no statement was handed over to step");
        return QDX_SQLITE_E_ARG;
    }
    rc = sqlite3_step(s);
    if (rc == SQLITE_ROW) {
        return 1;
    }
    if (rc == SQLITE_DONE) {
        return 0;
    }
    return fail_sqlite(c, err, err_cap);
}

/* 1 when the statement changes nothing of the database file, as a SELECT does. */
int qdx_sqlite_stmt_readonly(uint64_t stmt)
{
    sqlite3_stmt *s = stmt_of(stmt);

    return s == NULL ? 1 : sqlite3_stmt_readonly(s);
}

int qdx_sqlite_param_count(uint64_t stmt)
{
    sqlite3_stmt *s = stmt_of(stmt);

    return s == NULL ? -1 : sqlite3_bind_parameter_count(s);
}

static int bind_index(sqlite3_stmt *s, int index)
{
    return s != NULL && index >= 1 && index <= sqlite3_bind_parameter_count(s);
}

int qdx_sqlite_bind_null(uint64_t stmt, int index)
{
    sqlite3_stmt *s = stmt_of(stmt);

    if (!bind_index(s, index)) {
        return QDX_SQLITE_E_ARG;
    }
    return sqlite3_bind_null(s, index) == SQLITE_OK ? QDX_SQLITE_OK : QDX_SQLITE_E_SQLITE;
}

int qdx_sqlite_bind_int64(uint64_t stmt, int index, int64_t value)
{
    sqlite3_stmt *s = stmt_of(stmt);

    if (!bind_index(s, index)) {
        return QDX_SQLITE_E_ARG;
    }
    return sqlite3_bind_int64(s, index, value) == SQLITE_OK ? QDX_SQLITE_OK : QDX_SQLITE_E_SQLITE;
}

int qdx_sqlite_bind_double(uint64_t stmt, int index, double value)
{
    sqlite3_stmt *s = stmt_of(stmt);

    if (!bind_index(s, index)) {
        return QDX_SQLITE_E_ARG;
    }
    return sqlite3_bind_double(s, index, value) == SQLITE_OK ? QDX_SQLITE_OK : QDX_SQLITE_E_SQLITE;
}

/* Binds `text` as a UTF-8 text value; SQLite takes a copy of it (SQLITE_TRANSIENT). */
int qdx_sqlite_bind_text(uint64_t stmt, int index, const uint8_t *text, size_t len)
{
    sqlite3_stmt *s = stmt_of(stmt);

    if (!bind_index(s, index) || (text == NULL && len != 0) || len > (size_t)INT_MAX) {
        return QDX_SQLITE_E_ARG;
    }
    return sqlite3_bind_text(s, index, len != 0 ? (const char *)text : "", (int)len,
                             SQLITE_TRANSIENT) == SQLITE_OK ? QDX_SQLITE_OK : QDX_SQLITE_E_SQLITE;
}

/* Binds `blob` as a BLOB; an empty one is a value, not a NULL. SQLite takes a copy of it. */
int qdx_sqlite_bind_blob(uint64_t stmt, int index, const uint8_t *blob, size_t len)
{
    sqlite3_stmt *s = stmt_of(stmt);

    if (!bind_index(s, index) || (blob == NULL && len != 0) || len > (size_t)INT_MAX) {
        return QDX_SQLITE_E_ARG;
    }
    return sqlite3_bind_blob(s, index, len != 0 ? (const void *)blob : "", (int)len,
                             SQLITE_TRANSIENT) == SQLITE_OK ? QDX_SQLITE_OK : QDX_SQLITE_E_SQLITE;
}

/* ---------------------------------------------------------------------- */
/* Columns                                                                 */
/* ---------------------------------------------------------------------- */

/* How many columns each row of the statement has; 0 for a statement that answers no rows. */
int qdx_sqlite_column_count(uint64_t stmt)
{
    sqlite3_stmt *s = stmt_of(stmt);

    return s == NULL ? -1 : sqlite3_column_count(s);
}

static int column_index(sqlite3_stmt *s, int index)
{
    return s != NULL && index >= 0 && index < sqlite3_column_count(s);
}

/*
 * Copies the name of column `index` to `out` and returns the name's length,
 * which may be more than `out` holds. -1 when there is no such column.
 */
int qdx_sqlite_column_name(uint64_t stmt, int index, uint8_t *out, size_t out_cap)
{
    sqlite3_stmt *s = stmt_of(stmt);
    const char *name;
    size_t len;

    if (!column_index(s, index)) {
        return -1;
    }
    name = sqlite3_column_name(s, index);
    if (name == NULL) {
        return -1;
    }
    len = strlen(name);
    if (len > (size_t)INT_MAX) {
        return -1;
    }
    if (out != NULL && out_cap != 0) {
        memcpy(out, name, len < out_cap ? len : out_cap);
    }
    return (int)len;
}

/*
 * Copies the declared type of column `index` to `out` and returns its length; -1
 * when the column has none (an expression) or does not exist. Returns 0 for an
 * empty declared type.
 */
int qdx_sqlite_column_decltype(uint64_t stmt, int index, uint8_t *out, size_t out_cap)
{
    sqlite3_stmt *s = stmt_of(stmt);
    const char *type;
    size_t len;

    if (!column_index(s, index)) {
        return -1;
    }
    type = sqlite3_column_decltype(s, index);
    if (type == NULL) {
        return -1;
    }
    len = strlen(type);
    if (len > (size_t)INT_MAX) {
        return -1;
    }
    if (out != NULL && out_cap != 0) {
        memcpy(out, type, len < out_cap ? len : out_cap);
    }
    return (int)len;
}

/* The storage class of column `index` of the current row: 1 INTEGER, 2 FLOAT, 3 TEXT, 4 BLOB, 5 NULL; 0 when there is no such column. */
int qdx_sqlite_column_type(uint64_t stmt, int index)
{
    sqlite3_stmt *s = stmt_of(stmt);

    if (!column_index(s, index)) {
        return 0;
    }
    return sqlite3_column_type(s, index);
}

/*
 * The size in bytes of the TEXT or BLOB in column `index`, known before any of
 * it is copied: what the caller charges against its byte budget. Read for a
 * TEXT or BLOB column only; for another storage class it is the length of the
 * value's text form.
 */
int64_t qdx_sqlite_column_bytes(uint64_t stmt, int index)
{
    sqlite3_stmt *s = stmt_of(stmt);

    if (!column_index(s, index)) {
        return -1;
    }
    return (int64_t)sqlite3_column_bytes(s, index);
}

int64_t qdx_sqlite_column_int64(uint64_t stmt, int index)
{
    sqlite3_stmt *s = stmt_of(stmt);

    return column_index(s, index) ? sqlite3_column_int64(s, index) : 0;
}

double qdx_sqlite_column_double(uint64_t stmt, int index)
{
    sqlite3_stmt *s = stmt_of(stmt);

    return column_index(s, index) ? sqlite3_column_double(s, index) : 0.0;
}

/*
 * Copies at most `out_cap` bytes of the TEXT or BLOB in column `index` to `out`
 * and returns the value's whole length, so a caller can tell that it cut some.
 * The value is read in the storage class it has, so nothing is converted.
 */
int64_t qdx_sqlite_column_copy(uint64_t stmt, int index, uint8_t *out, size_t out_cap)
{
    sqlite3_stmt *s = stmt_of(stmt);
    const void *data;
    int type;
    int len;

    if (!column_index(s, index)) {
        return -1;
    }
    type = sqlite3_column_type(s, index);
    if (type != SQLITE_TEXT && type != SQLITE_BLOB) {
        return -1;
    }
    len = sqlite3_column_bytes(s, index);
    if (len < 0) {
        return -1;
    }
    if (len == 0) {
        return 0;
    }
    data = type == SQLITE_TEXT ? (const void *)sqlite3_column_text(s, index) : sqlite3_column_blob(s, index);
    if (data == NULL) {
        return -1;
    }
    if (out != NULL && out_cap != 0) {
        memcpy(out, data, (size_t)len < out_cap ? (size_t)len : out_cap);
    }
    return (int64_t)len;
}
