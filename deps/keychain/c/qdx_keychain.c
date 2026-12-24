/*
 * qdx_keychain.c - macOS Security framework shim for the `qdx.keychain` Blood package.
 *
 * Every export is a thin wrapper over the Security framework's item API for generic
 * passwords. Callers own every input and output buffer, the shim keeps no global state,
 * does no logging, and never turns a secret into a C string: a secret travels as an
 * explicit (pointer, length) pair into a CFDataRef and back out into the caller's buffer.
 *
 * The three operations return the OSStatus they got (0 on success), so nothing is lost on
 * the way. qdx_keychain_classify sorts a status into one of the QDX_KEYCHAIN_E_* causes,
 * and qdx_keychain_error_message copies the OS's own description of that status, which
 * names the status and never an item or its value.
 *
 * On targets without the Security framework every export is a stub: the operations report
 * one status, which classifies as QDX_KEYCHAIN_E_UNAVAILABLE.
 *
 * Blood declares these in `extern service qdx.keychain.Security` (src/security.blood).
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    QDX_KEYCHAIN_OK = 0,
    QDX_KEYCHAIN_E_ARG = -1,          /* a NULL pointer, or a length that does not fit a CFIndex */
    QDX_KEYCHAIN_E_NOT_FOUND = -2,    /* no item is stored under the service and account */
    QDX_KEYCHAIN_E_DENIED = -3,       /* the user refused the request or dismissed the prompt */
    QDX_KEYCHAIN_E_UNAVAILABLE = -4,  /* there is no keychain, or none this process can reach */
    QDX_KEYCHAIN_E_PLATFORM = -5      /* any other refusal by the OS */
};

/* What the stubs report: a value outside every range the Security framework uses. */
#define QDX_KEYCHAIN_STATUS_NO_KEYCHAIN (-65536)

#if defined(__APPLE__)

#include <CoreFoundation/CoreFoundation.h>
#include <Security/SecBase.h>
#include <Security/SecItem.h>

/* Releases `value`, unless it is NULL: this is the one way a CF object leaves the shim. */
static void release(CFTypeRef value)
{
    if (value != NULL) {
        CFRelease(value);
    }
}

/* Whether the `(text, len)` pair can be read: never NULL with bytes to read, and never longer than a CFIndex. */
static int usable(const void *text, size_t len)
{
    return (text != NULL || len == 0) && len <= (size_t)INT32_MAX;
}

/* A CFString holding the `len` UTF-8 bytes of `text`, or NULL. */
static CFStringRef make_string(const uint8_t *text, size_t len)
{
    static const uint8_t empty = 0;

    return CFStringCreateWithBytes(kCFAllocatorDefault, len == 0 ? &empty : text, (CFIndex)len,
                                   kCFStringEncodingUTF8, false);
}

/* A dictionary of the `count` CFTypeRef pairs in `keys` and `values`, or NULL. */
static CFDictionaryRef make_dictionary(const void *keys[], const void *values[], CFIndex count)
{
    return CFDictionaryCreate(kCFAllocatorDefault, keys, values, count,
                              &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
}

/* The query naming the generic password stored under `service` and `account`, or NULL. */
static CFDictionaryRef make_item_query(CFStringRef service, CFStringRef account)
{
    const void *keys[3] = { kSecClass, kSecAttrService, kSecAttrAccount };
    const void *values[3] = { kSecClassGenericPassword, service, account };

    return make_dictionary(keys, values, 3);
}

/*
 * Stores `secret` as the generic password named by `service` and `account`, replacing
 * the value of an item that is already there.
 */
int32_t qdx_keychain_set(const uint8_t *service, size_t service_len,
                         const uint8_t *account, size_t account_len,
                         const uint8_t *secret, size_t secret_len)
{
    static const uint8_t empty = 0;
    CFStringRef service_text = NULL;
    CFStringRef account_text = NULL;
    CFDataRef data = NULL;
    CFDictionaryRef attributes = NULL;
    CFDictionaryRef query = NULL;
    CFDictionaryRef replacement = NULL;
    OSStatus status;

    if (!usable(service, service_len) || !usable(account, account_len) || !usable(secret, secret_len)) {
        return errSecParam;
    }
    service_text = make_string(service, service_len);
    account_text = make_string(account, account_len);
    data = CFDataCreate(kCFAllocatorDefault, secret_len == 0 ? &empty : secret, (CFIndex)secret_len);
    if (service_text == NULL || account_text == NULL || data == NULL) {
        status = errSecAllocate;
        goto done;
    }

    /* Adding names the new item; its value is the secret, as plain data. */
    {
        const void *keys[4] = { kSecClass, kSecAttrService, kSecAttrAccount, kSecValueData };
        const void *values[4] = { kSecClassGenericPassword, service_text, account_text, data };

        attributes = make_dictionary(keys, values, 4);
    }
    if (attributes == NULL) {
        status = errSecAllocate;
        goto done;
    }
    status = SecItemAdd(attributes, NULL);
    if (status == errSecDuplicateItem) {
        /* The item exists already, so only its value is replaced. */
        const void *keys[1] = { kSecValueData };
        const void *values[1] = { data };

        query = make_item_query(service_text, account_text);
        replacement = make_dictionary(keys, values, 1);
        if (query == NULL || replacement == NULL) {
            status = errSecAllocate;
            goto done;
        }
        status = SecItemUpdate(query, replacement);
    }

done:
    release(service_text);
    release(account_text);
    release(data);
    release(attributes);
    release(query);
    release(replacement);
    return (int32_t)status;
}

/*
 * Copies the value of the generic password named by `service` and `account` into `out`
 * and its byte count to `out_len`. An item longer than `out_cap` is an error that leaves
 * `out` zeroed, since half a secret is of no use to anyone; so is any other failure.
 */
int32_t qdx_keychain_get(const uint8_t *service, size_t service_len,
                         const uint8_t *account, size_t account_len,
                         uint8_t *out, size_t out_cap, size_t *out_len)
{
    CFStringRef service_text = NULL;
    CFStringRef account_text = NULL;
    CFDictionaryRef query = NULL;
    CFTypeRef found = NULL;
    const uint8_t *bytes = NULL;
    CFIndex len = 0;
    OSStatus status;

    if (!usable(service, service_len) || !usable(account, account_len)
        || (out == NULL && out_cap != 0) || out_cap > (size_t)INT32_MAX || out_len == NULL) {
        return errSecParam;
    }
    *out_len = 0;
    service_text = make_string(service, service_len);
    account_text = make_string(account, account_len);
    if (service_text == NULL || account_text == NULL) {
        status = errSecAllocate;
        goto done;
    }

    /* Asking for the one item's value, as plain data. */
    {
        const void *keys[5] = { kSecClass, kSecAttrService, kSecAttrAccount, kSecReturnData, kSecMatchLimit };
        const void *values[5] = { kSecClassGenericPassword, service_text, account_text, kCFBooleanTrue, kSecMatchLimitOne };

        query = make_dictionary(keys, values, 5);
    }
    if (query == NULL) {
        status = errSecAllocate;
        goto done;
    }
    status = SecItemCopyMatching(query, &found);
    if (status != noErr) {
        goto done;
    }
    if (found == NULL || CFGetTypeID(found) != CFDataGetTypeID()) {
        status = errSecParam;
        goto done;
    }
    len = CFDataGetLength((CFDataRef)found);
    bytes = CFDataGetBytePtr((CFDataRef)found);
    if (len < 0 || (len > 0 && bytes == NULL)) {
        status = errSecParam;
        goto done;
    }
    if ((size_t)len > out_cap) {
        status = errSecBufferTooSmall;
        goto done;
    }
    if (len > 0) {
        memcpy(out, bytes, (size_t)len);
    }
    *out_len = (size_t)len;

done:
    release(service_text);
    release(account_text);
    release(query);
    release(found);
    if (status != noErr && out != NULL) {
        memset(out, 0, out_cap);
    }
    return (int32_t)status;
}

/* Deletes the generic password named by `service` and `account`. */
int32_t qdx_keychain_delete(const uint8_t *service, size_t service_len,
                            const uint8_t *account, size_t account_len)
{
    CFStringRef service_text = NULL;
    CFStringRef account_text = NULL;
    CFDictionaryRef query = NULL;
    OSStatus status;

    if (!usable(service, service_len) || !usable(account, account_len)) {
        return errSecParam;
    }
    service_text = make_string(service, service_len);
    account_text = make_string(account, account_len);
    query = service_text != NULL && account_text != NULL ? make_item_query(service_text, account_text) : NULL;
    if (query == NULL) {
        status = errSecAllocate;
        goto done;
    }
    status = SecItemDelete(query);

done:
    release(service_text);
    release(account_text);
    release(query);
    return (int32_t)status;
}

/* Sorts an OSStatus into the one cause a caller can act on. */
int32_t qdx_keychain_classify(int32_t status)
{
    if (status == noErr) {
        return QDX_KEYCHAIN_OK;
    }
    switch (status) {
    case errSecItemNotFound:
        return QDX_KEYCHAIN_E_NOT_FOUND;
    case errSecAuthFailed:
    case errSecUserCanceled:
        return QDX_KEYCHAIN_E_DENIED;
    case errSecNotAvailable:
    case errSecNoSuchKeychain:
    case errSecNoDefaultKeychain:
    case errSecInteractionNotAllowed:
        return QDX_KEYCHAIN_E_UNAVAILABLE;
    case errSecParam:
        return QDX_KEYCHAIN_E_ARG;
    default:
        return QDX_KEYCHAIN_E_PLATFORM;
    }
}

/*
 * Copies the OS's own description of `status` into `out` and returns its length, or 0
 * when there is none or it does not fit. The description names the status, never an item.
 */
int32_t qdx_keychain_error_message(int32_t status, char *out, size_t out_cap)
{
    CFStringRef message = NULL;
    size_t needed = 0;
    int32_t len = 0;

    if (out == NULL || out_cap == 0 || out_cap > (size_t)INT32_MAX) {
        return 0;
    }
    out[0] = '\0';
    message = SecCopyErrorMessageString((OSStatus)status, NULL);
    if (message == NULL) {
        return 0;
    }
    /* The worst case for UTF-8, plus the terminating NUL: a description is never cut short. */
    needed = (size_t)CFStringGetMaximumSizeForEncoding(CFStringGetLength(message), kCFStringEncodingUTF8) + 1;
    if (needed <= out_cap && CFStringGetCString(message, out, (CFIndex)out_cap, kCFStringEncodingUTF8)) {
        len = (int32_t)strlen(out);
    } else {
        out[0] = '\0';
    }
    CFRelease(message);
    return len;
}

#else

/* Stubs: there is no keychain on this target, which every operation reports. */

int32_t qdx_keychain_set(const uint8_t *service, size_t service_len,
                         const uint8_t *account, size_t account_len,
                         const uint8_t *secret, size_t secret_len)
{
    (void)service;
    (void)service_len;
    (void)account;
    (void)account_len;
    (void)secret;
    (void)secret_len;
    return QDX_KEYCHAIN_STATUS_NO_KEYCHAIN;
}

int32_t qdx_keychain_get(const uint8_t *service, size_t service_len,
                         const uint8_t *account, size_t account_len,
                         uint8_t *out, size_t out_cap, size_t *out_len)
{
    (void)service;
    (void)service_len;
    (void)account;
    (void)account_len;
    if (out_len != NULL) {
        *out_len = 0;
    }
    if (out != NULL && out_cap != 0) {
        memset(out, 0, out_cap);
    }
    return QDX_KEYCHAIN_STATUS_NO_KEYCHAIN;
}

int32_t qdx_keychain_delete(const uint8_t *service, size_t service_len,
                            const uint8_t *account, size_t account_len)
{
    (void)service;
    (void)service_len;
    (void)account;
    (void)account_len;
    return QDX_KEYCHAIN_STATUS_NO_KEYCHAIN;
}

int32_t qdx_keychain_classify(int32_t status)
{
    (void)status;
    return QDX_KEYCHAIN_E_UNAVAILABLE;
}

int32_t qdx_keychain_error_message(int32_t status, char *out, size_t out_cap)
{
    (void)status;
    if (out != NULL && out_cap != 0) {
        out[0] = '\0';
    }
    return 0;
}

#endif
