/*
  Host driver of the public API of src/shrincs, for test_shrincs_host.py.

  It is linked against shrincs.c compiled as its own translation unit, exactly as the app
  compiles it, except for -DSHRINCS_COUNT_COMPRESSIONS which adds a counter of SHA-256
  compressions.

    shrincs_host keygen <seed> <shape> <depth> [tick|notick]
    shrincs_host sign <seed> <pubkey> <msg> [tick|notick] [<abort_after> <abort_code>]
    shrincs_host signsf <seed> <pubkey> <msg> <tick|notick> <shape> <depth> <state_ctr>
                        [<abort_after> <abort_code> [seed|pubkey|msg|emit]]
    shrincs_host sfsize <shape> <depth> <state_ctr>
    shrincs_host wipecheck <seed> <shape> <depth> [<state_ctr> [<secrets>]]

  seed, pubkey and msg are in hex; an empty msg is written "-". With abort_after, the emit
  callback returns abort_code from the call that brings the bytes received to abort_after or
  more (never, if abort_after is negative). The results are printed as key=value lines.

  sign is the stateless signature and signsf the stateful one, which also prints what
  shrincs_stateful_signature_size gives for the same structure and counter; sfsize prints only
  that. The last argument of signsf names an argument that the function is given as NULL (the
  length of the message stays what it is).

  wipecheck generates the key and signs a message, stateless and then stateful (with state_ctr,
  0 by default), while looking at the stack for copies of the secrets: from inside the tick
  callback, where the module's copy of sk_seed must be found (which shows that the search
  works), and after each function has returned, where neither it nor the HMAC key blocks made
  from sk_prf may be found. After the stateful signature, nor may any of the 16-byte secrets
  whose hex concatenation is the last argument: the caller gives the secret starts of the
  chains of the one-time key that signed. A control shows that a secret which a function does
  leave behind is found. (Not with AddressSanitizer, which forbids reading the stack like this:
  wipecheck then only prints supported=0.)
*/

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "shrincs.h"

extern uint64_t shrincs_compression_count;

typedef struct {
    uint8_t buf[SHRINCS_SL_SIGNATURE_SIZE + 256];
    size_t len;
    size_t calls;
    size_t max_chunk;
    size_t calls_after_abort;
    long abort_after;  // negative: never
    int abort_code;
    bool aborted;
    bool overflow;
} sink_t;

typedef struct {
    uint64_t calls;
    uint64_t last_count;
    uint64_t max_gap;  // most compressions between two ticks (or the start and the first)
} ticker_t;

static int sink_emit(void *ctx, const uint8_t *data, size_t len) {
    sink_t *s = (sink_t *) ctx;

    s->calls++;
    if (s->aborted) {
        s->calls_after_abort++;
        return s->abort_code;
    }
    if (len > s->max_chunk) {
        s->max_chunk = len;
    }
    if (len > sizeof(s->buf) - s->len) {
        s->overflow = true;
        return -1000;
    }
    memcpy(s->buf + s->len, data, len);
    s->len += len;
    if (s->abort_after >= 0 && s->len >= (size_t) s->abort_after) {
        s->aborted = true;
        return s->abort_code;
    }
    return 0;
}

static void ticker_tick(void *ctx) {
    ticker_t *t = (ticker_t *) ctx;
    const uint64_t gap = shrincs_compression_count - t->last_count;

    t->calls++;
    if (gap > t->max_gap) {
        t->max_gap = gap;
    }
    t->last_count = shrincs_compression_count;
}

static int hex_nibble(char ch) {
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f') {
        return ch - 'a' + 10;
    }
    if (ch >= 'A' && ch <= 'F') {
        return ch - 'A' + 10;
    }
    return -1;
}

// Decodes hex ("-" is the empty string). Returns the number of bytes, or -1.
static long hex_decode(const char *hex, uint8_t *out, size_t max) {
    size_t n = strlen(hex);

    if (strcmp(hex, "-") == 0) {
        return 0;
    }
    if (n % 2 != 0 || n / 2 > max) {
        return -1;
    }
    for (size_t i = 0; i < n / 2; i++) {
        const int hi = hex_nibble(hex[2 * i]);
        const int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (uint8_t) (hi * 16 + lo);
    }
    return (long) (n / 2);
}

static void print_hex(const char *key, const uint8_t *data, size_t len) {
    printf("%s=", key);
    for (size_t i = 0; i < len; i++) {
        printf("%02x", data[i]);
    }
    printf("\n");
}

static double now_seconds(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double) ts.tv_sec + (double) ts.tv_nsec / 1e9;
}

// Secrets as the module holds them, to look for in the stack. Not on the stack themselves.
static uint8_t secret_sk_seed[16];    // sk_seed as four big-endian words, in memory order
static uint8_t secret_hmac_inner[16]; // start of the HMAC key block: sk_prf ^ 0x36
static uint8_t secret_hmac_outer[16]; // and sk_prf ^ 0x5c
static const uint8_t *wipe_stack_top; // above every frame of the function under test
static int wipe_seen_during;
static int wipe_ticks;

#define WIPE_SCAN_DEPTH 16384  // far more stack than the functions use

// Reading dead stack frames is exactly what AddressSanitizer exists to stop.
#if defined(__SANITIZE_ADDRESS__)
#define WIPECHECK_SUPPORTED 0
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define WIPECHECK_SUPPORTED 0
#endif
#endif
#ifndef WIPECHECK_SUPPORTED
#define WIPECHECK_SUPPORTED 1
#endif

// Whether the 16 bytes of `secret` are somewhere in [low, high).
__attribute__((noinline)) static int memory_has(const uint8_t *low,
                                                 const uint8_t *high,
                                                 const uint8_t *secret) {
    for (const uint8_t *p = low; p + 16 <= high; p++) {
        if (memcmp(p, secret, 16) == 0) {
            return 1;
        }
    }
    return 0;
}

// Called from deep inside the function under test: its context is live above this frame.
static void wipe_tick(void *ctx) {
    (void) ctx;
    if (wipe_ticks++ == 0) {
        const uint8_t *here = (const uint8_t *) __builtin_frame_address(0);

        wipe_seen_during = memory_has(here, wipe_stack_top, secret_sk_seed);
    }
}

// The control: a function that does leave a copy of a secret in its dead frame.
__attribute__((noinline)) static void leave_residue(void) {
    volatile uint8_t copy[16];

    for (int i = 0; i < 16; i++) {
        copy[i] = secret_sk_seed[i];
    }
}

static int wipe_emit(void *ctx, const uint8_t *data, size_t len) {
    (void) ctx;
    (void) data;
    (void) len;
    return 0;
}

// A 16-byte secret as the module holds it: four big-endian words, in memory order.
static void as_words(uint8_t *out, const uint8_t *secret) {
    for (int i = 0; i < 16; i += 4) {
        const uint8_t *b = secret + i;
        const uint32_t word =
            ((uint32_t) b[0] << 24) | ((uint32_t) b[1] << 16) | ((uint32_t) b[2] << 8) | b[3];

        memcpy(out + i, &word, 4);
    }
}

// Reads the stack below its own frame, where the functions under test have run and returned.
// `secrets` are `secret_count` more 16-byte secrets, as words, that the stateful signature
// must not leave.
__attribute__((noinline)) static int wipecheck(const uint8_t *seed,
                                               uint8_t shape,
                                               uint8_t depth,
                                               uint64_t state_ctr,
                                               const uint8_t *secrets,
                                               size_t secret_count) {
    uint8_t pubkey[SHRINCS_PUBKEY_SIZE];
    static const uint8_t msg[32] = {1, 2, 3};
    int rc, left;

    printf("supported=%d\n", WIPECHECK_SUPPORTED);
    if (!WIPECHECK_SUPPORTED) {
        return 0;
    }

    as_words(secret_sk_seed, seed);
    for (int i = 0; i < 16; i++) {
        secret_hmac_inner[i] = seed[16 + i] ^ 0x36;
        secret_hmac_outer[i] = seed[16 + i] ^ 0x5c;
    }
    wipe_stack_top = (const uint8_t *) __builtin_frame_address(0);

    leave_residue();
    printf("control_residue_found=%d\n",
           memory_has(wipe_stack_top - WIPE_SCAN_DEPTH, wipe_stack_top, secret_sk_seed));

    wipe_seen_during = 0;
    wipe_ticks = 0;
    rc = shrincs_keygen_pubkey(seed, shape, depth, pubkey, wipe_tick, NULL);
    left = memory_has(wipe_stack_top - WIPE_SCAN_DEPTH, wipe_stack_top, secret_sk_seed);
    printf("keygen_rc=%d\n", rc);
    printf("keygen_sk_seed_seen_during=%d\n", wipe_seen_during);
    printf("keygen_sk_seed_left_after=%d\n", left);

    wipe_seen_during = 0;
    wipe_ticks = 0;
    rc = shrincs_sign_stateless(seed, pubkey, msg, sizeof(msg), wipe_emit, NULL, wipe_tick, NULL);
    left = memory_has(wipe_stack_top - WIPE_SCAN_DEPTH, wipe_stack_top, secret_sk_seed);
    printf("sign_rc=%d\n", rc);
    printf("sign_sk_seed_seen_during=%d\n", wipe_seen_during);
    printf("sign_sk_seed_left_after=%d\n", left);
    printf("sign_hmac_key_left_after=%d\n",
           memory_has(wipe_stack_top - WIPE_SCAN_DEPTH, wipe_stack_top, secret_hmac_inner) |
               memory_has(wipe_stack_top - WIPE_SCAN_DEPTH, wipe_stack_top, secret_hmac_outer));

    // The stateless signature left nothing: what is found from here on is the stateful one's.
    wipe_seen_during = 0;
    wipe_ticks = 0;
    rc = shrincs_sign_stateful(seed,
                               pubkey,
                               shape,
                               depth,
                               state_ctr,
                               msg,
                               sizeof(msg),
                               wipe_emit,
                               NULL,
                               wipe_tick,
                               NULL);
    left = memory_has(wipe_stack_top - WIPE_SCAN_DEPTH, wipe_stack_top, secret_sk_seed);
    printf("signsf_rc=%d\n", rc);
    printf("signsf_sk_seed_seen_during=%d\n", wipe_seen_during);
    printf("signsf_sk_seed_left_after=%d\n", left);
    printf("signsf_hmac_key_left_after=%d\n",
           memory_has(wipe_stack_top - WIPE_SCAN_DEPTH, wipe_stack_top, secret_hmac_inner) |
               memory_has(wipe_stack_top - WIPE_SCAN_DEPTH, wipe_stack_top, secret_hmac_outer));
    left = 0;
    for (size_t i = 0; i < secret_count; i++) {
        left += memory_has(wipe_stack_top - WIPE_SCAN_DEPTH, wipe_stack_top, secrets + 16 * i);
    }
    printf("signsf_chain_secrets=%zu\n", secret_count);
    printf("signsf_chain_secrets_left_after=%d\n", left);
    return 0;
}

static int usage(void) {
    fprintf(stderr,
            "usage: shrincs_host keygen <seed> <shape> <depth> [tick|notick]\n"
            "       shrincs_host sign <seed> <pubkey> <msg> [tick|notick] "
            "[<abort_after> <abort_code>]\n"
            "       shrincs_host signsf <seed> <pubkey> <msg> <tick|notick> <shape> <depth> "
            "<state_ctr> [<abort_after> <abort_code> [seed|pubkey|msg|emit]]\n"
            "       shrincs_host sfsize <shape> <depth> <state_ctr>\n"
            "       shrincs_host wipecheck <seed> <shape> <depth> [<state_ctr> [<secrets>]]\n");
    return 2;
}

int main(int argc, char **argv) {
    static uint8_t msg[1 << 20];
    static sink_t sink;
    uint8_t seed[SHRINCS_SEED_SIZE];
    uint8_t pubkey[SHRINCS_PUBKEY_SIZE];
    ticker_t ticker = {0, 0, 0};
    bool use_tick = true;
    double start, seconds;
    int rc;

    if (argc < 5) {
        return usage();
    }

    if (strcmp(argv[1], "sfsize") == 0) {
        printf("size=%zu\n",
               shrincs_stateful_signature_size((uint8_t) strtoul(argv[2], NULL, 10),
                                               (uint8_t) strtoul(argv[3], NULL, 10),
                                               strtoull(argv[4], NULL, 10)));
        return 0;
    }

    if (hex_decode(argv[2], seed, sizeof(seed)) != SHRINCS_SEED_SIZE) {
        fprintf(stderr, "bad seed\n");
        return 2;
    }
    if (strcmp(argv[1], "wipecheck") == 0) {
        // The secrets to look for are not kept on the stack themselves.
        static uint8_t secrets[256 * 16];
        long secrets_len = 0;

        if (argc > 6) {
            secrets_len = hex_decode(argv[6], secrets, sizeof(secrets));
            if (secrets_len < 0 || secrets_len % 16 != 0) {
                fprintf(stderr, "bad secrets\n");
                return 2;
            }
            for (long i = 0; i < secrets_len; i += 16) {
                as_words(secrets + i, secrets + i);
            }
        }
        return wipecheck(seed,
                         (uint8_t) strtoul(argv[3], NULL, 10),
                         (uint8_t) strtoul(argv[4], NULL, 10),
                         argc > 5 ? strtoull(argv[5], NULL, 10) : 0,
                         secrets,
                         (size_t) secrets_len / 16);
    }

    if (argc > 5) {
        if (strcmp(argv[5], "notick") == 0) {
            use_tick = false;
        } else if (strcmp(argv[5], "tick") != 0) {
            return usage();
        }
    }

    if (strcmp(argv[1], "keygen") == 0) {
        // Poisoned, to show that a failed keygen leaves it alone.
        memset(pubkey, 0xA5, sizeof(pubkey));
        start = now_seconds();
        rc = shrincs_keygen_pubkey(seed,
                                   (uint8_t) strtoul(argv[3], NULL, 10),
                                   (uint8_t) strtoul(argv[4], NULL, 10),
                                   pubkey,
                                   use_tick ? ticker_tick : NULL,
                                   &ticker);
        seconds = now_seconds() - start;
        printf("rc=%d\n", rc);
        print_hex("pubkey", pubkey, sizeof(pubkey));
    } else if (strcmp(argv[1], "sign") == 0) {
        long msg_len;

        if (hex_decode(argv[3], pubkey, sizeof(pubkey)) != SHRINCS_PUBKEY_SIZE) {
            fprintf(stderr, "bad pubkey\n");
            return 2;
        }
        msg_len = hex_decode(argv[4], msg, sizeof(msg));
        if (msg_len < 0) {
            fprintf(stderr, "bad msg\n");
            return 2;
        }
        sink.abort_after = -1;
        if (argc > 7) {
            sink.abort_after = strtol(argv[6], NULL, 10);
            sink.abort_code = (int) strtol(argv[7], NULL, 10);
        }
        start = now_seconds();
        // A NULL message pointer must be accepted for an empty message.
        rc = shrincs_sign_stateless(seed,
                                    pubkey,
                                    msg_len == 0 ? NULL : msg,
                                    (size_t) msg_len,
                                    sink_emit,
                                    &sink,
                                    use_tick ? ticker_tick : NULL,
                                    &ticker);
        seconds = now_seconds() - start;
        printf("rc=%d\n", rc);
        print_hex("sig", sink.buf, sink.len);
        printf("emit_bytes=%zu\n", sink.len);
        printf("emit_calls=%zu\n", sink.calls);
        printf("emit_max_chunk=%zu\n", sink.max_chunk);
        printf("emit_calls_after_abort=%zu\n", sink.calls_after_abort);
        printf("emit_overflow=%d\n", sink.overflow ? 1 : 0);
    } else if (strcmp(argv[1], "signsf") == 0 && argc >= 9) {
        const uint8_t shape = (uint8_t) strtoul(argv[6], NULL, 10);
        const uint8_t depth = (uint8_t) strtoul(argv[7], NULL, 10);
        const uint64_t state_ctr = strtoull(argv[8], NULL, 10);
        const char *null_arg = argc > 11 ? argv[11] : "";
        long msg_len;

        if (hex_decode(argv[3], pubkey, sizeof(pubkey)) != SHRINCS_PUBKEY_SIZE) {
            fprintf(stderr, "bad pubkey\n");
            return 2;
        }
        msg_len = hex_decode(argv[4], msg, sizeof(msg));
        if (msg_len < 0) {
            fprintf(stderr, "bad msg\n");
            return 2;
        }
        sink.abort_after = -1;
        if (argc > 10) {
            sink.abort_after = strtol(argv[9], NULL, 10);
            sink.abort_code = (int) strtol(argv[10], NULL, 10);
        }
        start = now_seconds();
        // A NULL message pointer must be accepted for an empty message.
        rc = shrincs_sign_stateful(strcmp(null_arg, "seed") == 0 ? NULL : seed,
                                   strcmp(null_arg, "pubkey") == 0 ? NULL : pubkey,
                                   shape,
                                   depth,
                                   state_ctr,
                                   msg_len == 0 || strcmp(null_arg, "msg") == 0 ? NULL : msg,
                                   (size_t) msg_len,
                                   strcmp(null_arg, "emit") == 0 ? NULL : sink_emit,
                                   &sink,
                                   use_tick ? ticker_tick : NULL,
                                   &ticker);
        seconds = now_seconds() - start;
        printf("rc=%d\n", rc);
        print_hex("sig", sink.buf, sink.len);
        printf("size=%zu\n", shrincs_stateful_signature_size(shape, depth, state_ctr));
        printf("emit_bytes=%zu\n", sink.len);
        printf("emit_calls=%zu\n", sink.calls);
        printf("emit_max_chunk=%zu\n", sink.max_chunk);
        printf("emit_calls_after_abort=%zu\n", sink.calls_after_abort);
        printf("emit_overflow=%d\n", sink.overflow ? 1 : 0);
    } else {
        return usage();
    }

    printf("compressions=%llu\n", (unsigned long long) shrincs_compression_count);
    printf("ticks=%llu\n", (unsigned long long) ticker.calls);
    printf("tick_max_gap=%llu\n", (unsigned long long) ticker.max_gap);
    printf("seconds=%.6f\n", seconds);
    return 0;
}
