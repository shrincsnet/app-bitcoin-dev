/*
  Runs src/shrincs as compiled for the device (ARM Cortex-M35P, Thumb-2) on the Cortex-M33 of
  QEMU's mps2-an505 machine, which executes the same instruction set.

  For each test case of vectors.h (generated from the reference implementation), it checks
  that key generation gives the reference's public key and that signing emits the reference's
  signature, byte for byte and in order, stateless and then, for some keys and counters,
  stateful, and it measures the stack that each of the three functions used, by filling the
  stack with a pattern before the call and looking for the lowest byte that was overwritten.

  It checks that the module's copy of sk_seed, which is on the stack during a call (the tick
  callback looks for it, which shows that the search works), is not there after the call.

  It also counts the instructions each function executes. QEMU is run with -icount shift=0,
  which makes its virtual time advance by a fixed amount per instruction executed; the SysTick
  timer measures that time, and a loop of known length calibrates it. (Instructions, not
  cycles: QEMU does not model the pipeline or the memory of a real core.) The timer is polled
  from the tick callback instead of interrupting, so that no exception frame lands on the
  stack that is being measured.

  Bare metal: no C library start-up, output through semihosting. See run.sh.
*/

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "shrincs.h"
#include "vectors.h"

#define STACK_PATTERN 0xA5

extern uint8_t __stack_bottom[];
extern uint8_t __stack_top[];

int main(void);
void Reset_Handler(void);
void Fault_Handler(void);
void __stack_chk_fail(void);

// For builds with -fstack-protector.
uintptr_t __stack_chk_guard = 0x5AFEC0DE;

static uint32_t semihost(uint32_t op, const void *arg) {
    register uint32_t r0 __asm__("r0") = op;
    register const void *r1 __asm__("r1") = arg;
    __asm__ volatile("bkpt #0xAB" : "+r"(r0) : "r"(r1) : "memory");
    return r0;
}

static void put(const char *s) {
    semihost(0x04, s);  // SYS_WRITE0
}

static void put_number(uint32_t v) {
    char buf[12];
    char *p = buf + sizeof(buf) - 1;

    *p = '\0';
    do {
        *--p = (char) ('0' + v % 10);
        v /= 10;
    } while (v != 0);
    put(p);
}

static void quit(uint32_t status) {
    const uint32_t args[2] = {0x20026, status};  // ADP_Stopped_ApplicationExit

    semihost(0x20, args);  // SYS_EXIT_EXTENDED
    for (;;) {
    }
}

void Fault_Handler(void) {
    put("FAULT\n");
    quit(3);
}

void __stack_chk_fail(void) {
    put("STACK SMASHED\n");
    quit(4);
}

void Reset_Handler(void) {
    quit((uint32_t) main());
}

__attribute__((section(".vectors"), used)) static void (*const vector_table[16])(void) = {
    (void (*)(void)) __stack_top,
    Reset_Handler,
    Fault_Handler,  // NMI
    Fault_Handler,  // HardFault
    Fault_Handler,  // MemManage
    Fault_Handler,  // BusFault
    Fault_Handler,  // UsageFault
    Fault_Handler,  // SecureFault
    0,
    0,
    0,
    Fault_Handler,  // SVCall
    Fault_Handler,  // DebugMonitor
    0,
    Fault_Handler,  // PendSV
    Fault_Handler,  // SysTick
};

#define SYSTICK_CSR (*(volatile uint32_t *) 0xE000E010)
#define SYSTICK_RVR (*(volatile uint32_t *) 0xE000E014)
#define SYSTICK_CVR (*(volatile uint32_t *) 0xE000E018)
#define SYSTICK_MAX 0x00FFFFFFu

#define SYSTICK_COUNTFLAG (1u << 16)  // set when the timer wraps, cleared when read

static uint32_t systick_wraps;

// Notes a wrap of the timer. Must be called more often than the timer wraps.
static void timer_poll(void) {
    if ((SYSTICK_CSR & SYSTICK_COUNTFLAG) != 0) {
        systick_wraps++;
    }
}

// Restarts the timer: it counts down from SYSTICK_MAX at the processor clock, and wraps.
static void timer_start(void) {
    SYSTICK_CSR = 0;
    systick_wraps = 0;
    SYSTICK_RVR = SYSTICK_MAX;
    SYSTICK_CVR = 0;
    SYSTICK_CSR = 5;  // ENABLE | CLKSOURCE, no interrupt
}

// Timer ticks since timer_start.
static uint64_t timer_ticks(void) {
    uint32_t value;

    timer_poll();
    value = SYSTICK_CVR;
    if ((SYSTICK_CSR & SYSTICK_COUNTFLAG) != 0) {
        // It wrapped between the two reads above.
        systick_wraps++;
        value = SYSTICK_CVR;
    }
    return (uint64_t) systick_wraps * (SYSTICK_MAX + 1) + (SYSTICK_MAX - value);
}

#define CALIBRATION_LOOPS 5000000u

// Executes 2 * CALIBRATION_LOOPS instructions (and a handful more).
static __attribute__((noinline)) void calibration_loop(void) {
    uint32_t n = CALIBRATION_LOOPS;
    __asm__ volatile("1: subs %0, %0, #1\n bne 1b" : "+l"(n) : : "cc");
}

// Ticks of the timer that 2 * CALIBRATION_LOOPS instructions take.
static uint64_t calibration_ticks;

static uint64_t ticks_to_instructions(uint64_t ticks) {
    return ticks * (2 * (uint64_t) CALIBRATION_LOOPS) / calibration_ticks;
}

static void put_number(uint32_t v);

// Prints a number of up to 18 digits.
static void put_number64(uint64_t v) {
    const uint32_t billion = 1000000000u;

    if (v >= billion) {
        uint32_t low = (uint32_t) (v % billion);
        put_number((uint32_t) (v / billion));
        for (uint32_t scale = billion / 10; scale > 1 && low < scale; scale /= 10) {
            put("0");
        }
        put_number(low);
    } else {
        put_number((uint32_t) v);
    }
}

static inline uint8_t *stack_pointer(void) {
    uint8_t *sp;
    __asm__("mov %0, sp" : "=r"(sp));
    return sp;
}

// Fills the unused part of the stack with the pattern.
static __attribute__((noinline)) void stack_paint(void) {
    volatile uint8_t *p = __stack_bottom;
    const uint8_t *limit = stack_pointer() - 64;

    while ((const uint8_t *) p < limit) {
        *p++ = STACK_PATTERN;
    }
}

// The bytes of stack used below `sp` since stack_paint.
static __attribute__((noinline)) uint32_t stack_used(const uint8_t *sp) {
    const uint8_t *p = __stack_bottom;

    while (p < sp && *p == STACK_PATTERN) {
        p++;
    }
    return (uint32_t) (sp - p);
}

// sk_seed as the module holds it (four big-endian words, in memory order), to look for in the
// stack: nothing else in this program puts it there.
static uint8_t secret[16];
static bool secret_seen;
static bool secret_looked;

static void secret_set(const uint8_t *seed) {
    for (unsigned i = 0; i < 16; i++) {
        secret[i] = seed[(i & ~3u) + 3 - (i & 3)];  // little-endian CPU
    }
}

// Whether the secret is somewhere in [low, high).
static __attribute__((noinline)) bool secret_in(const uint8_t *low, const uint8_t *high) {
    for (const uint8_t *p = low; p + sizeof(secret) <= high; p++) {
        if (memcmp(p, secret, sizeof(secret)) == 0) {
            return true;
        }
    }
    return false;
}

typedef struct {
    const uint8_t *expected;
    size_t expected_len;
    size_t offset;
    uint32_t calls;
    bool mismatch;
} sink_t;

static int emit_cb(void *ctx, const uint8_t *data, size_t len) {
    sink_t *s = (sink_t *) ctx;

    s->calls++;
    if (len > s->expected_len - s->offset || memcmp(data, s->expected + s->offset, len) != 0) {
        s->mismatch = true;
        return 0;
    }
    s->offset += len;
    return 0;
}

static void tick_cb(void *ctx) {
    (*(uint32_t *) ctx)++;
    timer_poll();
    // Once per call: the module's context is live in a frame above this one.
    if (!secret_looked) {
        secret_looked = true;
        secret_seen = secret_in(stack_pointer(), __stack_top);
    }
}

// state_ctr is negative for what has no counter.
static void report(const char *what,
                   unsigned i,
                   int32_t state_ctr,
                   bool pass,
                   int rc,
                   uint32_t stack,
                   uint32_t ticks,
                   uint64_t timer,
                   bool secret_left) {
    put("case ");
    put_number(i);
    put(" ");
    put(what);
    if (state_ctr >= 0) {
        put(" ctr=");
        put_number((uint32_t) state_ctr);
    }
    put(pass ? ": PASS" : ": FAIL");
    put(" rc=");
    if (rc < 0) {
        put("-");
        put_number((uint32_t) -rc);
    } else {
        put_number((uint32_t) rc);
    }
    put(" stack_bytes=");
    put_number(stack);
    put(" ticks=");
    put_number(ticks);
    put(" instructions=");
    put_number64(ticks_to_instructions(timer));
    put(secret_seen ? " sk_seed_on_stack_during=yes" : " sk_seed_on_stack_during=NO");
    put(secret_left ? " after=YES" : " after=no");
    put("\n");
}

int main(void) {
    bool all = true;

    timer_start();
    calibration_loop();
    calibration_ticks = timer_ticks();
    put("calibration: ");
    put_number(2 * CALIBRATION_LOOPS);
    put(" instructions in ");
    put_number64(calibration_ticks);
    put(" timer ticks\n");
    if (calibration_ticks == 0) {
        put("the timer does not run\n");
        return 1;
    }

    // The three functions are called through pointers the compiler cannot see through, so
    // that they keep a frame of their own below this one even if the whole program is
    // optimized at link time, as the app is: the stack measured is then that of the function.
    int (*volatile keygen)(const uint8_t *, uint8_t, uint8_t, uint8_t *, shrincs_tick_cb_t, void *) =
        shrincs_keygen_pubkey;
    int (*volatile sign)(const uint8_t *,
                         const uint8_t *,
                         const uint8_t *,
                         size_t,
                         shrincs_emit_cb_t,
                         void *,
                         shrincs_tick_cb_t,
                         void *) = shrincs_sign_stateless;
    int (*volatile sign_stateful)(const uint8_t *,
                                  const uint8_t *,
                                  uint8_t,
                                  uint8_t,
                                  uint64_t,
                                  const uint8_t *,
                                  size_t,
                                  shrincs_emit_cb_t,
                                  void *,
                                  shrincs_tick_cb_t,
                                  void *) = shrincs_sign_stateful;

    for (unsigned i = 0; i < CASE_COUNT; i++) {
        uint8_t pubkey[SHRINCS_PUBKEY_SIZE];
        sink_t sink = {cases[i].sig, SHRINCS_SL_SIGNATURE_SIZE, 0, 0, false};
        uint32_t ticks = 0;
        const uint8_t *sp;
        uint32_t used;
        uint64_t timer;
        bool left;
        bool pass;
        int rc;

        secret_set(cases[i].seed);
        stack_paint();
        sp = stack_pointer();
        secret_looked = false;
        secret_seen = false;
        timer_start();
        rc = keygen(cases[i].seed, cases[i].shape, cases[i].depth, pubkey, tick_cb, &ticks);
        timer = timer_ticks();
        used = stack_used(sp);
        left = secret_in(__stack_bottom, __stack_top);
        pass = rc == 0 && memcmp(pubkey, cases[i].pubkey, sizeof(pubkey)) == 0;
        pass = pass && secret_seen && !left;
        report("keygen", i, -1, pass, rc, used, ticks, timer, left);
        all = all && pass;

        ticks = 0;
        stack_paint();
        sp = stack_pointer();
        secret_looked = false;
        secret_seen = false;
        timer_start();
        rc = sign(cases[i].seed,
                  cases[i].pubkey,
                  cases[i].msg,
                  cases[i].msg_len,
                  emit_cb,
                  &sink,
                  tick_cb,
                  &ticks);
        timer = timer_ticks();
        used = stack_used(sp);
        left = secret_in(__stack_bottom, __stack_top);
        pass = rc == 0 && !sink.mismatch && sink.offset == SHRINCS_SL_SIGNATURE_SIZE;
        pass = pass && secret_seen && !left;
        report("sign", i, -1, pass, rc, used, ticks, timer, left);
        all = all && pass;
    }

    for (unsigned i = 0; i < SF_CASE_COUNT; i++) {
        const unsigned key = sf_cases[i].key;
        sink_t sink = {sf_cases[i].sig, sf_cases[i].sig_len, 0, 0, false};
        uint32_t ticks = 0;
        const uint8_t *sp;
        uint32_t used;
        uint64_t timer;
        bool left;
        bool pass;
        int rc;

        secret_set(cases[key].seed);
        stack_paint();
        sp = stack_pointer();
        secret_looked = false;
        secret_seen = false;
        timer_start();
        rc = sign_stateful(cases[key].seed,
                           cases[key].pubkey,
                           cases[key].shape,
                           cases[key].depth,
                           sf_cases[i].state_ctr,
                           cases[key].msg,
                           cases[key].msg_len,
                           emit_cb,
                           &sink,
                           tick_cb,
                           &ticks);
        timer = timer_ticks();
        used = stack_used(sp);
        left = secret_in(__stack_bottom, __stack_top);
        // Where there is no signature, the reference has none either: nothing is emitted, and
        // nothing is computed, so that the tick callback never gets to look for the secret.
        pass = rc == sf_cases[i].rc && !sink.mismatch && sink.offset == sf_cases[i].sig_len;
        pass = pass && sf_cases[i].sig_len == shrincs_stateful_signature_size(cases[key].shape,
                                                                              cases[key].depth,
                                                                              sf_cases[i].state_ctr);
        pass = pass && (secret_seen || rc != 0) && !left;
        report("sign_stateful", key, sf_cases[i].state_ctr, pass, rc, used, ticks, timer, left);
        all = all && pass;
    }

    put(all ? "ARM RESULT: PASS\n" : "ARM RESULT: FAIL\n");
    return all ? 0 : 1;
}
