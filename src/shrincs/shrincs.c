/*
  SHRINCS public key generation, stateless signing and stateful signing. See shrincs.h.

  The names and the structure follow the reference implementation (shrincs.py of the SHRINCS
  BIP), which is the specification of every byte that is hashed here.

  Every tweaked hash of the scheme is SHA-256(pk_seed || 0^48 || ADRS || M) truncated to 16
  bytes. Its first block is constant for a key, so the SHA-256 state after that block (the
  "midstate") is computed once per call and every tweaked hash resumes from a copy of it. F,
  H and PRF then cost a single compression each, and they are nearly all the work: about
  300,000 of them for a public key, 1,700,000 for a stateless signature, and 9,200 for a
  stateful signature of an unbalanced tree of depth 16.

  For that reason the 16-byte values of the scheme (tree nodes, WOTS chain values, secrets)
  are kept as four big-endian 32-bit words, which is what SHA-256 computes on, and the second
  block of a tweaked hash is assembled directly as the sixteen words of the compression
  function (see thash). Bytes only appear at the edges: the seed, the message, the public key
  and the signature.

  All the trees are computed iteratively (treehash) with an explicit stack of pending left
  nodes; nothing here is recursive.
*/

#include <stdbool.h>
#include <string.h>

#include "shrincs.h"

#if SHRINCS_BALANCED_DEPTH_SUPPORTED < 0 || SHRINCS_BALANCED_DEPTH_SUPPORTED > 64
#error "SHRINCS_BALANCED_DEPTH_SUPPORTED must be between 0 and 64"
#endif

#if SHRINCS_TICK_INTERVAL < 1
#error "SHRINCS_TICK_INTERVAL must be positive"
#endif

/* ---------------------------------------------------------------------------------------- */
/* Parameters                                                                               */
/* ---------------------------------------------------------------------------------------- */

#define SHR_N  16  // bytes of a hash, of a tree node, and of each of the three seeds
#define SHR_NW 4   // the same, in 32-bit words

#define SHR_WOTS_CHAIN_LAST  15   // 2^WOTS_*_CHAIN_BITS - 1: hash index of a chain's tip
#define SHR_WOTS_TW_CHAINS1  32   // WOTS_TW_CHAIN_COUNT1: message chains
#define SHR_WOTS_TW_CHAINS   35   // WOTS_TW_CHAIN_COUNT: message and checksum chains
#define SHR_WOTS_TW_CSUM_MAX 480  // WOTS_TW_CHECKSUM_MAX
#define SHR_WOTS_C_CHAINS    32   // WOTS_C_CHAIN_COUNT
#define SHR_WOTS_C_SUM       240  // WOTS_C_CONSTANT_SUM
#define SHR_LAYERS           5    // SPHX_LAYER_COUNT
#define SHR_XMSS_HEIGHT      9    // SPHX_XMSS_HEIGHT
#define SHR_FORS_HEIGHT      13   // SPHX_FORS_HEIGHT
#define SHR_FORS_TREES       10   // SPHX_FORS_COUNT
#define SHR_FORS_DIGEST_SIZE 17   // FORS_DIGEST_SIZE
#define SHR_TREE_INDEX_SIZE  5    // SPHX_DIGEST_TREE_INDEX_SIZE
#define SHR_FXMSS_HEIGHT     255  // FXMSS_HEIGHT, also the indicator byte of a stateless signature
#define SHR_BXMSS_MAX_DEPTH  64   // BXMSS_MAX_DEPTH
#define SHR_FXMSS_INDEX_BITS 64   // FXMSS_INDEX_BITS

// The grinding counters that wots_c_grind_to_constant_sum tries: every 16-bit one.
#define SHR_WOTS_C_COUNTERS 65536

// The position of a leaf of the stateful tree as the message hashes of a stateful signature
// take it: height(1) || index(8).
#define SHR_LEAF_SIZE 9

// A stateful signature up to its WOTS+C chain values is the indicator byte and R, then the
// index of the leaf (1 to 8 bytes) and the grinding counter.
#define SHR_SF_HEAD_SIZE     (1 + SHR_N)
#define SHR_SF_HEAD_SIZE_MAX (SHR_SF_HEAD_SIZE + SHR_FXMSS_INDEX_BITS / 8 + 2)

// ADRS types. The types of the stateful component (WOTS+C) are those of the stateless one
// (WOTS-TW) plus 16.
#define SHR_WOTS_HASH     0  // SL_WOTS_TW_HASH; SF_WOTS_C_HASH is 16
#define SHR_WOTS_PK       1  // SL_WOTS_TW_PK;   SF_WOTS_C_PK is 17
#define SHR_SL_XMSS_TREE  2
#define SHR_SL_FORS_TREE  3
#define SHR_SL_FORS_ROOTS 4
#define SHR_WOTS_PRF      5  // SL_WOTS_TW_PRF;  SF_WOTS_C_PRF is 21
#define SHR_SL_FORS_PRF   6
#define SHR_SF_FXMSS_TREE 18
#define SHR_SF_GRIND      22  // SF_WOTS_C_GRIND
#define SHR_SF_TYPE_BASE  16

// An ADRS is height(1) || index(8) || type(1) || word1(4) || word2(4) || word3(4).
#define SHR_ADRS_SIZE  22
#define SHR_ADRS_WORDS 6  // 32-bit words it takes: five and a half

// The three kinds of Merkle tree.
#define SHR_TREE_XMSS  0  // stateless: an XMSS tree of the hypertree, with WOTS-TW leaves
#define SHR_TREE_FORS  1  // stateless: the forest of FORS trees of one FORS key
#define SHR_TREE_FXMSS 2  // stateful: the FXMSS tree, with WOTS+C leaves

// Nodes of treehash stack: one for each level below the root of the tree that is computed.
// An authentication path is made of the roots of subtrees lower than the tree itself.
#define SHR_XMSS_ROOT_STACK_NODES SHR_XMSS_HEIGHT
#define SHR_XMSS_AUTH_STACK_NODES (SHR_XMSS_HEIGHT - 1)
#define SHR_FORS_AUTH_STACK_NODES (SHR_FORS_HEIGHT - 1)
#if SHRINCS_BALANCED_DEPTH_SUPPORTED > 0
#define SHR_BXMSS_ROOT_STACK_NODES SHRINCS_BALANCED_DEPTH_SUPPORTED
#else
#define SHR_BXMSS_ROOT_STACK_NODES 1
#endif

// Nodes of an authentication path that stateful signing keeps while it checks the root they
// lead to, so that it emits them afterwards without computing them a second time. The path of
// a balanced tree must fit entirely (it has `depth` nodes, and the buffer is the treehash
// stack too: see fxmss_sign). The path of an unbalanced tree can have up to 255 nodes: those
// beyond the buffer are computed twice.
#if SHRINCS_BALANCED_DEPTH_SUPPORTED > 16
#define SHR_FXMSS_PATH_NODES SHRINCS_BALANCED_DEPTH_SUPPORTED
#else
#define SHR_FXMSS_PATH_NODES 16
#endif

// The sizes that shrincs.h promises are those of the shortest and of the longest path.
#if SHRINCS_SF_SIGNATURE_SIZE_MIN != SHR_SF_HEAD_SIZE + 1 + 2 + (SHR_WOTS_C_CHAINS + 1) * SHR_N
#error "SHRINCS_SF_SIGNATURE_SIZE_MIN is wrong"
#endif
#if SHRINCS_SF_SIGNATURE_SIZE_MAX != \
    SHR_SF_HEAD_SIZE_MAX + (SHR_WOTS_C_CHAINS + SHR_FXMSS_HEIGHT) * SHR_N
#error "SHRINCS_SF_SIGNATURE_SIZE_MAX is wrong"
#endif

// The functions that own a large buffer are kept out of line, so that the buffer is on the
// stack only while they run, and not in the frame of whichever function they would have been
// inlined into.
#if defined(__GNUC__) || defined(__clang__)
#define SHR_NOINLINE __attribute__((noinline))
#else
#define SHR_NOINLINE
#endif

/* ---------------------------------------------------------------------------------------- */
/* SHA-256                                                                                  */
/* ---------------------------------------------------------------------------------------- */

#ifdef SHRINCS_COUNT_COMPRESSIONS
// Host tests only: the number of SHA-256 compressions done so far.
uint64_t shrincs_compression_count;
#define SHR_COUNT_COMPRESSION() (shrincs_compression_count++)
#else
#define SHR_COUNT_COMPRESSION() ((void) 0)
#endif

static const uint32_t SHA256_IV[8] = {
    0x6a09e667,
    0xbb67ae85,
    0x3c6ef372,
    0xa54ff53a,
    0x510e527f,
    0x9b05688c,
    0x1f83d9ab,
    0x5be0cd19,
};

static const uint32_t SHA256_K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

static inline uint32_t ror32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32 - n));
}

#define SHA_CH(x, y, z)  ((z) ^ ((x) & ((y) ^ (z))))
#define SHA_MAJ(x, y, z) (((x) & (y)) | ((z) & ((x) | (y))))
#define SHA_BSIG0(x)     (ror32(x, 2) ^ ror32(x, 13) ^ ror32(x, 22))
#define SHA_BSIG1(x)     (ror32(x, 6) ^ ror32(x, 11) ^ ror32(x, 25))
#define SHA_SSIG0(x)     (ror32(x, 7) ^ ror32(x, 18) ^ ((x) >> 3))
#define SHA_SSIG1(x)     (ror32(x, 17) ^ ror32(x, 19) ^ ((x) >> 10))

// One round. The caller rotates the roles of the eight working variables instead of moving
// their values.
#define SHA_ROUND(a, b, c, d, e, f, g, h, kw)                             \
    do {                                                                  \
        const uint32_t t1_ = (h) + SHA_BSIG1(e) + SHA_CH(e, f, g) + (kw); \
        (d) += t1_;                                                       \
        (h) = t1_ + SHA_BSIG0(a) + SHA_MAJ(a, b, c);                      \
    } while (0)

// One word of the message schedule: W[t] = SSIG1(W[t-2]) + W[t-7] + SSIG0(W[t-15]) + W[t-16],
// computed in place of W[t-16].
#define SHA_SCHEDULE(w16, w15, w7, w2) ((w16) += SHA_SSIG0(w15) + (w7) + SHA_SSIG1(w2))

/**
 * The SHA-256 compression function.
 *
 * It is unrolled sixteen rounds at a time: every index is then a constant, and the block is
 * the only array the rounds address besides the round constants. That matters on the device,
 * whose CPU has too few registers for the eight working variables and more than two
 * pointers; this function is where nearly all the time goes.
 *
 * @param[in]     in
 *   The eight state words to start from.
 * @param[out]    out
 *   Receives the eight state words after the block. May be `in`.
 * @param[in,out] w
 *   The sixteen big-endian words of the message block. Used as the storage of the rolling
 *   message schedule, so it does not hold the block when the function returns (it is the
 *   caller's scratch memory, which lets the caller wipe it).
 */
static void sha256_compress(const uint32_t in[8], uint32_t out[8], uint32_t w[16]) {
    uint32_t a = in[0], b = in[1], c = in[2], d = in[3];
    uint32_t e = in[4], f = in[5], g = in[6], h = in[7];
    const uint32_t *k = SHA256_K;

    SHR_COUNT_COMPRESSION();

    for (;;) {
        SHA_ROUND(a, b, c, d, e, f, g, h, k[0] + w[0]);
        SHA_ROUND(h, a, b, c, d, e, f, g, k[1] + w[1]);
        SHA_ROUND(g, h, a, b, c, d, e, f, k[2] + w[2]);
        SHA_ROUND(f, g, h, a, b, c, d, e, k[3] + w[3]);
        SHA_ROUND(e, f, g, h, a, b, c, d, k[4] + w[4]);
        SHA_ROUND(d, e, f, g, h, a, b, c, k[5] + w[5]);
        SHA_ROUND(c, d, e, f, g, h, a, b, k[6] + w[6]);
        SHA_ROUND(b, c, d, e, f, g, h, a, k[7] + w[7]);
        SHA_ROUND(a, b, c, d, e, f, g, h, k[8] + w[8]);
        SHA_ROUND(h, a, b, c, d, e, f, g, k[9] + w[9]);
        SHA_ROUND(g, h, a, b, c, d, e, f, k[10] + w[10]);
        SHA_ROUND(f, g, h, a, b, c, d, e, k[11] + w[11]);
        SHA_ROUND(e, f, g, h, a, b, c, d, k[12] + w[12]);
        SHA_ROUND(d, e, f, g, h, a, b, c, k[13] + w[13]);
        SHA_ROUND(c, d, e, f, g, h, a, b, k[14] + w[14]);
        SHA_ROUND(b, c, d, e, f, g, h, a, k[15] + w[15]);

        k += 16;
        if (k == SHA256_K + 64) {
            break;
        }

        // w holds W[t .. t+15]: replace them with W[t+16 .. t+31], in that order (each one
        // needs the two before it).
        SHA_SCHEDULE(w[0], w[1], w[9], w[14]);
        SHA_SCHEDULE(w[1], w[2], w[10], w[15]);
        SHA_SCHEDULE(w[2], w[3], w[11], w[0]);
        SHA_SCHEDULE(w[3], w[4], w[12], w[1]);
        SHA_SCHEDULE(w[4], w[5], w[13], w[2]);
        SHA_SCHEDULE(w[5], w[6], w[14], w[3]);
        SHA_SCHEDULE(w[6], w[7], w[15], w[4]);
        SHA_SCHEDULE(w[7], w[8], w[0], w[5]);
        SHA_SCHEDULE(w[8], w[9], w[1], w[6]);
        SHA_SCHEDULE(w[9], w[10], w[2], w[7]);
        SHA_SCHEDULE(w[10], w[11], w[3], w[8]);
        SHA_SCHEDULE(w[11], w[12], w[4], w[9]);
        SHA_SCHEDULE(w[12], w[13], w[5], w[10]);
        SHA_SCHEDULE(w[13], w[14], w[6], w[11]);
        SHA_SCHEDULE(w[14], w[15], w[7], w[12]);
        SHA_SCHEDULE(w[15], w[0], w[8], w[13]);
    }

    out[0] = in[0] + a;
    out[1] = in[1] + b;
    out[2] = in[2] + c;
    out[3] = in[3] + d;
    out[4] = in[4] + e;
    out[5] = in[5] + f;
    out[6] = in[6] + g;
    out[7] = in[7] + h;
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t) (v >> 24);
    p[1] = (uint8_t) (v >> 16);
    p[2] = (uint8_t) (v >> 8);
    p[3] = (uint8_t) v;
}

static void load_be_words(uint32_t *w, const uint8_t *p, unsigned count) {
    for (unsigned i = 0; i < count; i++) {
        w[i] = ((uint32_t) p[0] << 24) | ((uint32_t) p[1] << 16) | ((uint32_t) p[2] << 8) |
               (uint32_t) p[3];
        p += 4;
    }
}

static void store_be_words(uint8_t *p, const uint32_t *w, unsigned count) {
    for (unsigned i = 0; i < count; i++) {
        put_be32(p + 4 * i, w[i]);
    }
}

static void copy_words(uint32_t *dst, const uint32_t *src, unsigned count) {
    for (unsigned i = 0; i < count; i++) {
        dst[i] = src[i];
    }
}

/**
 * Zeroes memory in a way the compiler may not remove, even if the memory is never read again.
 */
static void wipe(void *p, size_t len) {
    volatile uint8_t *v = (volatile uint8_t *) p;
    while (len > 0) {
        *v++ = 0;
        len--;
    }
}

// A SHA-256 computation over bytes that arrive in pieces.
typedef struct {
    uint32_t h[8];    // state; holds the hash, as eight big-endian words, once finished
    uint64_t len;     // bytes absorbed so far, including what a resumed midstate stands for
    uint8_t buf[64];  // the bytes of the block that is not complete yet
} sha256_stream_t;

static void stream_init(sha256_stream_t *s) {
    copy_words(s->h, SHA256_IV, 8);
    s->len = 0;
}

/**
 * Resumes from the state reached after absorbing one 64-byte block.
 */
static void stream_init_midstate(sha256_stream_t *s, const uint32_t mid[8]) {
    copy_words(s->h, mid, 8);
    s->len = 64;
}

static void stream_update(sha256_stream_t *s, uint32_t w[16], const uint8_t *data, size_t len) {
    size_t fill = (size_t) (s->len & 63);

    s->len += len;
    while (len > 0) {
        size_t take = 64 - fill;
        if (take > len) {
            take = len;
        }
        memcpy(s->buf + fill, data, take);
        fill += take;
        data += take;
        len -= take;
        if (fill == 64) {
            load_be_words(w, s->buf, 16);
            sha256_compress(s->h, s->h, w);
            fill = 0;
        }
    }
}

/**
 * Absorbs the first `len` bytes (at most 24) of the big-endian encoding of words.
 */
static void stream_update_words(sha256_stream_t *s,
                                uint32_t w[16],
                                const uint32_t *words,
                                unsigned len) {
    uint8_t bytes[SHR_ADRS_WORDS * 4];

    store_be_words(bytes, words, (len + 3) / 4);
    stream_update(s, w, bytes, len);
}

static void stream_final(sha256_stream_t *s, uint32_t w[16]) {
    size_t fill = (size_t) (s->len & 63);
    const uint64_t bits = s->len << 3;

    s->buf[fill++] = 0x80;
    if (fill > 56) {
        memset(s->buf + fill, 0, 64 - fill);
        load_be_words(w, s->buf, 16);
        sha256_compress(s->h, s->h, w);
        fill = 0;
    }
    memset(s->buf + fill, 0, 56 - fill);
    load_be_words(w, s->buf, 14);
    w[14] = (uint32_t) (bits >> 32);
    w[15] = (uint32_t) bits;
    sha256_compress(s->h, s->h, w);
}

/* ---------------------------------------------------------------------------------------- */
/* Tweaked hashes                                                                           */
/* ---------------------------------------------------------------------------------------- */

// Everything a call needs. It lives on the stack of the public function, and is wiped there.
typedef struct {
    uint32_t mid[8];                // SHA-256 state after the block pk_seed || 0^48
    uint32_t st[8];                 // state of the tweaked hash last computed
    uint32_t w[16];                 // message block and schedule of sha256_compress
    uint32_t adrs[SHR_ADRS_WORDS];  // the ADRS, as big-endian words: see set_adrs
    uint32_t sk_seed[SHR_NW];
    shrincs_tick_cb_t tick;
    void *tick_ctx;
    shrincs_emit_cb_t emit;
    void *emit_ctx;
    uint64_t adrs_index;    // ADRS: XMSS tree address (stateless), node index (stateful)
    uint32_t fors_keypair;  // index of the FORS key that signs
    uint32_t work;          // compressions since the last tick
    int err;                // first non-zero value returned by emit
    uint8_t adrs_height;    // ADRS: hypertree layer (stateless), node height (stateful)
    uint8_t fx_balanced;    // shape of the stateful tree: 1 if balanced
    uint8_t fx_depth;       // depth of the stateful tree
} shr_ctx_t;

static void ctx_init(shr_ctx_t *c, const uint8_t *seed, shrincs_tick_cb_t tick, void *tick_ctx) {
    memset(c, 0, sizeof(*c));
    c->tick = tick;
    c->tick_ctx = tick_ctx;
    load_be_words(c->sk_seed, seed, SHR_NW);

    // Midstate of pk_seed || 0^48 (c->w is zero beyond pk_seed).
    load_be_words(c->w, seed + 2 * SHR_N, SHR_NW);
    sha256_compress(SHA256_IV, c->mid, c->w);
}

/**
 * Calls the tick callback if enough work was done since it was last called.
 */
static void tick(shr_ctx_t *c) {
    if (c->work >= SHRINCS_TICK_INTERVAL) {
        c->work = 0;
        if (c->tick != NULL) {
            c->tick(c->tick_ctx);
        }
    }
}

/**
 * Sets the ADRS of the tweaked hashes to come. Its height and index are those of the context.
 *
 * The 22 bytes of the ADRS are kept as the big-endian words that SHA-256 will read them as:
 * five full words, then one whose high half holds the last two bytes (the low half of word3)
 * and whose low half is zero.
 */
static void set_adrs(shr_ctx_t *c, uint32_t type, uint32_t word1, uint32_t word2, uint32_t word3) {
    const uint64_t index = c->adrs_index;

    c->adrs[0] = ((uint32_t) c->adrs_height << 24) | (uint32_t) (index >> 40);
    c->adrs[1] = (uint32_t) (index >> 8);
    c->adrs[2] = ((uint32_t) index << 24) | (type << 16) | (word1 >> 16);
    c->adrs[3] = (word1 << 16) | (word2 >> 16);
    c->adrs[4] = (word2 << 16) | (word3 >> 16);
    c->adrs[5] = word3 << 16;
}

/**
 * The tweaked hash of one or two 16-byte values under the ADRS of the context:
 * SHA-256(pk_seed || 0^48 || ADRS || left || right)[0:16]. This is F and PRF of the reference
 * (right is NULL), and H.
 *
 * The block that follows the midstate is ADRS || left || right || 0x80 || 0... || bit length.
 * The ADRS ends in the middle of a word, so every word after it takes its high half from one
 * input word and its low half from the next.
 *
 * @param[in]  left
 *   16 bytes, as four big-endian words.
 * @param[in]  right
 *   16 more bytes, or NULL.
 * @param[out] out
 *   The hash, as four big-endian words. May be left or right.
 */
static void thash(shr_ctx_t *c, const uint32_t *left, const uint32_t *right, uint32_t *out) {
    uint32_t *w = c->w;
    uint32_t half;

    // (The zeros are written between the other words, and not one after the other, so that
    // the compiler does not turn them into a call of memset: this is the hottest code after
    // the compression function.)
    w[0] = c->adrs[0];
    w[10] = 0;
    w[1] = c->adrs[1];
    w[11] = 0;
    w[2] = c->adrs[2];
    w[12] = 0;
    w[3] = c->adrs[3];
    w[13] = 0;
    w[4] = c->adrs[4];
    w[14] = 0;
    w[5] = c->adrs[5] | (left[0] >> 16);
    w[6] = (left[0] << 16) | (left[1] >> 16);
    w[7] = (left[1] << 16) | (left[2] >> 16);
    w[8] = (left[2] << 16) | (left[3] >> 16);
    half = left[3] << 16;
    // The padding is a 1 bit, zeros, and the length in bits of everything hashed: the block
    // of the midstate, the ADRS, and 16 or 32 bytes.
    if (right == NULL) {
        w[9] = half | 0x8000;
        w[15] = (64 + SHR_ADRS_SIZE + SHR_N) * 8;
    } else {
        w[9] = half | (right[0] >> 16);
        w[10] = (right[0] << 16) | (right[1] >> 16);
        w[11] = (right[1] << 16) | (right[2] >> 16);
        w[12] = (right[2] << 16) | (right[3] >> 16);
        w[13] = (right[3] << 16) | 0x8000;
        w[15] = (64 + SHR_ADRS_SIZE + 2 * SHR_N) * 8;
    }

    sha256_compress(c->mid, c->st, w);
    c->work++;
    out[0] = c->st[0];
    out[1] = c->st[1];
    out[2] = c->st[2];
    out[3] = c->st[3];
}

/**
 * The function H of the reference: the parent of two nodes of a tree of the given kind.
 * height and index are the parent's. out may be left or right.
 */
static void tree_parent(shr_ctx_t *c,
                        unsigned kind,
                        uint32_t height,
                        uint64_t index,
                        const uint32_t *left,
                        const uint32_t *right,
                        uint32_t *out) {
    if (kind == SHR_TREE_XMSS) {
        set_adrs(c, SHR_SL_XMSS_TREE, 0, height, (uint32_t) index);
    } else if (kind == SHR_TREE_FORS) {
        set_adrs(c, SHR_SL_FORS_TREE, c->fors_keypair, height, (uint32_t) index);
    } else {
        c->adrs_height = (uint8_t) height;
        c->adrs_index = index;
        set_adrs(c, SHR_SF_FXMSS_TREE, 0, 0, 0);
    }
    thash(c, left, right, out);
}

/* ---------------------------------------------------------------------------------------- */
/* WOTS-TW and WOTS+C                                                                       */
/* ---------------------------------------------------------------------------------------- */

/**
 * Derives the secret start of a WOTS chain and iterates the chain up to hash index `stop`
 * (wots_tw_chain_iter and wots_c_chain_iter of the reference, from 0).
 *
 * type_base is 0 for WOTS-TW and SHR_SF_TYPE_BASE for WOTS+C. prf_word1 and hash_word1 are the
 * first payload words of the PRF and of the hash addresses, which differ for WOTS+C.
 */
static void wots_chain(shr_ctx_t *c,
                       uint32_t type_base,
                       uint32_t prf_word1,
                       uint32_t hash_word1,
                       uint32_t chain_index,
                       uint32_t stop,
                       uint32_t *out) {
    set_adrs(c, type_base + SHR_WOTS_PRF, prf_word1, chain_index, 0);
    thash(c, c->sk_seed, NULL, out);

    // Only the hash index changes from one step to the next. It is the last word of the
    // ADRS, and it is less than 16: all of it is in the half word that ends the ADRS.
    set_adrs(c, type_base + SHR_WOTS_HASH, hash_word1, chain_index, 0);
    for (uint32_t j = 0; j < stop; j++) {
        c->adrs[SHR_ADRS_WORDS - 1] = j << 16;
        thash(c, out, NULL, out);
    }
    tick(c);
}

/**
 * The first payload word of the PRF address of a WOTS+C chain (WotsCPrf of the reference): the
 * structure of the stateful tree.
 */
static uint32_t wots_c_prf_word1(const shr_ctx_t *c) {
    return ((uint32_t) c->fx_balanced << 24) | ((uint32_t) c->fx_depth << 16);
}

/**
 * The length of chain i among those that a 16-byte value stands for: its bits, four at a time,
 * most significant first (base_2b of the reference).
 */
static uint32_t chain_length(const uint32_t *value, uint32_t i) {
    return (value[i >> 3] >> (28 - 4 * (i & 7))) & 15;
}

/**
 * wots_tw_pubkey_gen (stateful false) and wots_c_pubkey_gen (stateful true) of the reference.
 *
 * The key is that of the leaf `keypair` of the XMSS tree at the context's ADRS height and
 * index if stateless, and of the FXMSS leaf at the context's ADRS height and index if stateful
 * (keypair is not used then).
 */
static void wots_pubkey_gen(shr_ctx_t *c, bool stateful, uint32_t keypair, uint32_t *out) {
    sha256_stream_t tips;
    uint32_t tip[SHR_NW];
    const uint32_t type_base = stateful ? SHR_SF_TYPE_BASE : 0;
    const uint32_t chains = stateful ? SHR_WOTS_C_CHAINS : SHR_WOTS_TW_CHAINS;
    const uint32_t word1 = stateful ? 0 : keypair;
    const uint32_t prf_word1 = stateful ? wots_c_prf_word1(c) : keypair;

    // T_sl / T_sf: the hash of all the chain tips, absorbed as they are computed.
    stream_init_midstate(&tips, c->mid);
    set_adrs(c, type_base + SHR_WOTS_PK, word1, 0, 0);
    stream_update_words(&tips, c->w, c->adrs, SHR_ADRS_SIZE);

    for (uint32_t i = 0; i < chains; i++) {
        wots_chain(c, type_base, prf_word1, word1, i, SHR_WOTS_CHAIN_LAST, tip);
        stream_update_words(&tips, c->w, tip, SHR_N);
    }

    stream_final(&tips, c->w);
    copy_words(out, tips.h, SHR_NW);
}

/**
 * Gives the next piece of the signature to the caller, unless signing was aborted.
 */
static void emit(shr_ctx_t *c, const uint8_t *data, size_t len) {
    if (c->err == 0) {
        c->err = c->emit(c->emit_ctx, data, len);
    }
}

static void emit_node(shr_ctx_t *c, const uint32_t *node) {
    uint8_t bytes[SHR_N];

    store_be_words(bytes, node, SHR_NW);
    emit(c, bytes, sizeof(bytes));
}

/**
 * wots_tw_sign of the reference: emits the WOTS-TW signature of a 16-byte message under the
 * leaf `keypair` of the XMSS tree at the context's ADRS height and index.
 */
static void wots_tw_sign(shr_ctx_t *c, uint32_t keypair, const uint32_t *message) {
    uint32_t value[SHR_NW];
    uint32_t checksum = SHR_WOTS_TW_CSUM_MAX;

    for (unsigned i = 0; i < SHR_WOTS_TW_CHAINS1; i++) {
        checksum -= (message[i >> 3] >> (4 * (i & 7))) & 15;
    }

    for (uint32_t i = 0; i < SHR_WOTS_TW_CHAINS && c->err == 0; i++) {
        uint32_t stop;

        if (i < SHR_WOTS_TW_CHAINS1) {
            // The message, four bits at a time, most significant first.
            stop = chain_length(message, i);
        } else {
            // Then the checksum, likewise.
            stop = (checksum >> (4 * (SHR_WOTS_TW_CHAINS - 1 - i))) & 15;
        }
        wots_chain(c, 0, keypair, keypair, i, stop, value);
        emit_node(c, value);
    }
}

/**
 * wots_c_grind_to_constant_sum of the reference, for the FXMSS leaf at the context's ADRS
 * height and index: looks for the lowest counter whose hash with the digest (H_grind) stands
 * for chain lengths that add up to WOTS_C_CONSTANT_SUM. About one counter in 65 does.
 *
 * @param[out] lengths
 *   Receives that hash.
 *
 * @return the counter, or a negative number if there is none (practically impossible).
 */
static int32_t wots_c_grind(shr_ctx_t *c, const uint8_t digest[32], uint32_t *lengths) {
    uint32_t *w = c->w;

    set_adrs(c, SHR_SF_GRIND, 0, 0, 0);
    for (uint32_t counter = 0; counter < SHR_WOTS_C_COUNTERS; counter++) {
        uint32_t sum = 0;

        // The block that follows the midstate is the first 10 bytes of the ADRS (all but its
        // payload words), the digest, eight zero bytes, the counter, and the padding. The
        // digest starts in the middle of a word.
        w[0] = c->adrs[0];
        w[1] = c->adrs[1];
        w[2] = c->adrs[2] | ((uint32_t) digest[0] << 8) | digest[1];
        load_be_words(w + 3, digest + 2, 7);
        w[10] = ((uint32_t) digest[30] << 24) | ((uint32_t) digest[31] << 16);
        w[11] = 0;
        w[12] = counter;
        w[13] = 0x80000000;
        w[14] = 0;
        w[15] = (64 + 10 + 32 + 8 + 2) * 8;

        sha256_compress(c->mid, c->st, w);
        c->work++;
        tick(c);

        for (uint32_t i = 0; i < SHR_WOTS_C_CHAINS; i++) {
            sum += chain_length(c->st, i);
        }
        if (sum == SHR_WOTS_C_SUM) {
            copy_words(lengths, c->st, SHR_NW);
            return (int32_t) counter;
        }
    }
    return -1;
}

/**
 * wots_c_sign of the reference, after the grinding: emits the chain values of the WOTS+C
 * signature under the FXMSS leaf at the context's ADRS height and index.
 *
 * (Out of line, small as its buffer is: it would otherwise be in the frame of fxmss_sign,
 * which is on the stack while the tree is computed.)
 *
 * @param[in] lengths
 *   The hash that wots_c_grind found: the lengths of the chains.
 */
SHR_NOINLINE static void wots_c_sign(shr_ctx_t *c, const uint32_t *lengths) {
    uint32_t value[SHR_NW];

    for (uint32_t i = 0; i < SHR_WOTS_C_CHAINS && c->err == 0; i++) {
        wots_chain(c, SHR_SF_TYPE_BASE, wots_c_prf_word1(c), 0, i, chain_length(lengths, i), value);
        emit_node(c, value);
    }
}

/* ---------------------------------------------------------------------------------------- */
/* Merkle trees                                                                             */
/* ---------------------------------------------------------------------------------------- */

/**
 * Computes a leaf of a tree of the given kind.
 *
 * XMSS: the WOTS-TW public key `index`. FORS: the hash of the secret of the leaf at
 * forest-wide index `index`. FXMSS: the WOTS+C public key of the leaf at `height` and `index`
 * (height is not used for the other kinds, whose leaves are all at height 0).
 */
static void tree_leaf(shr_ctx_t *c, unsigned kind, uint32_t height, uint64_t index, uint32_t *out) {
    if (kind == SHR_TREE_XMSS) {
        wots_pubkey_gen(c, false, (uint32_t) index, out);
    } else if (kind == SHR_TREE_FORS) {
        set_adrs(c, SHR_SL_FORS_PRF, c->fors_keypair, 0, (uint32_t) index);
        thash(c, c->sk_seed, NULL, out);
        set_adrs(c, SHR_SL_FORS_TREE, c->fors_keypair, 0, (uint32_t) index);
        thash(c, out, NULL, out);
        tick(c);
    } else {
        c->adrs_height = (uint8_t) height;
        c->adrs_index = index;
        wots_pubkey_gen(c, true, 0, out);
    }
}

/**
 * xmss_node and fors_node of the reference, and fxmss_node for a balanced tree: computes the
 * node that is `height` levels above the leaves and whose leftmost leaf is `first_leaf`.
 *
 * @param[in]  leaf_height
 *   Height of the leaves as their ADRS has it: 0 for XMSS and FORS, and SHR_FXMSS_HEIGHT minus
 *   the depth of the tree for FXMSS.
 * @param[in]  height
 *   Height of the node above the leaves, at most 64.
 * @param[in]  first_leaf
 *   Index of the leftmost leaf below the node: the index of the node times 2^height.
 * @param[out] stack
 *   Scratch memory of height * SHR_NW words: the left nodes that wait for their sibling.
 * @param[out] out
 *   The node.
 */
static void treehash(shr_ctx_t *c,
                     unsigned kind,
                     uint32_t leaf_height,
                     uint32_t height,
                     uint64_t first_leaf,
                     uint32_t *stack,
                     uint32_t *out) {
    for (uint64_t leaf = first_leaf;; leaf++) {
        uint64_t node_index = leaf;
        uint32_t h = 0;

        tree_leaf(c, kind, leaf_height, leaf, out);

        // As long as the node is a right child, its left sibling is waiting: replace both
        // with their parent.
        while (h < height && (node_index & 1) != 0) {
            node_index >>= 1;
            h++;
            tree_parent(c, kind, leaf_height + h, node_index, stack + (h - 1) * SHR_NW, out, out);
        }
        // Only the last leaf is a right child at every level: the node is complete.
        if (h == height) {
            return;
        }
        // A left child waits for its sibling.
        copy_words(stack + h * SHR_NW, out, SHR_NW);
    }
}

/**
 * Emits the authentication path of a leaf, lowest sibling first, and computes the root.
 *
 * This is the part after the WOTS-TW signature of xmss_sign followed by xmss_pubkey_from_sig,
 * and the part after the secret of fors_sign followed by fors_pubkey_from_sig.
 *
 * @param[in]     height
 *   Height of the tree: SHR_XMSS_HEIGHT or SHR_FORS_HEIGHT.
 * @param[in]     leaf_index
 *   Index of the leaf (forest-wide for FORS).
 * @param[out]    stack
 *   Scratch memory of (height - 1) * SHR_NW words for treehash.
 * @param[in,out] node
 *   The leaf on entry, the root of its tree on return.
 */
static void auth_path(shr_ctx_t *c,
                      unsigned kind,
                      uint32_t height,
                      uint32_t leaf_index,
                      uint32_t *stack,
                      uint32_t *node) {
    uint32_t sibling[SHR_NW];

    for (uint32_t j = 0; j < height && c->err == 0; j++) {
        const uint32_t index = leaf_index >> j;

        treehash(c, kind, 0, j, (index ^ 1) << j, stack, sibling);
        emit_node(c, sibling);
        if ((index & 1) != 0) {
            tree_parent(c, kind, j + 1, index >> 1, sibling, node, node);
        } else {
            tree_parent(c, kind, j + 1, index >> 1, node, sibling, node);
        }
    }
}

/**
 * xmss_node of the reference for the root of the XMSS tree at the context's ADRS height and
 * index.
 */
SHR_NOINLINE static void xmss_root(shr_ctx_t *c, uint32_t *out) {
    uint32_t stack[SHR_XMSS_ROOT_STACK_NODES * SHR_NW];

    treehash(c, SHR_TREE_XMSS, 0, SHR_XMSS_HEIGHT, 0, stack, out);
}

/**
 * fxmss_node of the reference for the root of a balanced stateful tree, of depth
 * c->fx_depth <= SHRINCS_BALANCED_DEPTH_SUPPORTED.
 */
SHR_NOINLINE static void bxmss_root(shr_ctx_t *c, uint32_t *out) {
    uint32_t stack[SHR_BXMSS_ROOT_STACK_NODES * SHR_NW];
    const uint32_t depth = c->fx_depth;

    treehash(c, SHR_TREE_FXMSS, SHR_FXMSS_HEIGHT - depth, depth, 0, stack, out);
}

/**
 * fxmss_node of the reference for the node of index 0 at depth `node_depth` of an unbalanced
 * stateful tree, of depth c->fx_depth >= node_depth. At depth 0 it is the root.
 *
 * The tree is a spine of nodes of index 0, each with a leaf of index 1 as its right child,
 * that ends with a leaf at the depth of the tree: start from that last leaf and go up.
 */
static void uxmss_node(shr_ctx_t *c, uint32_t node_depth, uint32_t *out) {
    uint32_t right[SHR_NW];
    uint32_t depth = c->fx_depth;

    tree_leaf(c, SHR_TREE_FXMSS, SHR_FXMSS_HEIGHT - depth, 0, out);
    while (depth > node_depth) {
        tree_leaf(c, SHR_TREE_FXMSS, SHR_FXMSS_HEIGHT - depth, 1, right);
        depth--;
        tree_parent(c, SHR_TREE_FXMSS, SHR_FXMSS_HEIGHT - depth, 0, out, right, out);
    }
}

/**
 * The index of the ancestor of a leaf that is `level` levels above it. Beyond the width of an
 * index there is only node 0.
 */
static uint64_t ancestor_index(uint64_t leaf_index, uint32_t level) {
    return level < SHR_FXMSS_INDEX_BITS ? leaf_index >> level : 0;
}

/**
 * fxmss_node of the reference for a node of the authentication path of a leaf of the stateful
 * tree: the sibling of the ancestor of the leaf that is `level` levels above it.
 *
 * @param[in]  leaf_depth
 *   Depth of the leaf, at least 1.
 * @param[in]  leaf_index
 *   Index of the leaf.
 * @param[in]  level
 *   Less than leaf_depth.
 * @param[out] stack
 *   Scratch memory of level * SHR_NW words for treehash. Only a balanced tree uses it.
 * @param[out] out
 *   The node.
 */
static void fxmss_sibling(shr_ctx_t *c,
                          uint32_t leaf_depth,
                          uint64_t leaf_index,
                          uint32_t level,
                          uint32_t *stack,
                          uint32_t *out) {
    const uint64_t index = ancestor_index(leaf_index, level) ^ 1;
    const uint32_t depth = leaf_depth - level;

    if (c->fx_balanced != 0) {
        // The root of a subtree of 2^level leaves.
        treehash(c,
                 SHR_TREE_FXMSS,
                 SHR_FXMSS_HEIGHT - leaf_depth,
                 level,
                 index << level,
                 stack,
                 out);
    } else if (index != 0) {
        // The leaf that hangs from the spine at that depth.
        tree_leaf(c, SHR_TREE_FXMSS, SHR_FXMSS_HEIGHT - depth, 1, out);
    } else {
        // The spine below a leaf of index 1: everything deeper than that leaf.
        uxmss_node(c, depth, out);
    }
}

/* ---------------------------------------------------------------------------------------- */
/* FORS and SLH-DSA                                                                         */
/* ---------------------------------------------------------------------------------------- */

/**
 * fors_sign followed by fors_pubkey_from_sig of the reference: emits the FORS signature of the
 * digest, and computes the FORS public key that the hypertree then signs. The FORS key is the
 * one at c->fors_keypair in the XMSS tree at the context's ADRS height and index.
 */
SHR_NOINLINE static void fors_sign(shr_ctx_t *c,
                                   const uint8_t digest[SHR_FORS_DIGEST_SIZE],
                                   uint32_t *pubkey) {
    sha256_stream_t roots;
    uint32_t stack[SHR_FORS_AUTH_STACK_NODES * SHR_NW];
    uint32_t node[SHR_NW];
    uint32_t acc = 0;   // bits of the digest read and not yet used, in its low bits
    unsigned bits = 0;  // how many of them
    unsigned pos = 0;   // bytes of the digest read

    // T_k: the hash of the roots of all the trees, absorbed as they are computed.
    stream_init_midstate(&roots, c->mid);
    set_adrs(c, SHR_SL_FORS_ROOTS, c->fors_keypair, 0, 0);
    stream_update_words(&roots, c->w, c->adrs, SHR_ADRS_SIZE);

    for (uint32_t i = 0; i < SHR_FORS_TREES && c->err == 0; i++) {
        uint32_t leaf_index;

        // base_2b: the next SHR_FORS_HEIGHT bits of the digest select the leaf of tree i.
        while (bits < SHR_FORS_HEIGHT) {
            acc = (acc << 8) | digest[pos++];
            bits += 8;
        }
        bits -= SHR_FORS_HEIGHT;
        leaf_index = (i << SHR_FORS_HEIGHT) + ((acc >> bits) & ((1u << SHR_FORS_HEIGHT) - 1));

        // The secret of that leaf is revealed, followed by its authentication path.
        set_adrs(c, SHR_SL_FORS_PRF, c->fors_keypair, 0, leaf_index);
        thash(c, c->sk_seed, NULL, node);
        emit_node(c, node);
        set_adrs(c, SHR_SL_FORS_TREE, c->fors_keypair, 0, leaf_index);
        thash(c, node, NULL, node);
        auth_path(c, SHR_TREE_FORS, SHR_FORS_HEIGHT, leaf_index, stack, node);

        stream_update_words(&roots, c->w, node, SHR_N);
    }

    stream_final(&roots, c->w);
    copy_words(pubkey, roots.h, SHR_NW);
}

/**
 * Absorbs the message, which can be long: a block at a time, with the tick callback called as
 * often as everywhere else.
 */
static void stream_update_message(shr_ctx_t *c,
                                  sha256_stream_t *s,
                                  const uint8_t *msg,
                                  size_t len) {
    while (len > 0) {
        const size_t take = len < 64 ? len : 64;

        stream_update(s, c->w, msg, take);
        msg += take;
        len -= take;
        c->work++;
        tick(c);
    }
}

/**
 * Computes the randomizer R and the digest of the message, for either component.
 *
 * Stateless (leaf is NULL): PRF_msg_sl of the reference, with opt_rand = pk_seed, and
 * H_msg_sl, of the message 0x00 || 0x00 || sf_root || msg, which is what slh_dsa_sign hashes
 * for an empty context once shrincs_sign has prepended sf_root.
 *
 * Stateful (leaf is the SHR_LEAF_SIZE bytes of the position of the signing leaf): PRF_msg_sf
 * and H_msg_sf, of the message 0x00 || 0x00 || sl_root || msg that shrincs_sign binds to the
 * stateless component in the same manner.
 *
 * The two are the same computation, in which the root of the component that signs and the
 * root of the other one trade places. The stateful one also hashes the leaf, and pads the
 * HMAC key with 0xFF instead of zeros.
 */
SHR_NOINLINE static void message_digest(shr_ctx_t *c,
                                        const uint8_t *sk_prf,
                                        const uint8_t *pubkey,
                                        const uint8_t *leaf,
                                        const uint8_t *msg,
                                        size_t msg_len,
                                        uint8_t randomizer[SHR_N],
                                        uint8_t digest[32]) {
    sha256_stream_t s;
    uint8_t key[64];
    uint8_t inner[32];
    const bool stateful = leaf != NULL;
    const size_t leaf_len = stateful ? SHR_LEAF_SIZE : 0;
    const uint8_t *pk_seed = pubkey;
    const uint8_t *own_root = pubkey + (stateful ? 2 : 1) * SHR_N;    // of what signs
    const uint8_t *other_root = pubkey + (stateful ? 1 : 2) * SHR_N;  // bound into the message
    const uint8_t zeros[4] = {0, 0, 0, 0};

    // R = HMAC-SHA-256(key, pk_seed || leaf || 0x00 || 0x00 || other_root || msg)[0:16].
    // The key is sk_prf, padded to a block; 0x36 and 0x5c are HMAC's ipad and opad.
    memset(key, stateful ? 0xFF ^ 0x36 : 0x36, sizeof(key));
    for (unsigned i = 0; i < SHR_N; i++) {
        key[i] = sk_prf[i] ^ 0x36;
    }
    stream_init(&s);
    stream_update(&s, c->w, key, sizeof(key));
    stream_update(&s, c->w, pk_seed, SHR_N);
    stream_update(&s, c->w, leaf, leaf_len);
    stream_update(&s, c->w, zeros, 2);  // domain separator 0, and the length of the context
    stream_update(&s, c->w, other_root, SHR_N);
    stream_update_message(c, &s, msg, msg_len);
    stream_final(&s, c->w);
    store_be_words(inner, s.h, 8);

    for (unsigned i = 0; i < sizeof(key); i++) {
        key[i] ^= 0x36 ^ 0x5c;
    }
    stream_init(&s);
    stream_update(&s, c->w, key, sizeof(key));
    stream_update(&s, c->w, inner, sizeof(inner));
    stream_final(&s, c->w);
    store_be_words(randomizer, s.h, SHR_NW);

    // digest = SHA-256(R || pk_seed || SHA-256(R || pk_seed || own_root || leaf || M) || tail),
    // where M = 0x00 || 0x00 || other_root || msg, and tail is the leaf again if stateful and
    // 0^4 if stateless. pk_seed is not padded to a block here.
    stream_init(&s);
    stream_update(&s, c->w, randomizer, SHR_N);
    stream_update(&s, c->w, pk_seed, SHR_N);
    stream_update(&s, c->w, own_root, SHR_N);
    stream_update(&s, c->w, leaf, leaf_len);
    stream_update(&s, c->w, zeros, 2);
    stream_update(&s, c->w, other_root, SHR_N);
    stream_update_message(c, &s, msg, msg_len);
    stream_final(&s, c->w);
    store_be_words(inner, s.h, 8);

    stream_init(&s);
    stream_update(&s, c->w, randomizer, SHR_N);
    stream_update(&s, c->w, pk_seed, SHR_N);
    stream_update(&s, c->w, inner, sizeof(inner));
    if (stateful) {
        stream_update(&s, c->w, leaf, leaf_len);
    } else {
        stream_update(&s, c->w, zeros, 4);
    }
    stream_final(&s, c->w);
    store_be_words(digest, s.h, 8);

    // The HMAC key and state went through these (and through c->w, which the caller wipes
    // with the rest of the context).
    wipe(&s, sizeof(s));
    wipe(key, sizeof(key));
    wipe(inner, sizeof(inner));
}

/**
 * xmss_sign followed by xmss_pubkey_from_sig of the reference: emits the XMSS signature of a
 * 16-byte message under the leaf `leaf_index` of the XMSS tree at the context's ADRS height
 * and index, and computes the root of that tree.
 *
 * @param[in,out] node
 *   The message on entry, the root of the tree on return (not if signing was aborted).
 */
SHR_NOINLINE static void xmss_sign(shr_ctx_t *c, uint32_t leaf_index, uint32_t *node) {
    uint32_t stack[SHR_XMSS_AUTH_STACK_NODES * SHR_NW];

    wots_tw_sign(c, leaf_index, node);
    if (c->err != 0) {
        return;
    }
    wots_pubkey_gen(c, false, leaf_index, node);
    auth_path(c, SHR_TREE_XMSS, SHR_XMSS_HEIGHT, leaf_index, stack, node);
}

/* ---------------------------------------------------------------------------------------- */
/* Stateful signing                                                                         */
/* ---------------------------------------------------------------------------------------- */

/**
 * The structures that shrincs_keygen of the reference accepts, less the balanced trees that
 * are too deep for this build.
 *
 * @return SHRINCS_OK, SHRINCS_ERR_INVALID_STRUCTURE or SHRINCS_ERR_UNSUPPORTED_DEPTH.
 */
static int fxmss_check_structure(uint8_t sf_shape, uint8_t sf_depth) {
    if (sf_shape != SHRINCS_SHAPE_UNBALANCED && sf_shape != SHRINCS_SHAPE_BALANCED) {
        return SHRINCS_ERR_INVALID_STRUCTURE;
    }
    if (sf_shape == SHRINCS_SHAPE_BALANCED) {
        if (sf_depth > SHR_BXMSS_MAX_DEPTH) {
            return SHRINCS_ERR_INVALID_STRUCTURE;
        }
        if (sf_depth > SHRINCS_BALANCED_DEPTH_SUPPORTED) {
            return SHRINCS_ERR_UNSUPPORTED_DEPTH;
        }
    }
    return SHRINCS_OK;
}

/**
 * shrincs_sf_leaf_select of the reference: the leaf that signs when the key has issued
 * `state_ctr` stateful signatures before. The structure must be valid.
 *
 * An unbalanced tree is used from the top: counter 0 selects the leaf of depth 1, whose
 * signature is the shortest, and the last two counters the two leaves at the depth of the
 * tree. A balanced tree is used from left to right.
 *
 * @param[out] leaf_depth
 *   Depth of the leaf (FXMSS_HEIGHT minus its height), at least 1.
 * @param[out] leaf_index
 *   Index of the leaf at that depth.
 *
 * @return false if the counter selects no leaf: it is beyond the last one, or the depth of the
 * tree is 0, which leaves it without a leaf that may sign.
 */
static bool fxmss_leaf_select(uint8_t sf_shape,
                              uint8_t sf_depth,
                              uint64_t state_ctr,
                              uint32_t *leaf_depth,
                              uint64_t *leaf_index) {
    if (sf_depth == 0) {
        return false;
    }
    if (sf_shape == SHRINCS_SHAPE_BALANCED) {
        // (At the width of an index every counter selects a leaf, and the shift would overflow.)
        if (sf_depth < SHR_FXMSS_INDEX_BITS && state_ctr >= (uint64_t) 1 << sf_depth) {
            return false;
        }
        *leaf_depth = sf_depth;
        *leaf_index = state_ctr;
        return true;
    }
    if (state_ctr > sf_depth) {
        return false;
    }
    if (state_ctr == sf_depth) {
        *leaf_depth = sf_depth;
        *leaf_index = 0;
    } else {
        *leaf_depth = (uint32_t) state_ctr + 1;
        *leaf_index = 1;
    }
    return true;
}

/**
 * Bytes that the index of a leaf of that depth takes in a signature: as many as the largest
 * index at that depth does.
 */
static uint32_t leaf_index_size(uint32_t leaf_depth) {
    return ((leaf_depth < SHR_FXMSS_INDEX_BITS ? leaf_depth : SHR_FXMSS_INDEX_BITS) + 7) / 8;
}

/**
 * The part of the stateful path of shrincs_sign of the reference that depends on the message,
 * for the leaf at the context's ADRS height and index: the randomizer R (PRF_msg_sf), the
 * digest (H_msg_sf) and the grinding (wots_c_grind_to_constant_sum).
 *
 * It comes first, and in a function of its own, so that the buffers of the message hashes are
 * no longer on the stack when the tree is computed, which is what needs the most stack.
 *
 * @param[in]  leaf_depth
 *   Depth of the signing leaf.
 * @param[out] head
 *   Receives the signature up to the WOTS+C chain values: the indicator byte (the height of
 *   the leaf), R, the index of the leaf and the grinding counter.
 * @param[out] lengths
 *   Receives the hash that stands for the lengths of the chains of the signature.
 *
 * @return SHRINCS_OK or SHRINCS_ERR_GRIND_EXHAUSTED.
 */
SHR_NOINLINE static int sf_sign_message(shr_ctx_t *c,
                                        const uint8_t *sk_prf,
                                        const uint8_t *pubkey,
                                        const uint8_t *msg,
                                        size_t msg_len,
                                        uint32_t leaf_depth,
                                        uint8_t head[SHR_SF_HEAD_SIZE_MAX],
                                        uint32_t *lengths) {
    uint8_t digest[32];
    uint8_t leaf[SHR_LEAF_SIZE];
    const uint32_t index_size = leaf_index_size(leaf_depth);
    int32_t counter;

    leaf[0] = c->adrs_height;
    put_be32(leaf + 1, (uint32_t) (c->adrs_index >> 32));
    put_be32(leaf + 5, (uint32_t) c->adrs_index);

    head[0] = leaf[0];
    message_digest(c, sk_prf, pubkey, leaf, msg, msg_len, head + 1, digest);
    // The signature has the low bytes of the index: the others are zero for every leaf of
    // that depth.
    memcpy(head + SHR_SF_HEAD_SIZE, leaf + SHR_LEAF_SIZE - index_size, index_size);

    counter = wots_c_grind(c, digest, lengths);
    if (counter < 0) {
        return SHRINCS_ERR_GRIND_EXHAUSTED;
    }
    head[SHR_SF_HEAD_SIZE + index_size] = (uint8_t) (counter >> 8);
    head[SHR_SF_HEAD_SIZE + index_size + 1] = (uint8_t) counter;
    return SHRINCS_OK;
}

/**
 * The rest of the stateful path of shrincs_sign: checks that the leaf and its authentication
 * path lead to sf_root (fxmss_pubkey_from_sig of the reference, with the public key of the
 * leaf in place of the one a verifier recovers from the signature), then emits the signature:
 * its head, the WOTS+C chain values (wots_c_sign of the reference) and the path (the rest of
 * its fxmss_sign).
 *
 * Nothing is emitted before the root is known to be right: a signature made for a wrong
 * sf_root would not verify, and would have used the one-time key all the same. The nodes of
 * the path are nearly all the work, so those that fit are kept in a buffer between the check
 * and their emission. For a balanced tree that is all of them, and they are computed from the
 * top of the path down, so that the entries of the buffer below a node, which are not written
 * yet, are the stack that treehash needs to compute it. Those that do not fit (an unbalanced
 * tree, from SHR_FXMSS_PATH_NODES levels above the leaf) are single leaves, computed once for
 * the check and once more to emit them.
 *
 * @param[in] sf_root
 *   The sf_root of the public key.
 * @param[in] head
 *   What sf_sign_message made.
 * @param[in] lengths
 *   Likewise.
 *
 * @return SHRINCS_OK, SHRINCS_ERR_KEY_MISMATCH (nothing was emitted), or the non-zero value
 * that the emit callback returned.
 */
SHR_NOINLINE static int fxmss_sign(shr_ctx_t *c,
                                   const uint8_t *sf_root,
                                   uint32_t leaf_depth,
                                   uint64_t leaf_index,
                                   const uint8_t *head,
                                   const uint32_t *lengths) {
    uint32_t path[SHR_FXMSS_PATH_NODES * SHR_NW];
    uint32_t node[SHR_NW];
    uint32_t sibling[SHR_NW];
    const uint32_t leaf_height = SHR_FXMSS_HEIGHT - leaf_depth;
    const uint32_t kept = leaf_depth < SHR_FXMSS_PATH_NODES ? leaf_depth : SHR_FXMSS_PATH_NODES;
    uint32_t wrong = 0;

    for (uint32_t level = kept; level-- > 0;) {
        fxmss_sibling(c, leaf_depth, leaf_index, level, path, path + level * SHR_NW);
    }

    tree_leaf(c, SHR_TREE_FXMSS, leaf_height, leaf_index, node);
    for (uint32_t level = 0; level < leaf_depth; level++) {
        const uint64_t index = ancestor_index(leaf_index, level);
        const uint32_t *other = sibling;

        if (level < kept) {
            other = path + level * SHR_NW;
        } else {
            // (Only an unbalanced tree has a path that long, and its nodes need no stack.)
            fxmss_sibling(c, leaf_depth, leaf_index, level, NULL, sibling);
        }
        if ((index & 1) != 0) {
            tree_parent(c, SHR_TREE_FXMSS, leaf_height + level + 1, index >> 1, other, node, node);
        } else {
            tree_parent(c, SHR_TREE_FXMSS, leaf_height + level + 1, index >> 1, node, other, node);
        }
    }

    // Both roots are public.
    load_be_words(sibling, sf_root, SHR_NW);
    for (unsigned i = 0; i < SHR_NW; i++) {
        wrong |= node[i] ^ sibling[i];
    }
    if (wrong != 0) {
        return SHRINCS_ERR_KEY_MISMATCH;
    }

    emit(c, head, SHR_SF_HEAD_SIZE);
    emit(c, head + SHR_SF_HEAD_SIZE, leaf_index_size(leaf_depth) + 2);

    c->adrs_height = (uint8_t) leaf_height;
    c->adrs_index = leaf_index;
    wots_c_sign(c, lengths);

    for (uint32_t level = 0; level < leaf_depth && c->err == 0; level++) {
        if (level < kept) {
            emit_node(c, path + level * SHR_NW);
        } else {
            fxmss_sibling(c, leaf_depth, leaf_index, level, NULL, node);
            emit_node(c, node);
        }
    }
    return c->err;
}

/* ---------------------------------------------------------------------------------------- */
/* SHRINCS                                                                                  */
/* ---------------------------------------------------------------------------------------- */

int shrincs_keygen_pubkey(const uint8_t seed[SHRINCS_SEED_SIZE],
                          uint8_t sf_shape,
                          uint8_t sf_depth,
                          uint8_t pubkey[SHRINCS_PUBKEY_SIZE],
                          shrincs_tick_cb_t tick_cb,
                          void *tick_ctx) {
    shr_ctx_t c;
    uint32_t roots[2 * SHR_NW];
    int ret;

    if (seed == NULL || pubkey == NULL) {
        return SHRINCS_ERR_INVALID_ARGUMENT;
    }
    ret = fxmss_check_structure(sf_shape, sf_depth);
    if (ret != SHRINCS_OK) {
        return ret;
    }

    ctx_init(&c, seed, tick_cb, tick_ctx);

    // sl_root: the root of the only XMSS tree of the top layer of the hypertree.
    c.adrs_height = SHR_LAYERS - 1;
    c.adrs_index = 0;
    xmss_root(&c, roots);

    // sf_root: the root of the stateful tree.
    c.fx_balanced = sf_shape == SHRINCS_SHAPE_BALANCED;
    c.fx_depth = sf_depth;
    if (c.fx_balanced != 0) {
        bxmss_root(&c, roots + SHR_NW);
    } else {
        uxmss_node(&c, 0, roots + SHR_NW);
    }

    // pk_seed || sl_root || sf_root. The seed is not read after this, so pubkey may be seed.
    memmove(pubkey, seed + 2 * SHR_N, SHR_N);
    store_be_words(pubkey + SHR_N, roots, 2 * SHR_NW);

    // The context held secrets derived from sk_seed. The tree nodes are all public.
    wipe(&c, sizeof(c));
    return SHRINCS_OK;
}

int shrincs_sign_stateless(const uint8_t seed[SHRINCS_SEED_SIZE],
                           const uint8_t pubkey[SHRINCS_PUBKEY_SIZE],
                           const uint8_t *msg,
                           size_t msg_len,
                           shrincs_emit_cb_t emit_cb,
                           void *emit_ctx,
                           shrincs_tick_cb_t tick_cb,
                           void *tick_ctx) {
    shr_ctx_t c;
    uint8_t digest[32];
    uint8_t head[1 + SHR_N];
    uint32_t node[SHR_NW];
    uint64_t tree_index = 0;
    uint32_t leaf_index;
    int ret;

    if (seed == NULL || pubkey == NULL || emit_cb == NULL || (msg == NULL && msg_len != 0)) {
        return SHRINCS_ERR_INVALID_ARGUMENT;
    }
    // pk_seed is public: comparing it leaks nothing.
    if (memcmp(seed + 2 * SHR_N, pubkey, SHR_N) != 0) {
        return SHRINCS_ERR_KEY_MISMATCH;
    }

    ctx_init(&c, seed, tick_cb, tick_ctx);
    c.emit = emit_cb;
    c.emit_ctx = emit_ctx;

    // The indicator byte of a stateless signature, then the randomizer.
    head[0] = SHR_FXMSS_HEIGHT;
    message_digest(&c, seed + SHR_N, pubkey, NULL, msg, msg_len, head + 1, digest);
    emit(&c, head, sizeof(head));

    // slh_dsa_digest_message: the digest gives the FORS message, then the index of the XMSS
    // tree of the bottom layer (36 bits), then the index of the leaf in that tree (9 bits).
    for (unsigned i = 0; i < SHR_TREE_INDEX_SIZE; i++) {
        tree_index = (tree_index << 8) | digest[SHR_FORS_DIGEST_SIZE + i];
    }
    tree_index &= ((uint64_t) 1 << (SHR_XMSS_HEIGHT * (SHR_LAYERS - 1))) - 1;
    leaf_index = (((uint32_t) digest[SHR_FORS_DIGEST_SIZE + SHR_TREE_INDEX_SIZE] << 8) |
                  digest[SHR_FORS_DIGEST_SIZE + SHR_TREE_INDEX_SIZE + 1]) &
                 ((1u << SHR_XMSS_HEIGHT) - 1);

    // The FORS key at that leaf signs the digest.
    c.adrs_height = 0;
    c.adrs_index = tree_index;
    c.fors_keypair = leaf_index;
    if (c.err == 0) {
        fors_sign(&c, digest, node);
    }

    // hypertree_sign: each layer signs the root of the tree below it, starting with the FORS
    // public key.
    for (unsigned layer = 0; layer < SHR_LAYERS && c.err == 0; layer++) {
        c.adrs_height = (uint8_t) layer;
        c.adrs_index = tree_index;
        xmss_sign(&c, leaf_index, node);

        leaf_index = (uint32_t) tree_index & ((1u << SHR_XMSS_HEIGHT) - 1);
        tree_index >>= SHR_XMSS_HEIGHT;
    }

    ret = c.err;
    if (ret == 0) {
        // The root of the top layer must be the sl_root of the public key. Both are public.
        store_be_words(head, node, SHR_NW);
        if (memcmp(head, pubkey + SHR_N, SHR_N) != 0) {
            ret = SHRINCS_ERR_KEY_MISMATCH;
        }
    }

    wipe(&c, sizeof(c));
    return ret;
}

size_t shrincs_stateful_signature_size(uint8_t sf_shape, uint8_t sf_depth, uint64_t state_ctr) {
    uint64_t leaf_index;
    uint32_t leaf_depth;

    if (fxmss_check_structure(sf_shape, sf_depth) != SHRINCS_OK ||
        !fxmss_leaf_select(sf_shape, sf_depth, state_ctr, &leaf_depth, &leaf_index)) {
        return 0;
    }
    // The head, the WOTS+C chain values, and the path: a node for each level above the leaf.
    return SHR_SF_HEAD_SIZE + leaf_index_size(leaf_depth) + 2 +
           (SHR_WOTS_C_CHAINS + (size_t) leaf_depth) * SHR_N;
}

int shrincs_sign_stateful(const uint8_t seed[SHRINCS_SEED_SIZE],
                          const uint8_t pubkey[SHRINCS_PUBKEY_SIZE],
                          uint8_t sf_shape,
                          uint8_t sf_depth,
                          uint64_t state_ctr,
                          const uint8_t *msg,
                          size_t msg_len,
                          shrincs_emit_cb_t emit_cb,
                          void *emit_ctx,
                          shrincs_tick_cb_t tick_cb,
                          void *tick_ctx) {
    shr_ctx_t c;
    uint8_t head[SHR_SF_HEAD_SIZE_MAX];
    uint32_t lengths[SHR_NW];
    uint64_t leaf_index;
    uint32_t leaf_depth;
    int ret;

    if (seed == NULL || pubkey == NULL || emit_cb == NULL || (msg == NULL && msg_len != 0)) {
        return SHRINCS_ERR_INVALID_ARGUMENT;
    }
    ret = fxmss_check_structure(sf_shape, sf_depth);
    if (ret != SHRINCS_OK) {
        return ret;
    }
    if (!fxmss_leaf_select(sf_shape, sf_depth, state_ctr, &leaf_depth, &leaf_index)) {
        return SHRINCS_ERR_NO_LEAF;
    }
    // pk_seed is public: comparing it leaks nothing.
    if (memcmp(seed + 2 * SHR_N, pubkey, SHR_N) != 0) {
        return SHRINCS_ERR_KEY_MISMATCH;
    }

    ctx_init(&c, seed, tick_cb, tick_ctx);
    c.emit = emit_cb;
    c.emit_ctx = emit_ctx;
    c.fx_balanced = sf_shape == SHRINCS_SHAPE_BALANCED;
    c.fx_depth = sf_depth;
    c.adrs_height = (uint8_t) (SHR_FXMSS_HEIGHT - leaf_depth);
    c.adrs_index = leaf_index;

    ret = sf_sign_message(&c, seed + SHR_N, pubkey, msg, msg_len, leaf_depth, head, lengths);
    if (ret == SHRINCS_OK) {
        ret = fxmss_sign(&c, pubkey + 2 * SHR_N, leaf_depth, leaf_index, head, lengths);
    }

    // The context held secrets derived from sk_seed. The head and the chain lengths are part
    // of the signature, or follow from it.
    wipe(&c, sizeof(c));
    return ret;
}
