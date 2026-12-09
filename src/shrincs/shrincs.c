/*
  SHRINCS public key generation and stateless signing. See shrincs.h.

  The names and the structure follow the reference implementation (shrincs.py of the SHRINCS
  BIP), which is the specification of every byte that is hashed here.

  Every tweaked hash of the scheme is SHA-256(pk_seed || 0^48 || ADRS || M) truncated to 16
  bytes. Its first block is constant for a key, so the SHA-256 state after that block (the
  "midstate") is computed once per call and every tweaked hash resumes from a copy of it. F,
  H and PRF then cost a single compression each, and they are nearly all the work: about
  300,000 of them for a public key and 1,700,000 for a signature.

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
#define SHR_LAYERS           5    // SPHX_LAYER_COUNT
#define SHR_XMSS_HEIGHT      9    // SPHX_XMSS_HEIGHT
#define SHR_FORS_HEIGHT      13   // SPHX_FORS_HEIGHT
#define SHR_FORS_TREES       10   // SPHX_FORS_COUNT
#define SHR_FORS_DIGEST_SIZE 17   // FORS_DIGEST_SIZE
#define SHR_TREE_INDEX_SIZE  5    // SPHX_DIGEST_TREE_INDEX_SIZE
#define SHR_FXMSS_HEIGHT     255  // FXMSS_HEIGHT, also the indicator byte of a stateless signature
#define SHR_BXMSS_MAX_DEPTH  64   // BXMSS_MAX_DEPTH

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
    const uint32_t prf_word1 =
        stateful ? ((uint32_t) c->fx_balanced << 24) | ((uint32_t) c->fx_depth << 16) : keypair;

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
            stop = (message[i >> 3] >> (28 - 4 * (i & 7))) & 15;
        } else {
            // Then the checksum, likewise.
            stop = (checksum >> (4 * (SHR_WOTS_TW_CHAINS - 1 - i))) & 15;
        }
        wots_chain(c, 0, keypair, keypair, i, stop, value);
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
                     uint32_t first_leaf,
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
 * fxmss_node of the reference for the root of an unbalanced stateful tree, of depth
 * c->fx_depth.
 *
 * The tree is a spine of nodes of index 0, each with a leaf of index 1 as its right child,
 * that ends with a leaf at the depth of the tree: start from that last leaf and go up.
 */
static void uxmss_root(shr_ctx_t *c, uint32_t *out) {
    uint32_t right[SHR_NW];
    uint32_t depth = c->fx_depth;

    tree_leaf(c, SHR_TREE_FXMSS, SHR_FXMSS_HEIGHT - depth, 0, out);
    while (depth > 0) {
        tree_leaf(c, SHR_TREE_FXMSS, SHR_FXMSS_HEIGHT - depth, 1, right);
        depth--;
        tree_parent(c, SHR_TREE_FXMSS, SHR_FXMSS_HEIGHT - depth, 0, out, right, out);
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
 * Computes the randomizer R (PRF_msg_sl of the reference, with opt_rand = pk_seed) and the
 * digest (H_msg_sl) of the message 0x00 || 0x00 || sf_root || msg, which is what
 * slh_dsa_sign hashes for an empty context once shrincs_sign has prepended sf_root.
 */
SHR_NOINLINE static void message_digest(shr_ctx_t *c,
                                        const uint8_t *sk_prf,
                                        const uint8_t *pubkey,
                                        const uint8_t *msg,
                                        size_t msg_len,
                                        uint8_t randomizer[SHR_N],
                                        uint8_t digest[32]) {
    sha256_stream_t s;
    uint8_t key[64];
    uint8_t inner[32];
    const uint8_t *pk_seed = pubkey;
    const uint8_t *sl_root = pubkey + SHR_N;
    const uint8_t *sf_root = pubkey + 2 * SHR_N;
    const uint8_t zeros[4] = {0, 0, 0, 0};

    // R = HMAC-SHA-256(sk_prf, pk_seed || 0x00 || 0x00 || sf_root || msg)[0:16].
    // The key is padded with zeros to a block; 0x36 and 0x5c are HMAC's ipad and opad.
    memset(key, 0x36, sizeof(key));
    for (unsigned i = 0; i < SHR_N; i++) {
        key[i] ^= sk_prf[i];
    }
    stream_init(&s);
    stream_update(&s, c->w, key, sizeof(key));
    stream_update(&s, c->w, pk_seed, SHR_N);
    stream_update(&s, c->w, zeros, 2);  // domain separator 0, and the length of the context
    stream_update(&s, c->w, sf_root, SHR_N);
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

    // digest = SHA-256(R || pk_seed || SHA-256(R || pk_seed || sl_root || M) || 0^4), where
    // M = 0x00 || 0x00 || sf_root || msg. pk_seed is not padded to a block here.
    stream_init(&s);
    stream_update(&s, c->w, randomizer, SHR_N);
    stream_update(&s, c->w, pk_seed, SHR_N);
    stream_update(&s, c->w, sl_root, SHR_N);
    stream_update(&s, c->w, zeros, 2);
    stream_update(&s, c->w, sf_root, SHR_N);
    stream_update_message(c, &s, msg, msg_len);
    stream_final(&s, c->w);
    store_be_words(inner, s.h, 8);

    stream_init(&s);
    stream_update(&s, c->w, randomizer, SHR_N);
    stream_update(&s, c->w, pk_seed, SHR_N);
    stream_update(&s, c->w, inner, sizeof(inner));
    stream_update(&s, c->w, zeros, 4);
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

    if (seed == NULL || pubkey == NULL) {
        return SHRINCS_ERR_INVALID_ARGUMENT;
    }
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
        uxmss_root(&c, roots + SHR_NW);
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
    message_digest(&c, seed + SHR_N, pubkey, msg, msg_len, head + 1, digest);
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
