/*****************************************************************************
 *   Ledger App Bitcoin - Pay-to-Merkle-Root prototype
 *
 *   EXPERIMENTAL: Schnorr signatures over P-521 are not standardized. This code is a prototype
 *   for test networks only and has not been reviewed.
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *****************************************************************************/

/* Standard headers */
#include <string.h>

/* SDK headers */
#include "cx.h"
#include "os.h"

/* Local headers */
#include "p521.h"

#define N P521_ELEMENT_SIZE

// Size of an uncompressed point: 0x04 || X || Y
#define P521_POINT_SIZE (1 + 2 * N)

static const uint8_t TAG_KEYGEN[] = "P521Schnorr/keygen";
static const uint8_t TAG_AUX[] = "P521Schnorr/aux";
static const uint8_t TAG_NONCE[] = "P521Schnorr/nonce";
static const uint8_t TAG_CHALLENGE[] = "P521Schnorr/challenge";

// 2^512, as a 66-byte big-endian number (it is smaller than the order of the curve)
static const uint8_t TWO_POW_512[N] = {0x00, 0x01};

/**
 * Initializes a SHA-512 context with the BIP-340 style tagged hash prefix
 * SHA512(tag) || SHA512(tag).
 */
static int tagged_hash_init(cx_sha512_t *ctx, const uint8_t *tag, size_t tag_len) {
    uint8_t tag_hash[64];
    cx_sha512_init(ctx);
    if (CX_OK != cx_hash_no_throw(&ctx->header, CX_LAST, tag, tag_len, tag_hash, 64)) return -1;
    cx_sha512_init(ctx);
    if (CX_OK != cx_hash_no_throw(&ctx->header, 0, tag_hash, 64, NULL, 0)) return -1;
    if (CX_OK != cx_hash_no_throw(&ctx->header, 0, tag_hash, 64, NULL, 0)) return -1;
    return 0;
}

static int hash_update(cx_sha512_t *ctx, const uint8_t *data, size_t len) {
    if (len == 0) return 0;
    return (CX_OK == cx_hash_no_throw(&ctx->header, 0, data, len, NULL, 0)) ? 0 : -1;
}

static int hash_final(cx_sha512_t *ctx, uint8_t out[static 64]) {
    return (CX_OK == cx_hash_no_throw(&ctx->header, CX_LAST, NULL, 0, out, 64)) ? 0 : -1;
}

static int get_order(uint8_t n[static N]) {
    return (CX_OK == cx_ecdomain_parameter(CX_CURVE_SECP521R1, CX_CURVE_PARAM_Order, n, N)) ? 0
                                                                                            : -1;
}

/**
 * Computes (hi * 2^512 + lo) mod n, where hi and lo are 512-bit big-endian numbers.
 */
static int __attribute__((noinline)) scalar_from_1024(const uint8_t hi[static 64],
                                                      const uint8_t lo[static 64],
                                                      const uint8_t n[static N],
                                                      uint8_t out[static N]) {
    uint8_t a[N], b[N];
    int ret = -1;

    memset(a, 0, sizeof(a));
    memcpy(a + (N - 64), hi, 64);
    memset(b, 0, sizeof(b));
    memcpy(b + (N - 64), lo, 64);

    // both hi and lo are smaller than 2^512 < n, so they are valid operands
    if (CX_OK != cx_math_multm_no_throw(a, a, TWO_POW_512, n, N)) goto end;
    if (CX_OK != cx_math_addm_no_throw(out, a, b, n, N)) goto end;
    ret = 0;
end:
    explicit_bzero(a, sizeof(a));
    explicit_bzero(b, sizeof(b));
    return ret;
}

/**
 * Computes the point k*G in uncompressed form (0x04 || X || Y).
 */
static int __attribute__((noinline)) point_mul_generator(const uint8_t k[static N],
                                                         uint8_t point[static P521_POINT_SIZE]) {
    point[0] = 0x04;
    if (CX_OK != cx_ecdomain_generator(CX_CURVE_SECP521R1, point + 1, point + 1 + N, N)) return -1;
    if (CX_OK != cx_ecfp_scalar_mult_no_throw(CX_CURVE_SECP521R1, point, k, N)) return -1;
    return 0;
}

int p521_seckey_from_seed(const uint8_t *seed, size_t seed_len, uint8_t seckey[P521_SECKEY_SIZE]) {
    uint8_t wide[2][64];
    uint8_t n[N];
    int ret = -1;

    for (uint8_t i = 0; i < 2; i++) {
        cx_sha512_t ctx;
        int err = tagged_hash_init(&ctx, TAG_KEYGEN, sizeof(TAG_KEYGEN) - 1) ||
                  hash_update(&ctx, &i, 1) || hash_update(&ctx, seed, seed_len) ||
                  hash_final(&ctx, wide[i]);
        explicit_bzero(&ctx, sizeof(ctx));
        if (err) goto end;
    }

    if (0 > get_order(n)) goto end;
    if (0 > scalar_from_1024(wide[0], wide[1], n, seckey)) goto end;

    if (cx_math_is_zero(seckey, N)) goto end;  // negligible probability

    ret = 0;
end:
    explicit_bzero(wide, sizeof(wide));
    if (ret != 0) explicit_bzero(seckey, P521_SECKEY_SIZE);
    return ret;
}

int p521_xonly_pubkey(const uint8_t seckey[P521_SECKEY_SIZE],
                      uint8_t pubkey[P521_PUBKEY_SIZE],
                      bool *y_is_odd) {
    uint8_t point[P521_POINT_SIZE];
    if (0 > point_mul_generator(seckey, point)) {
        explicit_bzero(point, sizeof(point));
        return -1;
    }
    memcpy(pubkey, point + 1, N);
    if (y_is_odd != NULL) {
        *y_is_odd = (point[P521_POINT_SIZE - 1] & 1) != 0;
    }
    return 0;
}

int p521_schnorr_sign(const uint8_t seckey[P521_SECKEY_SIZE],
                      const uint8_t *msg,
                      size_t msg_len,
                      const uint8_t aux[32],
                      uint8_t sig[P521_SIGNATURE_SIZE]) {
    uint8_t n[N];
    uint8_t d[N];       // the secret key, negated if its point has an odd Y coordinate
    uint8_t k[N];       // the nonce
    uint8_t pubkey[N];  // the x-only public key
    uint8_t wide[2][64];
    uint8_t point[P521_POINT_SIZE];
    cx_sha512_t ctx;
    int ret = -1;

    if (0 > get_order(n)) goto end;

    // the secret key must satisfy 0 < d < n
    int diff;
    if (cx_math_is_zero(seckey, N)) goto end;
    if (CX_OK != cx_math_cmp_no_throw(seckey, n, N, &diff) || diff >= 0) goto end;

    if (0 > point_mul_generator(seckey, point)) goto end;
    memcpy(pubkey, point + 1, N);
    if (point[P521_POINT_SIZE - 1] & 1) {
        if (CX_OK != cx_math_sub_no_throw(d, n, seckey, N)) goto end;
    } else {
        memcpy(d, seckey, N);
    }

    // t = hash_aux(d || aux)
    // k = int(hash_nonce(0x00 || t || P || m) || hash_nonce(0x01 || t || P || m)) mod n
    uint8_t t[64];
    if (tagged_hash_init(&ctx, TAG_AUX, sizeof(TAG_AUX) - 1) || hash_update(&ctx, d, N) ||
        hash_update(&ctx, aux, 32) || hash_final(&ctx, t)) {
        goto end;
    }
    for (uint8_t i = 0; i < 2; i++) {
        if (tagged_hash_init(&ctx, TAG_NONCE, sizeof(TAG_NONCE) - 1) || hash_update(&ctx, &i, 1) ||
            hash_update(&ctx, t, sizeof(t)) || hash_update(&ctx, pubkey, N) ||
            hash_update(&ctx, msg, msg_len) || hash_final(&ctx, wide[i])) {
            explicit_bzero(t, sizeof(t));
            goto end;
        }
    }
    explicit_bzero(t, sizeof(t));

    if (0 > scalar_from_1024(wide[0], wide[1], n, k)) goto end;
    if (cx_math_is_zero(k, N)) goto end;  // negligible probability

    // R = k*G; negate k if R has an odd Y coordinate
    if (0 > point_mul_generator(k, point)) goto end;
    if (point[P521_POINT_SIZE - 1] & 1) {
        if (CX_OK != cx_math_sub_no_throw(k, n, k, N)) goto end;
    }

    // r = x(R)
    memcpy(sig, point + 1, N);

    // e = int(hash_challenge(r || P || m)); no reduction needed, as n > 2^512
    uint8_t e[N];
    memset(e, 0, sizeof(e));
    if (tagged_hash_init(&ctx, TAG_CHALLENGE, sizeof(TAG_CHALLENGE) - 1) ||
        hash_update(&ctx, sig, N) || hash_update(&ctx, pubkey, N) ||
        hash_update(&ctx, msg, msg_len) || hash_final(&ctx, e + (N - 64))) {
        goto end;
    }

    // s = k + e*d mod n
    if (CX_OK != cx_math_multm_no_throw(e, e, d, n, N)) goto end;
    if (CX_OK != cx_math_addm_no_throw(sig + N, k, e, n, N)) goto end;

    ret = 0;

end:
    explicit_bzero(d, sizeof(d));
    explicit_bzero(k, sizeof(k));
    explicit_bzero(wide, sizeof(wide));
    explicit_bzero(point, sizeof(point));
    explicit_bzero(&ctx, sizeof(ctx));
    if (ret != 0) explicit_bzero(sig, P521_SIGNATURE_SIZE);
    return ret;
}
