#pragma once

/*
  SHRINCS public key generation and STATELESS signing.

  SHRINCS combines a stateful component (FXMSS, a Merkle tree of WOTS+C one-time keys) with a
  stateless one (the SLH-DSA algorithms of FIPS 205 with the non-standard parameters n = 16,
  lg_w = 4, d = 5, h' = 9, a = 13, k = 10, over SHA-256). This module implements, byte for byte
  as the reference implementation (shrincs.py of the SHRINCS BIP) does:

  - shrincs_keygen(seed, sf_structure): the public key only;
  - shrincs_sign(message, ctx = "", seckey, state_ctr = None, opt_rand = None): the stateless,
    deterministic signature.

  Stateful (WOTS+C / FXMSS) signing is deliberately not implemented. The stateful tree is only
  ever computed up to its root, which is part of the public key and is bound into every
  stateless signature.

  The module is self-contained (its own SHA-256), uses no dynamic allocation, no global state,
  no recursion and no pointers in static data. Each of the two functions needs about 1.1 KB of
  stack on a 32-bit ARM (measured: see unit-tests/shrincs_host/arm).

  Before returning, both functions wipe every buffer of theirs that held a secret: the copy of
  sk_seed, the blocks and states of the hashes over secrets, and the HMAC key. The seed itself
  is the caller's to wipe. Neither function runs in constant time.
*/

#include <stddef.h>
#include <stdint.h>

#define SHRINCS_SEED_SIZE         48
#define SHRINCS_PUBKEY_SIZE       48
#define SHRINCS_SL_SIGNATURE_SIZE 5777
#define SHRINCS_SHAPE_UNBALANCED  0
#define SHRINCS_SHAPE_BALANCED    1

/**
 * The deepest BALANCED stateful tree that shrincs_keygen_pubkey computes. A balanced tree of
 * depth d costs 2^d WOTS+C key generations (about 522 * 2^d SHA-256 compressions) and d
 * 16-byte nodes of stack, so the reference's limit of 64 is out of reach of any device; the
 * specification asks implementations to reject the depths they cannot afford. May be set at
 * build time to anything from 0 to 64. UNBALANCED trees are not affected: every depth from 0
 * to 255 is supported, at a cost of depth + 1 WOTS+C key generations.
 */
#ifndef SHRINCS_BALANCED_DEPTH_SUPPORTED
#define SHRINCS_BALANCED_DEPTH_SUPPORTED 16
#endif

/**
 * How many SHA-256 compressions (roughly) are done between two calls of the tick callback.
 */
#ifndef SHRINCS_TICK_INTERVAL
#define SHRINCS_TICK_INTERVAL 256
#endif

// Return values. Everything other than SHRINCS_OK is negative.
#define SHRINCS_OK 0
// Unknown shape, or balanced depth above 64 (the reference's InvalidFxmssStructure).
#define SHRINCS_ERR_INVALID_STRUCTURE (-1)
// Valid balanced structure, but deeper than SHRINCS_BALANCED_DEPTH_SUPPORTED.
#define SHRINCS_ERR_UNSUPPORTED_DEPTH (-2)
// A required pointer is NULL.
#define SHRINCS_ERR_INVALID_ARGUMENT (-3)
// The public key given to shrincs_sign_stateless does not belong to the seed.
#define SHRINCS_ERR_KEY_MISMATCH (-4)

// Called periodically during long computations (roughly every few hundred hash
// compressions) so the caller can keep I/O alive. May be NULL.
typedef void (*shrincs_tick_cb_t)(void *tick_ctx);

// Receives the signature bytes in order, in chunks. Returns 0 to continue,
// non-zero to abort (shrincs_sign_stateless then returns that value).
typedef int (*shrincs_emit_cb_t)(void *emit_ctx, const uint8_t *data, size_t len);

/**
 * Computes the 48-byte public key pk_seed || sl_root || sf_root.
 *
 * @param[in]  seed
 *   The 48-byte seed sk_seed || sk_prf || pk_seed.
 * @param[in]  sf_shape
 *   Shape of the stateful tree: SHRINCS_SHAPE_UNBALANCED or SHRINCS_SHAPE_BALANCED.
 * @param[in]  sf_depth
 *   Depth of the stateful tree.
 * @param[out] pubkey
 *   Receives the public key. Only written on success. May alias seed.
 * @param[in]  tick
 *   Callback called about every SHRINCS_TICK_INTERVAL compressions, or NULL.
 * @param[in]  tick_ctx
 *   Passed to tick.
 *
 * @return SHRINCS_OK on success; SHRINCS_ERR_INVALID_STRUCTURE on an unknown shape or a
 * balanced depth above 64; SHRINCS_ERR_UNSUPPORTED_DEPTH on a balanced depth above
 * SHRINCS_BALANCED_DEPTH_SUPPORTED; SHRINCS_ERR_INVALID_ARGUMENT on a NULL seed or pubkey.
 *
 * Cost: 292,352 SHA-256 compressions for sl_root, plus 521 for each leaf of the stateful tree
 * and one for each pair of its nodes that is joined (it has depth + 1 leaves if unbalanced,
 * 2^depth if balanced). That is 301,225 for an unbalanced tree of depth 16.
 */
int shrincs_keygen_pubkey(const uint8_t seed[SHRINCS_SEED_SIZE],
                          uint8_t sf_shape,
                          uint8_t sf_depth,
                          uint8_t pubkey[SHRINCS_PUBKEY_SIZE],
                          shrincs_tick_cb_t tick,
                          void *tick_ctx);

/**
 * Produces the 5777-byte stateless signature of msg (empty context, deterministic:
 * opt_rand = None in the reference), streaming it through emit in order.
 *
 * @param[in] seed
 *   The 48-byte seed sk_seed || sk_prf || pk_seed.
 * @param[in] pubkey
 *   The key's public key as returned by shrincs_keygen_pubkey. The function needs sl_root and
 *   sf_root from it and does not recompute them.
 * @param[in] msg
 *   The message. May be NULL if msg_len is 0.
 * @param[in] msg_len
 *   Length of the message in bytes.
 * @param[in] emit
 *   Receives the signature in order, in chunks of at most 17 bytes that add up to exactly
 *   SHRINCS_SL_SIGNATURE_SIZE bytes. The data pointer is only valid during the call. Must not
 *   be NULL.
 * @param[in] emit_ctx
 *   Passed to emit.
 * @param[in] tick
 *   Callback called about every SHRINCS_TICK_INTERVAL compressions, or NULL.
 * @param[in] tick_ctx
 *   Passed to tick.
 *
 * @return SHRINCS_OK on success. If emit returns non-zero, signing stops at once and that value
 * is returned. SHRINCS_ERR_INVALID_ARGUMENT on a NULL seed, pubkey or emit, or a NULL msg with
 * a non-zero msg_len. SHRINCS_ERR_KEY_MISMATCH if pubkey does not belong to seed: either its
 * pk_seed differs from the seed's (detected before anything is emitted), or its sl_root is not
 * the root that signing arrived at (detected only at the very end, after the whole signature
 * was emitted). The caller must discard whatever was emitted whenever the return value is not
 * SHRINCS_OK. sf_root cannot be checked: a wrong one yields a signature that does not verify.
 *
 * Cost: about 1,709,000 SHA-256 compressions (a few hundred more or less, depending on the
 * signature), plus msg_len / 32: the message is hashed twice.
 */
int shrincs_sign_stateless(const uint8_t seed[SHRINCS_SEED_SIZE],
                           const uint8_t pubkey[SHRINCS_PUBKEY_SIZE],
                           const uint8_t *msg,
                           size_t msg_len,
                           shrincs_emit_cb_t emit,
                           void *emit_ctx,
                           shrincs_tick_cb_t tick,
                           void *tick_ctx);
