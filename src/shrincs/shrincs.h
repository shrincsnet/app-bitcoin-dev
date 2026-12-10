#pragma once

/*
  SHRINCS public key generation, stateless signing and stateful signing.

  SHRINCS combines a stateful component (FXMSS, a Merkle tree of WOTS+C one-time keys) with a
  stateless one (the SLH-DSA algorithms of FIPS 205 with the non-standard parameters n = 16,
  lg_w = 4, d = 5, h' = 9, a = 13, k = 10, over SHA-256). This module implements, byte for byte
  as the reference implementation (shrincs.py of the SHRINCS BIP) does:

  - shrincs_keygen(seed, sf_structure): the public key only;
  - shrincs_sign(message, ctx = "", seckey, state_ctr = None, opt_rand = None): the stateless,
    deterministic signature;
  - shrincs_sign(message, ctx = "", seckey, state_ctr, opt_rand = None), for a state_ctr that
    selects a leaf of the stateful tree: the stateful signature (WOTS+C / FXMSS), which is
    much shorter and much faster to make.

  The module keeps no state. A stateful signature uses up a one-time key, and it is the caller
  who must make sure that no counter ever signs twice: see the warning of
  shrincs_sign_stateful.

  The module is self-contained (its own SHA-256), uses no dynamic allocation, no global state,
  no recursion and no pointers in static data. On a 32-bit ARM, key generation and stateless
  signing need about 1.1 KB of stack and stateful signing about 1.2 KB (measured: see
  unit-tests/shrincs_host/arm).

  Before returning, these functions wipe every buffer of theirs that held a secret: the copy
  of sk_seed, the blocks and states of the hashes over secrets, and the HMAC key. The seed
  itself is the caller's to wipe. None of them runs in constant time.
*/

#include <stddef.h>
#include <stdint.h>

#define SHRINCS_SEED_SIZE         48
#define SHRINCS_PUBKEY_SIZE       48
#define SHRINCS_SL_SIGNATURE_SIZE 5777
#define SHRINCS_SHAPE_UNBALANCED  0
#define SHRINCS_SHAPE_BALANCED    1

// The sizes of the shortest and of the longest stateful signature: those of a leaf at depth 1
// and at depth 255. See shrincs_stateful_signature_size.
#define SHRINCS_SF_SIGNATURE_SIZE_MIN 548
#define SHRINCS_SF_SIGNATURE_SIZE_MAX 4619

/**
 * The deepest BALANCED stateful tree that the module computes. A balanced tree of depth d
 * costs 2^d WOTS+C key generations (about 522 * 2^d SHA-256 compressions) and d 16-byte nodes
 * of stack, to generate its key and again for each stateful signature, so the reference's
 * limit of 64 is out of reach of any device; the specification asks implementations to reject
 * the depths they cannot afford. May be set at build time to anything from 0 to 64.
 * UNBALANCED trees are not affected: every depth from 0 to 255 is supported, at a cost of
 * depth + 1 WOTS+C key generations (more for some stateful signatures of a tree deeper than
 * 16: see shrincs_sign_stateful).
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
// The public key given to a signing function does not belong to the seed (or, for a stateful
// signature, to the seed and the structure).
#define SHRINCS_ERR_KEY_MISMATCH (-4)
// The counter selects no leaf of the stateful tree: the key signs stateless.
#define SHRINCS_ERR_NO_LEAF (-5)
// No grinding counter gives a signature (practically impossible; the reference's
// WotsCGrindExhausted).
#define SHRINCS_ERR_GRIND_EXHAUSTED (-6)

// Called periodically during long computations (roughly every few hundred hash
// compressions) so the caller can keep I/O alive. May be NULL.
typedef void (*shrincs_tick_cb_t)(void *tick_ctx);

// Receives the signature bytes in order, in chunks. Returns 0 to continue,
// non-zero to abort (the signing function then returns that value).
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

/**
 * The size in bytes of the stateful signature made with this counter by a key with this
 * stateful tree, or 0 if there is none: the counter selects no leaf (shrincs_sf_leaf_select of
 * the reference returns None), or the structure is invalid or not supported.
 *
 * A signature has 531 bytes, plus the index of its leaf (one byte for each 8 levels of depth of
 * the leaf, rounded up, and at most 8), plus 16 bytes for each level of depth of the leaf. In
 * an unbalanced tree of depth d, the leaf of counter n < d is at depth n + 1 and the last one,
 * of counter d, at depth d: with d = 16, from 548 bytes for counter 0 to 789 for counters 15
 * and 16. In a balanced tree every leaf is at the depth of the tree.
 *
 * @param[in] sf_shape
 *   Shape of the stateful tree: SHRINCS_SHAPE_UNBALANCED or SHRINCS_SHAPE_BALANCED.
 * @param[in] sf_depth
 *   Depth of the stateful tree.
 * @param[in] state_ctr
 *   The number of stateful signatures that the key has issued before.
 *
 * @return the size, from SHRINCS_SF_SIGNATURE_SIZE_MIN to SHRINCS_SF_SIGNATURE_SIZE_MAX, or 0.
 */
size_t shrincs_stateful_signature_size(uint8_t sf_shape, uint8_t sf_depth, uint64_t state_ctr);

/**
 * Produces the stateful signature of msg (empty context) with the leaf of the stateful tree
 * that state_ctr selects, streaming it through emit in order. The signature is the one that
 * shrincs_sign of the reference makes for that state_ctr; it is deterministic.
 *
 * WARNING: each leaf is a ONE-TIME key. Two signatures of different messages made with the
 * same state_ctr give away enough of the leaf's secret to forge signatures under the public
 * key. This function keeps no state and cannot tell whether a counter was used before: the
 * CALLER must guarantee that no value of state_ctr is ever used twice with a key, across
 * power losses, reinstallations and every other copy of the seed. In practice: record durably
 * that the counter is spent BEFORE calling, never after; never reuse a counter because the
 * call failed or was aborted, whatever it returned, since part of a signature may have been
 * emitted; and sign stateless (shrincs_sign_stateless) whenever the count of signatures issued
 * is not known for certain. Only signing the same message again, with the same counter and
 * public key, is harmless: it gives the same signature.
 *
 * @param[in] seed
 *   The 48-byte seed sk_seed || sk_prf || pk_seed.
 * @param[in] pubkey
 *   The key's public key as returned by shrincs_keygen_pubkey for this seed and structure.
 * @param[in] sf_shape
 *   Shape of the stateful tree of the key: SHRINCS_SHAPE_UNBALANCED or SHRINCS_SHAPE_BALANCED.
 * @param[in] sf_depth
 *   Depth of the stateful tree of the key.
 * @param[in] state_ctr
 *   The number of stateful signatures that the key has issued before. It selects the leaf as
 *   shrincs_sf_leaf_select of the reference does. See the warning above.
 * @param[in] msg
 *   The message. May be NULL if msg_len is 0.
 * @param[in] msg_len
 *   Length of the message in bytes.
 * @param[in] emit
 *   Receives the signature in order, in chunks of at most 17 bytes that add up to exactly
 *   shrincs_stateful_signature_size(sf_shape, sf_depth, state_ctr) bytes. The data pointer is
 *   only valid during the call. Must not be NULL.
 * @param[in] emit_ctx
 *   Passed to emit.
 * @param[in] tick
 *   Callback called about every SHRINCS_TICK_INTERVAL compressions, or NULL.
 * @param[in] tick_ctx
 *   Passed to tick.
 *
 * @return SHRINCS_OK on success. If emit returns non-zero, signing stops at once and that value
 * is returned. Otherwise, the first of these that applies, each of them before anything is
 * emitted:
 * - SHRINCS_ERR_INVALID_ARGUMENT on a NULL seed, pubkey or emit, or a NULL msg with a non-zero
 *   msg_len;
 * - SHRINCS_ERR_INVALID_STRUCTURE or SHRINCS_ERR_UNSUPPORTED_DEPTH on the structures for which
 *   shrincs_keygen_pubkey returns them;
 * - SHRINCS_ERR_NO_LEAF if state_ctr selects no leaf: the tree has depth 0, or all its leaves
 *   are used (state_ctr is above sf_depth if unbalanced, or at least 2^sf_depth if balanced).
 *   The key then signs with shrincs_sign_stateless;
 * - SHRINCS_ERR_KEY_MISMATCH if the pk_seed of pubkey differs from the seed's;
 * - SHRINCS_ERR_GRIND_EXHAUSTED if none of the 65,536 grinding counters gives a signature of
 *   this message with this leaf, which is practically impossible;
 * - SHRINCS_ERR_KEY_MISMATCH if the sf_root of pubkey is not the root that the signing leaf
 *   and its authentication path lead to: the public key does not belong to the seed and the
 *   structure.
 * The caller must discard whatever was emitted whenever the return value is not SHRINCS_OK.
 * sl_root cannot be checked for less than the cost of a key generation, and is not: a wrong
 * one yields a signature that does not verify under the real public key, and that uses up the
 * counter all the same.
 *
 * Cost, in SHA-256 compressions: what key generation spends on sf_root (521 for each leaf of
 * the stateful tree and one for each pair of its nodes that is joined: the signing leaf and its
 * authentication path are the whole tree), plus 272 for the WOTS+C signature, plus one for
 * each grinding counter tried (65.7 on average, more than 300 for one signature in a hundred),
 * plus 9 and msg_len / 32 for the rest, where the message is hashed twice. For an unbalanced
 * tree of depth 16 and a message of 32 bytes that is 9,155 and the grinding, 9,220 on average,
 * whatever the counter.
 *
 * sf_root is checked before anything is emitted, and the authentication path is still
 * computed only once: up to 16 of its nodes, or all those of a balanced tree, are kept on the
 * stack until they are emitted (256 bytes, unless SHRINCS_BALANCED_DEPTH_SUPPORTED is above
 * 16). Next to checking at the end, as shrincs_sign_stateless does for sl_root, this costs
 * that memory and the 272 compressions by which the public key of the leaf is dearer to
 * generate than to derive from the signature. Only in an unbalanced tree deeper than 16 does
 * it cost more: each node of the path beyond the 16th is a leaf that is computed a second
 * time, for 521 more. With depth 255 the two longest signatures take 258,000 instead of
 * 134,000.
 */
int shrincs_sign_stateful(const uint8_t seed[SHRINCS_SEED_SIZE],
                          const uint8_t pubkey[SHRINCS_PUBKEY_SIZE],
                          uint8_t sf_shape,
                          uint8_t sf_depth,
                          uint64_t state_ctr,
                          const uint8_t *msg,
                          size_t msg_len,
                          shrincs_emit_cb_t emit,
                          void *emit_ctx,
                          shrincs_tick_cb_t tick,
                          void *tick_ctx);
