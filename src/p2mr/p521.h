#pragma once

/**
 * BIP-340 style Schnorr signatures over the NIST curve P-521 (secp521r1), as used by the
 * Pay-to-Merkle-Root prototype (doc/p2mr-pqc.md of shrincsnet/bitcoin-dev):
 *
 * - a public key is the 66-byte big-endian X coordinate of a point with an even Y coordinate;
 * - tagged hashes use SHA-512: hash_tag(x) = SHA512(SHA512(tag) || SHA512(tag) || x);
 * - the challenge is int(hash_"P521Schnorr/challenge"(r || P || m)), which needs no reduction
 *   as the order of the curve is larger than 2^512;
 * - a signature is r || s, 132 bytes.
 *
 * EXPERIMENTAL: no standard defines this scheme. Prototype code for test networks only.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define P521_ELEMENT_SIZE   66
#define P521_SECKEY_SIZE    66
#define P521_PUBKEY_SIZE    66
#define P521_SIGNATURE_SIZE 132

/**
 * Derives a secret key from a seed, as bdk_p521's SecretKey::from_seed does:
 *   d = int(hash_"P521Schnorr/keygen"(0x00 || seed) || hash_"P521Schnorr/keygen"(0x01 || seed))
 *       mod n
 *
 * @return 0 on success, a negative number on failure (including the negligible case d == 0).
 */
int p521_seckey_from_seed(const uint8_t *seed, size_t seed_len, uint8_t seckey[P521_SECKEY_SIZE]);

/**
 * Computes the x-only public key of a secret key.
 *
 * @param[out] y_is_odd if not NULL, receives whether the point d*G has an odd Y coordinate.
 * @return 0 on success, a negative number on failure.
 */
int p521_xonly_pubkey(const uint8_t seckey[P521_SECKEY_SIZE],
                      uint8_t pubkey[P521_PUBKEY_SIZE],
                      bool *y_is_odd);

/**
 * Signs msg (of any length) with the secret key.
 *
 * `aux` is the auxiliary randomness, as in BIP-340. The nonce is derived from 1024 bits of hash
 * output, so that its bias modulo the 521-bit order is negligible (as the reference signers do).
 *
 * @return 0 on success, a negative number on failure.
 */
int p521_schnorr_sign(const uint8_t seckey[P521_SECKEY_SIZE],
                      const uint8_t *msg,
                      size_t msg_len,
                      const uint8_t aux[32],
                      uint8_t sig[P521_SIGNATURE_SIZE]);
