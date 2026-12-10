#pragma once

/**
 * Enumeration with expected INS of APDU commands.
 */
typedef enum {
    GET_EXTENDED_PUBKEY = 0x00,
    REGISTER_WALLET = 0x02,
    GET_WALLET_ADDRESS = 0x03,
    SIGN_PSBT = 0x04,
    GET_MASTER_FINGERPRINT = 0x05,
    GET_MR_PUBKEY = 0x06,     // Pay-to-Merkle-Root prototype, see get_mr_pubkey.c
    MR_SHRINCS_STATE = 0x07,  // Pay-to-Merkle-Root prototype, see mr_shrincs_state.c
    SIGN_MESSAGE = 0x10,
} command_e;

// Tags used when yielding different objects with the YIELD client command.
#define CCMD_YIELD_MUSIG_PUBNONCE_TAG         0xffffffff
#define CCMD_YIELD_MUSIG_PARTIALSIGNATURE_TAG 0xfffffffe

// Pay-to-Merkle-Root prototype: signatures are too long (up to 5974 bytes) for a single
// response, so they are yielded in parts:
// - one P2MR_SIGNATURE_BEGIN: <tag> <input_index> <len(pubkey_augm)> <pubkey_augm> <len(sig)>
//   where pubkey_augm is the public key as the leaf script pushes it, then the leaf hash, and
//   the two varints are the input index and the length of the whole signature;
// - one or more P2MR_SIGNATURE_CHUNK: <tag> <input_index> <bytes>
//   whose bytes, concatenated, are the signature as it goes in the witness.
#define CCMD_YIELD_P2MR_SIGNATURE_BEGIN_TAG 0xfffffffd
#define CCMD_YIELD_P2MR_SIGNATURE_CHUNK_TAG 0xfffffffc
