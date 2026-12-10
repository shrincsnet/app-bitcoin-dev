/*****************************************************************************
 *   Ledger App Bitcoin - Pay-to-Merkle-Root prototype
 *
 *   EXPERIMENTAL: prototype for test networks only. It has not been reviewed.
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
#include <stdint.h>
#include <string.h>

#include "sign_input_mr.h"

/* SDK headers */
#include "crypto_helpers.h"
#include "cx.h"
#include "varint.h"

/* Local headers */
#include "client_commands.h"
#include "commands.h"
#include "crypto.h"
#include "debug.h"
#include "error_codes.h"
#include "get_merkleized_map.h"
#include "get_merkleized_map_value_hash.h"
#include "p2mr.h"
#include "policy.h"
#include "preprocess_inputs.h"
#include "psbt.h"
#include "psbt_fields.h"
#include "shrincs.h"
#include "shrincs_state.h"
#include "sw.h"
#include "txhashes.h"

const uint8_t PSBT_IN_MR_LEAF_SCRIPT_PREFIX[7] =
    {PSBT_IN_PROPRIETARY, 0x04, 'p', '2', 'm', 'r', 0x00};

// The signature of a key is yielded in chunks of at most this many bytes, so that each one
// fits in a response: 1 byte for CCMD_YIELD, 5 for the tag, up to 5 for the index of the input
#define MR_SIGNATURE_CHUNK_SIZE 240

// The message that each scheme of a hybrid key signs is the signature message followed by the
// signatures of the weaker schemes: sighash || secp256k1 signature || P-521 signature
#define MR_MAX_MESSAGE_SIZE (32 + MR_SECP256K1_SIG_SIZE + P521_SIGNATURE_SIZE)

bool fill_mr_account(dispatcher_context_t *dc, sign_psbt_state_t *st) {
    const policy_map_wallet_header_t *wallet_header = &st->account.wallet_header;
    const policy_node_mr_t *policy = (const policy_node_mr_t *) st->account.policy_map;

    st->account.n_internal_key_expressions = 0;

    if (wallet_header->n_keys > MAX_N_KEYS_IN_WALLET_POLICY ||
        0 > mr_get_internal_keys_mask(dc,
                                      wallet_header->keys_info_merkle_root,
                                      wallet_header->n_keys,
                                      &st->account.mr_internal_keys_mask)) {
        SEND_SW(dc, SW_INCORRECT_DATA);
        return false;
    }

    if (!mr_tree_has_internal_key(policy->tree, st->account.mr_internal_keys_mask)) {
        PRINTF("No key of the mr() wallet policy that the device can sign for\n");
        SEND_SW_EC(dc, SW_INCORRECT_DATA, EC_SIGN_PSBT_WALLET_POLICY_HAS_NO_INTERNAL_KEY);
        return false;
    }

    int script_len = get_wallet_script(
        dc,
        st->account.policy_map,
        &(wallet_derivation_info_t) {.wallet_version = wallet_header->version,
                                     .keys_merkle_root = wallet_header->keys_info_merkle_root,
                                     .n_keys = wallet_header->n_keys,
                                     .change = 0,
                                     .address_index = 0,
                                     .sign_psbt_cache = NULL},
        st->account.mr_script);
    if (script_len != sizeof(st->account.mr_script)) {
        SEND_SW(dc, SW_INCORRECT_DATA);
        return false;
    }

    return true;
}

/* ---------------------------- signature yielding ---------------------------- */

typedef struct {
    dispatcher_context_t *dc;
    unsigned int input_index;
    size_t buf_len;
    uint8_t buf[MR_SIGNATURE_CHUNK_SIZE];
} mr_signature_stream_t;

static bool __attribute__((noinline)) mr_signature_stream_begin(mr_signature_stream_t *stream,
                                                                dispatcher_context_t *dc,
                                                                unsigned int input_index,
                                                                const uint8_t *script_key,
                                                                size_t script_key_len,
                                                                const uint8_t leaf_hash[static 32],
                                                                size_t signature_len) {
    stream->dc = dc;
    stream->input_index = input_index;
    stream->buf_len = 0;

    // bytes:     1       5       varint        1           len         32         varint
    //        CMD_YIELD <tag> <input_index> <len + 32> <public key> <leaf_hash> <signature_len>
    uint8_t cmd = CCMD_YIELD;
    dc->add_to_response(&cmd, 1);

    uint8_t buf[9];
    int len = varint_write(buf, 0, CCMD_YIELD_P2MR_SIGNATURE_BEGIN_TAG);
    dc->add_to_response(buf, len);

    len = varint_write(buf, 0, input_index);
    dc->add_to_response(buf, len);

    uint8_t pubkey_augm_len = (uint8_t) (script_key_len + 32);
    dc->add_to_response(&pubkey_augm_len, 1);
    dc->add_to_response(script_key, script_key_len);
    dc->add_to_response(leaf_hash, 32);

    len = varint_write(buf, 0, signature_len);
    dc->add_to_response(buf, len);

    dc->finalize_response(SW_INTERRUPTED_EXECUTION);

    return dc->process_interruption(dc) >= 0;
}

static bool __attribute__((noinline)) mr_signature_stream_flush(mr_signature_stream_t *stream) {
    if (stream->buf_len == 0) {
        return true;
    }

    dispatcher_context_t *dc = stream->dc;

    // bytes:     1       5       varint      buf_len
    //        CMD_YIELD <tag> <input_index>   <bytes>
    uint8_t cmd = CCMD_YIELD;
    dc->add_to_response(&cmd, 1);

    uint8_t buf[9];
    int len = varint_write(buf, 0, CCMD_YIELD_P2MR_SIGNATURE_CHUNK_TAG);
    dc->add_to_response(buf, len);

    len = varint_write(buf, 0, stream->input_index);
    dc->add_to_response(buf, len);

    dc->add_to_response(stream->buf, stream->buf_len);
    stream->buf_len = 0;

    dc->finalize_response(SW_INTERRUPTED_EXECUTION);

    return dc->process_interruption(dc) >= 0;
}

// This is also the callback that receives the SHRINCS signature as it is computed
static int mr_signature_stream_write(void *ctx, const uint8_t *data, size_t len) {
    mr_signature_stream_t *stream = (mr_signature_stream_t *) ctx;
    while (len > 0) {
        size_t n = sizeof(stream->buf) - stream->buf_len;
        if (n > len) {
            n = len;
        }
        memcpy(stream->buf + stream->buf_len, data, n);
        stream->buf_len += n;
        data += n;
        len -= n;

        if (stream->buf_len == sizeof(stream->buf) && !mr_signature_stream_flush(stream)) {
            return -1;
        }
    }
    return 0;
}

/* --------------------------------- signers --------------------------------- */

/**
 * Computes the BIP-340 signature of a 32-byte message with the secp256k1 key at a BIP-32 path
 * (with no tweak), and verifies it.
 */
static bool __attribute__((noinline)) mr_sign_secp256k1(const mr_key_info_t *key_info,
                                                        const uint8_t msg[static 32],
                                                        uint8_t sig[static MR_SECP256K1_SIG_SIZE]) {
    cx_ecfp_private_key_t private_key = {0};
    cx_ecfp_public_key_t public_key;
    size_t sig_len = 0;
    bool success = false;

    // IMPORTANT: no syscall that might throw an exception is used, so the private key is always
    // zeroed below
    do {
        if (bip32_derive_init_privkey_256(CX_CURVE_256K1,
                                          key_info->master_key_derivation,
                                          key_info->master_key_derivation_len,
                                          &private_key,
                                          NULL) != CX_OK) {
            break;
        }

        if (cx_ecfp_generate_pair_no_throw(CX_CURVE_256K1, &public_key, &private_key, 1) != CX_OK) {
            break;
        }

        // the key must be the one of the wallet policy
        if (memcmp(public_key.W + 1, key_info->key, MR_SECP256K1_PUBKEY_SIZE) != 0) {
            break;
        }

        // BIP-340 default signing: the first 32 bytes of sig are the auxiliary randomness, see
        // sign_sighash_schnorr_and_yield
        if (cx_get_random_bytes(sig, 32) != CX_OK) {
            break;
        }

        if (cx_ecschnorr_sign_no_throw(&private_key,
                                       CX_ECSCHNORR_BIP0340 | CX_RND_PROVIDED,
                                       CX_SHA256,
                                       msg,
                                       32,
                                       sig,
                                       &sig_len) != CX_OK ||
            sig_len != MR_SECP256K1_SIG_SIZE) {
            break;
        }

        if (!cx_ecschnorr_verify(&public_key,
                                 CX_ECSCHNORR_BIP0340,
                                 CX_SHA256,
                                 msg,
                                 32,
                                 sig,
                                 sig_len)) {
            break;
        }

        success = true;
    } while (false);

    explicit_bzero(&private_key, sizeof(private_key));
    return success;
}

/**
 * Computes the P-521 Schnorr signature of a message with the P-521 key derived at a BIP-32 path.
 */
static bool __attribute__((noinline)) mr_sign_p521(const mr_key_info_t *key_info,
                                                   const uint8_t *msg,
                                                   size_t msg_len,
                                                   uint8_t sig[static P521_SIGNATURE_SIZE]) {
    uint8_t seckey[P521_SECKEY_SIZE];
    uint8_t pubkey[P521_PUBKEY_SIZE];
    uint8_t aux[32];
    bool success = false;

    do {
        if (0 > mr_derive_p521_seckey(key_info->master_key_derivation,
                                      key_info->master_key_derivation_len,
                                      seckey)) {
            break;
        }

        // the key must be the one of the wallet policy
        if (0 > p521_xonly_pubkey(seckey, pubkey, NULL) ||
            memcmp(pubkey, key_info->key, P521_PUBKEY_SIZE) != 0) {
            break;
        }

        if (cx_get_random_bytes(aux, sizeof(aux)) != CX_OK) {
            break;
        }

        if (0 > p521_schnorr_sign(seckey, msg, msg_len, aux, sig)) {
            break;
        }

        success = true;
    } while (false);

    explicit_bzero(seckey, sizeof(seckey));
    explicit_bzero(aux, sizeof(aux));
    return success;
}

/**
 * Computes the SHRINCS signature of a message with the SHRINCS key derived at a BIP-32 path,
 * writing it to the stream of the signature as it is computed: the stateful signature for the
 * counter state_ctr if stateful is true, the stateless signature otherwise.
 *
 * A counter must come from mr_shrincs_state_take_counter, which never gives the same one twice.
 */
static bool __attribute__((noinline)) mr_sign_shrincs(const mr_key_info_t *key_info,
                                                      const uint8_t *msg,
                                                      size_t msg_len,
                                                      bool stateful,
                                                      uint32_t state_ctr,
                                                      mr_signature_stream_t *stream) {
    uint8_t seed[MR_SHRINCS_SEED_SIZE];
    int ret = -1;

    // The public key is the one of the wallet policy; it was checked that the device derives it
    // at this path (and signing fails if it does not belong to the seed).
    unsigned int n_ticks = 0;
    if (0 == mr_derive_shrincs_seed(key_info->master_key_derivation,
                                    key_info->master_key_derivation_len,
                                    seed)) {
        if (stateful) {
            ret = shrincs_sign_stateful(seed,
                                        key_info->key,
                                        MR_SHRINCS_SF_SHAPE,
                                        MR_SHRINCS_SF_DEPTH,
                                        state_ctr,
                                        msg,
                                        msg_len,
                                        mr_signature_stream_write,
                                        stream,
                                        mr_shrincs_tick,
                                        &n_ticks);
        } else {
            ret = shrincs_sign_stateless(seed,
                                         key_info->key,
                                         msg,
                                         msg_len,
                                         mr_signature_stream_write,
                                         stream,
                                         mr_shrincs_tick,
                                         &n_ticks);
        }
    }

    explicit_bzero(seed, sizeof(seed));
    return ret == SHRINCS_OK;
}

/**
 * Signs an input with a key of a leaf, and yields the signature.
 *
 * The schemes of a hybrid key sign in sequence, weakest first, and each one signs the signature
 * message followed by the signatures made before it:
 *   secp_sig    = BIP340(sighash)
 *   p521_sig    = P521Schnorr(sighash || secp_sig)
 *   shrincs_sig = SHRINCS(sighash || secp_sig || p521_sig)
 *   signature   = secp_sig || p521_sig || shrincs_sig || hash_type
 * where the signatures of the schemes that the key does not have are missing. The hash type is
 * always there for the keys of the PQC leaf version, where it cannot be 0; for those of the ECC
 * one, it is there only if it is not SIGHASH_DEFAULT.
 *
 * The SHRINCS signature of a transaction is stateful if the user has enabled stateful signing
 * for the key and the key has leaves left (see shrincs_state.h), and stateless otherwise. That
 * of a message (BIP-322) is always stateless: a key has few leaves, which are better spent on
 * transactions, where the size of the signature is paid for.
 */
static bool __attribute__((noinline)) sign_mr_key(dispatcher_context_t *dc,
                                                  sign_psbt_state_t *st,
                                                  unsigned int input_index,
                                                  const policy_node_mr_key_t *key,
                                                  const uint8_t leaf_hash[static 32],
                                                  const uint8_t sighash[static 32],
                                                  uint8_t sighash_byte) {
    LOG_PROCESSOR(__FILE__, __LINE__, __func__);

    const bool is_pqc = (key->schemes & MR_SCHEME_SHRINCS) != 0;

    uint8_t script_key[MR_MAX_SCRIPT_KEY_SIZE];
    mr_key_infos_t key_infos;
    int script_key_len = mr_get_script_key(dc,
                                           st->account.wallet_header.keys_info_merkle_root,
                                           st->account.wallet_header.n_keys,
                                           key,
                                           script_key,
                                           &key_infos);
    if (script_key_len < 0) {
        SEND_SW(dc, SW_INCORRECT_DATA);
        return false;
    }

    // sighash || secp256k1 signature || P-521 signature
    uint8_t msg[MR_MAX_MESSAGE_SIZE];
    size_t msg_len = 32;
    memcpy(msg, sighash, 32);

    if (key->schemes & MR_SCHEME_SECP256K1) {
        if (!mr_sign_secp256k1(&key_infos.secp256k1, msg, msg + msg_len)) {
            SEND_SW(dc, SW_BAD_STATE);
            return false;
        }
        msg_len += MR_SECP256K1_SIG_SIZE;
    }

    if (key->schemes & MR_SCHEME_P521) {
        if (!mr_sign_p521(&key_infos.p521, msg, msg_len, msg + msg_len)) {
            SEND_SW(dc, SW_BAD_STATE);
            return false;
        }
        msg_len += P521_SIGNATURE_SIZE;
    }

    // The counter is taken, which records it as used, only now that nothing but the SHRINCS
    // signature itself is left to do.
    bool stateful = false;
    uint32_t state_ctr = 0;
    size_t shrincs_sig_len = 0;
    if (is_pqc) {
        shrincs_sig_len = MR_SHRINCS_STATELESS_SIG_SIZE;
        if (!st->bip322.is_message_signing &&
            mr_shrincs_state_take_counter(key_infos.shrincs.key, &state_ctr)) {
            size_t len = shrincs_stateful_signature_size(MR_SHRINCS_SF_SHAPE,
                                                         MR_SHRINCS_SF_DEPTH,
                                                         state_ctr);
            if (len > 0) {
                stateful = true;
                shrincs_sig_len = len;
            }
        }
    }

    const bool has_sighash_byte = is_pqc || sighash_byte != SIGHASH_DEFAULT;
    size_t signature_len = (msg_len - 32) + shrincs_sig_len + (has_sighash_byte ? 1 : 0);

    mr_signature_stream_t stream;
    if (!mr_signature_stream_begin(&stream,
                                   dc,
                                   input_index,
                                   script_key,
                                   script_key_len,
                                   leaf_hash,
                                   signature_len)) {
        SEND_SW(dc, SW_BAD_STATE);
        return false;
    }

    // the signatures of the weaker schemes come first
    if (0 > mr_signature_stream_write(&stream, msg + 32, msg_len - 32)) {
        SEND_SW(dc, SW_BAD_STATE);
        return false;
    }

    if (is_pqc &&
        !mr_sign_shrincs(&key_infos.shrincs, msg, msg_len, stateful, state_ctr, &stream)) {
        SEND_SW(dc, SW_BAD_STATE);
        return false;
    }

    if (has_sighash_byte && 0 > mr_signature_stream_write(&stream, &sighash_byte, 1)) {
        SEND_SW(dc, SW_BAD_STATE);
        return false;
    }

    if (!mr_signature_stream_flush(&stream)) {
        SEND_SW(dc, SW_BAD_STATE);
        return false;
    }

    return true;
}

/**
 * Leaves with the same threshold and the same keys have the same script, hence the same hash and
 * the same signatures.
 */
static bool mr_leaves_equal(const policy_node_mr_leaf_t *a, const policy_node_mr_leaf_t *b) {
    if (a->base.type != b->base.type || a->k != b->k || a->n != b->n) {
        return false;
    }
    for (unsigned int i = 0; i < a->n; i++) {
        const policy_node_mr_key_t *key_a = &a->keys[i];
        const policy_node_mr_key_t *key_b = &b->keys[i];
        if (key_a->schemes != key_b->schemes) {
            return false;
        }
        if ((key_a->schemes & MR_SCHEME_SHRINCS) &&
            key_a->key_index_shrincs != key_b->key_index_shrincs) {
            return false;
        }
        if ((key_a->schemes & MR_SCHEME_P521) && key_a->key_index_p521 != key_b->key_index_p521) {
            return false;
        }
        if ((key_a->schemes & MR_SCHEME_SECP256K1) &&
            key_a->key_index_secp256k1 != key_b->key_index_secp256k1) {
            return false;
        }
    }
    return true;
}

/**
 * Signs the internal inputs that were not signed yet (as per signed_inputs) and whose PSBT input
 * has the leaf with the given control block, with all the keys of the leaf that the device can
 * sign for. An input with no leaf scripts at all is signed for every leaf.
 */
static bool __attribute__((noinline)) sign_mr_leaf(
    dispatcher_context_t *dc,
    sign_psbt_state_t *st,
    signing_state_t *signing_state,
    const uint8_t internal_inputs[static BITVECTOR_REAL_SIZE(MAX_N_INPUTS_CAN_SIGN)],
    uint8_t signed_inputs[static BITVECTOR_REAL_SIZE(MAX_N_INPUTS_CAN_SIGN)],
    const policy_node_mr_leaf_t *leaf,
    const uint8_t leaf_hash[static 32],
    const uint8_t *leaf_script_key,
    size_t leaf_script_key_len) {
    const uint32_t internal_keys_mask = st->account.mr_internal_keys_mask;

    for (unsigned int input_index = 0; input_index < st->n_inputs; input_index++) {
        if (!bitvector_get(internal_inputs, input_index) ||
            bitvector_get(signed_inputs, input_index)) {
            continue;
        }

        input_info_t input;
        memset(&input, 0, sizeof(input));

        input_keys_callback_data_t callback_data = {.input = &input, .state = st};
        int res = call_get_merkleized_map_with_callback(
            dc,
            (void *) &callback_data,
            st->inputs_root,
            st->n_inputs,
            input_index,
            (merkle_tree_elements_callback_t) input_keys_callback,
            &input.in_out.map);
        if (res < 0) {
            SEND_SW(dc, SW_INCORRECT_DATA);
            return false;
        }

        if (input.has_mr_leaf_script) {
            // The PSBT chooses the leaves to sign for: only those that the input has the leaf
            // script field of
            uint8_t value_hash[32];
            int res_leaf = call_get_merkleized_map_value_hash(dc,
                                                              &input.in_out.map,
                                                              leaf_script_key,
                                                              leaf_script_key_len,
                                                              value_hash);
            if (res_leaf == MAP_VALUE_ABSENT) {
                continue;
            } else if (res_leaf < 0) {
                SEND_SW(dc, SW_INCORRECT_DATA);
                return false;
            }
        }

        if (input.has_sighash_type &&
            PSBT_FIELD_PRESENT !=
                psbt_get_input_sighash_type(dc, &input.in_out.map, &input.sighash_type)) {
            SEND_SW(dc, SW_INCORRECT_DATA);
            return false;
        }

        for (unsigned int i = 0; i < leaf->n; i++) {
            if (!mr_is_key_internal(&leaf->keys[i], internal_keys_mask)) {
                continue;
            }
            const policy_node_mr_key_t *key = &leaf->keys[i];

            // Like segwitv1 inputs, the default is SIGHASH_DEFAULT; but the signatures for the
            // keys of the PQC leaf version always end with a hash type that is not 0, so it is
            // SIGHASH_ALL there
            uint8_t sighash_byte =
                input.has_sighash_type ? (uint8_t) input.sighash_type : (uint8_t) SIGHASH_DEFAULT;
            if ((key->schemes & MR_SCHEME_SHRINCS) && sighash_byte == SIGHASH_DEFAULT) {
                sighash_byte = SIGHASH_ALL;
            }

            uint8_t sighash[32];
            if (!compute_sighash_segwitv1(dc,
                                          st,
                                          &signing_state->tx_hashes,
                                          &input.in_out.map,
                                          input_index,
                                          st->account.mr_script,
                                          sizeof(st->account.mr_script),
                                          leaf_hash,
                                          sighash_byte,
                                          mr_key_version(key),
                                          sighash)) {
                return false;
            }

            if (!sign_mr_key(dc, st, input_index, key, leaf_hash, sighash, sighash_byte)) {
                // sign_mr_key already sent the status word
                return false;
            }
        }

        bitvector_set(signed_inputs, input_index, 1);
    }

    return true;
}

bool sign_transaction_mr(
    dispatcher_context_t *dc,
    sign_psbt_state_t *st,
    signing_state_t *signing_state,
    const uint8_t internal_inputs[static BITVECTOR_REAL_SIZE(MAX_N_INPUTS_CAN_SIGN)]) {
    LOG_PROCESSOR(__FILE__, __LINE__, __func__);

    const policy_node_mr_t *policy = (const policy_node_mr_t *) st->account.policy_map;
    const uint32_t internal_keys_mask = st->account.mr_internal_keys_mask;
    const int n_leaves = mr_count_leaves(policy->tree);

    // All the inputs have the same script, so the leaves are the same for all of them: the
    // hash and the control block of each leaf are computed only once.
    for (int leaf_index = 0; leaf_index < n_leaves; leaf_index++) {
        unsigned int index = (unsigned int) leaf_index;
        const policy_node_mr_leaf_t *leaf = mr_find_leaf(policy->tree, &index);
        if (leaf == NULL) {
            SEND_SW(dc, SW_BAD_STATE);
            return false;
        }

        // Skip the leaves that the device has no keys of
        bool has_internal_key = false;
        for (unsigned int i = 0; i < leaf->n; i++) {
            if (mr_is_key_internal(&leaf->keys[i], internal_keys_mask)) {
                has_internal_key = true;
                break;
            }
        }
        if (!has_internal_key) {
            continue;
        }

        // The signatures for the leaves with the same script are the same (they sign the hash of
        // the leaf, not its position in the tree): they are made once, with the first of such
        // leaves, for the inputs whose PSBT input has any of them.
        bool is_repeated = false;
        for (int i = 0; i < leaf_index && !is_repeated; i++) {
            index = (unsigned int) i;
            const policy_node_mr_leaf_t *previous_leaf = mr_find_leaf(policy->tree, &index);
            is_repeated = previous_leaf != NULL && mr_leaves_equal(previous_leaf, leaf);
        }
        if (is_repeated) {
            continue;
        }

        uint8_t signed_inputs[BITVECTOR_REAL_SIZE(MAX_N_INPUTS_CAN_SIGN)];
        memset(signed_inputs, 0, sizeof(signed_inputs));

        for (int same_leaf_index = leaf_index; same_leaf_index < n_leaves; same_leaf_index++) {
            if (same_leaf_index != leaf_index) {
                index = (unsigned int) same_leaf_index;
                const policy_node_mr_leaf_t *same_leaf = mr_find_leaf(policy->tree, &index);
                if (same_leaf == NULL || !mr_leaves_equal(same_leaf, leaf)) {
                    continue;
                }
            }

            // The key of the leaf script field of the leaf in the inputs of the PSBT: the prefix
            // followed by the control block
            const policy_node_mr_leaf_t *found_leaf;
            uint8_t leaf_hash[32];
            uint8_t
                leaf_script_key[sizeof(PSBT_IN_MR_LEAF_SCRIPT_PREFIX) + MR_MAX_CONTROL_BLOCK_SIZE];
            memcpy(leaf_script_key,
                   PSBT_IN_MR_LEAF_SCRIPT_PREFIX,
                   sizeof(PSBT_IN_MR_LEAF_SCRIPT_PREFIX));
            int control_block_len =
                mr_get_leaf(dc,
                            st->account.wallet_header.keys_info_merkle_root,
                            st->account.wallet_header.n_keys,
                            policy->tree,
                            (unsigned int) same_leaf_index,
                            &found_leaf,
                            leaf_hash,
                            leaf_script_key + sizeof(PSBT_IN_MR_LEAF_SCRIPT_PREFIX));
            if (control_block_len < 0) {
                SEND_SW(dc, SW_INCORRECT_DATA);
                return false;
            }

            if (!sign_mr_leaf(dc,
                              st,
                              signing_state,
                              internal_inputs,
                              signed_inputs,
                              leaf,
                              leaf_hash,
                              leaf_script_key,
                              sizeof(PSBT_IN_MR_LEAF_SCRIPT_PREFIX) + (size_t) control_block_len)) {
                return false;
            }
        }
    }

    return true;
}
