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
#include <string.h>

/* SDK headers */
#include "crypto_helpers.h"
#include "cx.h"
#include "os.h"
#include "read.h"

/* Local headers */
#include "p2mr.h"

#include "buffer_ext.h"
#include "constants.h"
#include "crypto.h"
#include "debug.h"
#include "get_merkle_leaf_element.h"
#include "script.h"
#include "shrincs.h"

static const uint8_t SHRINCS_SEED_HMAC_KEY[] = "bdk SHRINCS seed";

/* ----------------------------- key derivation ----------------------------- */

/**
 * The key generation of SHRINCS takes hundreds of thousands of hash computations, and the device
 * needs the public key every time that it has to tell if a key of a wallet policy is its own.
 * The last public keys generated are kept in RAM until the app exits.
 */
#define SHRINCS_PUBKEY_CACHE_SIZE 2

typedef struct {
    uint8_t valid;
    uint8_t path_len;
    uint32_t path[MAX_BIP388_XPUB_DERIVATION_STEPS];
    uint8_t pubkey[MR_SHRINCS_PUBKEY_SIZE];
} shrincs_pubkey_cache_entry_t;

static shrincs_pubkey_cache_entry_t G_shrincs_pubkey_cache[SHRINCS_PUBKEY_CACHE_SIZE];
static uint8_t G_shrincs_pubkey_cache_next;

/**
 * How many calls of the tick callback (each is about SHRINCS_TICK_INTERVAL compressions of
 * SHA-256) between two times that the events of the device are processed. Processing them waits
 * for the next event, and there is a ticker event every 100 ms: this must be large enough for
 * that wait to be a small part of the time. A signature is about 6700 calls.
 */
#define MR_SHRINCS_HEARTBEAT_TICKS 256

void mr_shrincs_tick(void *tick_ctx) {
    unsigned int *n_calls = (unsigned int *) tick_ctx;
    *n_calls += 1;
    if (*n_calls % MR_SHRINCS_HEARTBEAT_TICKS == 0) {
        io_seproxyhal_io_heartbeat();
    }
}

/**
 * Derives the 32-byte secp256k1 private key at a BIP-32 path.
 */
static int derive_bip32_privkey(const uint32_t *path, size_t path_len, uint8_t out[static 32]) {
    cx_ecfp_private_key_t private_key = {0};
    int ret = -1;
    if (bip32_derive_init_privkey_256(CX_CURVE_256K1, path, path_len, &private_key, NULL) ==
        CX_OK) {
        memcpy(out, private_key.d, 32);
        ret = 0;
    }
    explicit_bzero(&private_key, sizeof(private_key));
    return ret;
}

int mr_derive_shrincs_seed(const uint32_t *path,
                           size_t path_len,
                           uint8_t seed[static MR_SHRINCS_SEED_SIZE]) {
    uint8_t k[32];
    uint8_t mac[64];
    int ret = -1;

    if (0 == derive_bip32_privkey(path, path_len, k)) {
        cx_hmac_sha512(SHRINCS_SEED_HMAC_KEY,
                       sizeof(SHRINCS_SEED_HMAC_KEY) - 1,
                       k,
                       sizeof(k),
                       mac,
                       sizeof(mac));
        memcpy(seed, mac, MR_SHRINCS_SEED_SIZE);
        ret = 0;
    }

    explicit_bzero(k, sizeof(k));
    explicit_bzero(mac, sizeof(mac));
    return ret;
}

int mr_derive_p521_seckey(const uint32_t *path,
                          size_t path_len,
                          uint8_t seckey[static P521_SECKEY_SIZE]) {
    uint8_t k[32];
    int ret = -1;

    if (0 == derive_bip32_privkey(path, path_len, k)) {
        ret = p521_seckey_from_seed(k, sizeof(k), seckey);
    }

    explicit_bzero(k, sizeof(k));
    return ret;
}

static int __attribute__((noinline)) derive_shrincs_pubkey(
    const uint32_t *path,
    size_t path_len,
    uint8_t out[static MR_SHRINCS_PUBKEY_SIZE]) {
    if (path_len > MAX_BIP388_XPUB_DERIVATION_STEPS) {
        return -1;
    }

    for (int i = 0; i < SHRINCS_PUBKEY_CACHE_SIZE; i++) {
        const shrincs_pubkey_cache_entry_t *entry = &G_shrincs_pubkey_cache[i];
        if (entry->valid && entry->path_len == path_len &&
            memcmp(entry->path, path, path_len * sizeof(uint32_t)) == 0) {
            memcpy(out, entry->pubkey, MR_SHRINCS_PUBKEY_SIZE);
            return 0;
        }
    }

    uint8_t seed[MR_SHRINCS_SEED_SIZE];
    unsigned int n_ticks = 0;
    int ret = -1;
    if (0 == mr_derive_shrincs_seed(path, path_len, seed) &&
        0 == shrincs_keygen_pubkey(seed,
                                   MR_SHRINCS_SF_SHAPE,
                                   MR_SHRINCS_SF_DEPTH,
                                   out,
                                   mr_shrincs_tick,
                                   &n_ticks)) {
        ret = 0;
    }
    explicit_bzero(seed, sizeof(seed));

    if (ret == 0) {
        shrincs_pubkey_cache_entry_t *entry = &G_shrincs_pubkey_cache[G_shrincs_pubkey_cache_next];
        G_shrincs_pubkey_cache_next = (G_shrincs_pubkey_cache_next + 1) % SHRINCS_PUBKEY_CACHE_SIZE;
        memset(entry, 0, sizeof(*entry));
        entry->path_len = (uint8_t) path_len;
        memcpy(entry->path, path, path_len * sizeof(uint32_t));
        memcpy(entry->pubkey, out, MR_SHRINCS_PUBKEY_SIZE);
        entry->valid = 1;
    }
    return ret;
}

int mr_derive_pubkey(uint8_t scheme,
                     const uint32_t *path,
                     size_t path_len,
                     uint8_t out[static MR_P521_PUBKEY_SIZE]) {
    switch (scheme) {
        case MR_SCHEME_SHRINCS: {
            if (0 > derive_shrincs_pubkey(path, path_len, out)) return -1;
            return MR_SHRINCS_PUBKEY_SIZE;
        }
        case MR_SCHEME_P521: {
            uint8_t seckey[P521_SECKEY_SIZE];
            int ret = -1;
            if (0 == mr_derive_p521_seckey(path, path_len, seckey) &&
                0 == p521_xonly_pubkey(seckey, out, NULL)) {
                ret = MR_P521_PUBKEY_SIZE;
            }
            explicit_bzero(seckey, sizeof(seckey));
            return ret;
        }
        case MR_SCHEME_SECP256K1: {
            uint8_t compressed[33];
            if (CX_OK != crypto_get_compressed_pubkey_at_path(path, path_len, compressed, NULL)) {
                return -1;
            }
            memcpy(out, compressed + 1, MR_SECP256K1_PUBKEY_SIZE);
            return MR_SECP256K1_PUBKEY_SIZE;
        }
        default:
            return -1;
    }
}

uint8_t mr_scheme_from_key_len(uint8_t key_len) {
    switch (key_len) {
        case MR_SHRINCS_PUBKEY_SIZE:
            return MR_SCHEME_SHRINCS;
        case MR_P521_PUBKEY_SIZE:
            return MR_SCHEME_P521;
        case MR_SECP256K1_PUBKEY_SIZE:
            return MR_SCHEME_SECP256K1;
        default:
            return 0;
    }
}

bool mr_is_key_info_internal(uint8_t scheme,
                             const mr_key_info_t *key_info,
                             uint32_t master_key_fingerprint) {
    if (!key_info->has_key_origin) {
        return false;
    }
    if (read_u32_be(key_info->master_key_fingerprint, 0) != master_key_fingerprint) {
        return false;
    }
    if (mr_scheme_from_key_len(key_info->key_len) != scheme) {
        return false;
    }

    uint8_t derived[MR_P521_PUBKEY_SIZE];
    int len = mr_derive_pubkey(scheme,
                               key_info->master_key_derivation,
                               key_info->master_key_derivation_len,
                               derived);
    return len == key_info->key_len && memcmp(derived, key_info->key, len) == 0;
}

/* ------------------------- keys of a wallet policy ------------------------- */

int mr_get_key_info(dispatcher_context_t *dc,
                    const uint8_t keys_merkle_root[static 32],
                    uint32_t n_keys,
                    uint16_t key_index,
                    mr_key_info_t *out,
                    char *key_info_str) {
    if (key_index >= n_keys) {
        PRINTF("P2MR key index out of range\n");
        return -1;
    }

    uint8_t buf[MAX_POLICY_KEY_INFO_LEN_MR];
    int len =
        call_get_merkle_leaf_element(dc, keys_merkle_root, n_keys, key_index, buf, sizeof(buf));
    if (len < 0) {
        return -1;
    }

    buffer_t key_info_buffer = buffer_create(buf, len);
    if (0 > parse_mr_key_info(&key_info_buffer, out)) {
        PRINTF("Failed to parse the key information of a P2MR key\n");
        return -1;
    }

    if (key_info_str != NULL) {
        memcpy(key_info_str, buf, len);
        key_info_str[len] = '\0';
    }
    return 0;
}

int mr_get_internal_keys_mask(dispatcher_context_t *dc,
                              const uint8_t keys_merkle_root[static 32],
                              uint32_t n_keys,
                              uint32_t *out_mask) {
    if (n_keys > 32) {
        return -1;
    }

    uint32_t master_key_fingerprint = crypto_get_master_key_fingerprint();
    uint32_t mask = 0;
    for (uint32_t i = 0; i < n_keys; i++) {
        mr_key_info_t key_info;
        if (0 > mr_get_key_info(dc, keys_merkle_root, n_keys, (uint16_t) i, &key_info, NULL)) {
            return -1;
        }
        if (mr_is_key_info_internal(mr_scheme_from_key_len(key_info.key_len),
                                    &key_info,
                                    master_key_fingerprint)) {
            mask |= (uint32_t) 1 << i;
        }
    }
    *out_mask = mask;
    return 0;
}

bool mr_is_key_internal(const policy_node_mr_key_t *key, uint32_t internal_keys_mask) {
    if ((key->schemes & MR_SCHEME_SHRINCS) &&
        (key->key_index_shrincs >= 32 || !(internal_keys_mask >> key->key_index_shrincs & 1))) {
        return false;
    }
    if ((key->schemes & MR_SCHEME_P521) &&
        (key->key_index_p521 >= 32 || !(internal_keys_mask >> key->key_index_p521 & 1))) {
        return false;
    }
    if ((key->schemes & MR_SCHEME_SECP256K1) &&
        (key->key_index_secp256k1 >= 32 || !(internal_keys_mask >> key->key_index_secp256k1 & 1))) {
        return false;
    }
    return key->schemes != 0;
}

size_t mr_script_key_len(const policy_node_mr_key_t *key) {
    size_t len = 0;
    if (key->schemes & MR_SCHEME_SHRINCS) {
        len += 1 + MR_SHRINCS_PUBKEY_SIZE;  // only the keys of the PQC leaf version have a type
    }
    if (key->schemes & MR_SCHEME_P521) {
        len += MR_P521_PUBKEY_SIZE;
    }
    if (key->schemes & MR_SCHEME_SECP256K1) {
        len += MR_SECP256K1_PUBKEY_SIZE;
    }
    return len;
}

uint8_t mr_key_version(const policy_node_mr_key_t *key) {
    if (key->schemes & MR_SCHEME_SHRINCS) {
        return key->schemes;
    }
    // ECC leaf version: 0 for a P-521 key, and the schemes of a P-521 and secp256k1 key
    return (key->schemes & MR_SCHEME_SECP256K1) ? (MR_SCHEME_P521 | MR_SCHEME_SECP256K1) : 0;
}

int mr_get_script_key(dispatcher_context_t *dc,
                      const uint8_t keys_merkle_root[static 32],
                      uint32_t n_keys,
                      const policy_node_mr_key_t *key,
                      uint8_t out[static MR_MAX_SCRIPT_KEY_SIZE],
                      mr_key_infos_t *out_infos) {
    static const struct {
        uint8_t scheme;
        uint8_t key_len;
    } SCHEMES[] = {{MR_SCHEME_SHRINCS, MR_SHRINCS_PUBKEY_SIZE},
                   {MR_SCHEME_P521, MR_P521_PUBKEY_SIZE},
                   {MR_SCHEME_SECP256K1, MR_SECP256K1_PUBKEY_SIZE}};

    size_t len = 0;
    if (key->schemes & MR_SCHEME_SHRINCS) {
        out[len++] = key->schemes;
    }

    for (unsigned int i = 0; i < sizeof(SCHEMES) / sizeof(SCHEMES[0]); i++) {
        uint8_t scheme = SCHEMES[i].scheme;
        uint8_t key_len = SCHEMES[i].key_len;
        if (!(key->schemes & scheme)) {
            continue;
        }

        uint16_t key_index = scheme == MR_SCHEME_SHRINCS ? key->key_index_shrincs
                             : scheme == MR_SCHEME_P521  ? key->key_index_p521
                                                         : key->key_index_secp256k1;

        mr_key_info_t key_info;
        if (0 > mr_get_key_info(dc, keys_merkle_root, n_keys, key_index, &key_info, NULL)) {
            return -1;
        }
        if (key_info.key_len != key_len) {
            PRINTF("Wrong kind of public key for a P2MR key\n");
            return -1;
        }

        memcpy(out + len, key_info.key, key_len);
        len += key_len;

        if (out_infos != NULL) {
            mr_key_info_t *dest = scheme == MR_SCHEME_SHRINCS ? &out_infos->shrincs
                                  : scheme == MR_SCHEME_P521  ? &out_infos->p521
                                                              : &out_infos->secp256k1;
            memcpy(dest, &key_info, sizeof(mr_key_info_t));
        }
    }

    return (int) len;
}

/* ------------------------------ script trees ------------------------------ */

size_t mr_leaf_script_len(const policy_node_mr_leaf_t *leaf) {
    size_t len = 0;
    for (unsigned int i = 0; i < leaf->n; i++) {
        size_t key_len = mr_script_key_len(&leaf->keys[i]);
        // push opcode(s), key, OP_CHECKSIG or OP_CHECKSIGADD
        len += (key_len < OP_PUSHDATA1 ? 1 : 2) + key_len + 1;
    }
    if (leaf->base.type == TOKEN_MULTI_MR) {
        len += 2;  // <k> OP_NUMEQUAL
    }
    return len;
}

int mr_compute_leaf_hash(dispatcher_context_t *dc,
                         const uint8_t keys_merkle_root[static 32],
                         uint32_t n_keys,
                         const policy_node_mr_leaf_t *leaf,
                         uint8_t out[static 32]) {
    if (!MR_PROTOTYPE_ENABLED) {
        // nothing can be done with a policy without the hashes of its leaves
        return -1;
    }

    if (leaf->base.type != TOKEN_PK_MR && leaf->base.type != TOKEN_MULTI_MR) {
        return -1;
    }
    if (leaf->n < 1 || leaf->k < 1 || leaf->k > leaf->n || leaf->n > MAX_KEYS_PER_MULTI_MR) {
        return -1;
    }

    cx_sha256_t hash_context;
    crypto_tr_tapleaf_hash_init(&hash_context);
    crypto_hash_update_u8(&hash_context.header, mr_leaf_version(leaf));
    crypto_hash_update_varint(&hash_context.header, mr_leaf_script_len(leaf));

    for (unsigned int i = 0; i < leaf->n; i++) {
        uint8_t key[MR_MAX_SCRIPT_KEY_SIZE];
        int key_len = mr_get_script_key(dc, keys_merkle_root, n_keys, &leaf->keys[i], key, NULL);
        if (key_len < 0) {
            return -1;
        }

        if (key_len >= OP_PUSHDATA1) {
            crypto_hash_update_u8(&hash_context.header, OP_PUSHDATA1);
        }
        crypto_hash_update_u8(&hash_context.header, (uint8_t) key_len);
        crypto_hash_update(&hash_context.header, key, key_len);
        crypto_hash_update_u8(&hash_context.header, i == 0 ? OP_CHECKSIG : OP_CHECKSIGADD);
    }

    if (leaf->base.type == TOKEN_MULTI_MR) {
        // 1 <= k <= 16, so k is pushed with one of OP_1, ..., OP_16
        crypto_hash_update_u8(&hash_context.header, (uint8_t) (OP_1 - 1 + leaf->k));
        crypto_hash_update_u8(&hash_context.header, OP_NUMEQUAL);
    }

    crypto_hash_digest(&hash_context.header, out, 32);
    return 0;
}

int mr_compute_tree_hash(dispatcher_context_t *dc,
                         const uint8_t keys_merkle_root[static 32],
                         uint32_t n_keys,
                         const policy_node_tree_t *tree,
                         uint8_t out[static 32]) {
    if (tree->is_leaf) {
        return mr_compute_leaf_hash(dc,
                                    keys_merkle_root,
                                    n_keys,
                                    (const policy_node_mr_leaf_t *) tree->script,
                                    out);
    }

    uint8_t left_h[32], right_h[32];
    if (0 > mr_compute_tree_hash(dc, keys_merkle_root, n_keys, tree->left_tree, left_h)) {
        return -1;
    }
    if (0 > mr_compute_tree_hash(dc, keys_merkle_root, n_keys, tree->right_tree, right_h)) {
        return -1;
    }
    crypto_tr_combine_taptree_hashes(left_h, right_h, out);
    return 0;
}

int mr_count_leaves(const policy_node_tree_t *tree) {
    if (tree->is_leaf) {
        return 1;
    }
    return mr_count_leaves(tree->left_tree) + mr_count_leaves(tree->right_tree);
}

const policy_node_mr_leaf_t *mr_find_leaf(const policy_node_tree_t *tree,
                                          unsigned int *leaf_index) {
    if (tree->is_leaf) {
        if (*leaf_index == 0) {
            return (const policy_node_mr_leaf_t *) tree->script;
        }
        --*leaf_index;
        return NULL;
    }
    const policy_node_mr_leaf_t *leaf = mr_find_leaf(tree->left_tree, leaf_index);
    if (leaf != NULL) {
        return leaf;
    }
    return mr_find_leaf(tree->right_tree, leaf_index);
}

typedef struct {
    dispatcher_context_t *dc;
    const uint8_t *keys_merkle_root;
    uint32_t n_keys;
    unsigned int target;                // index of the leaf to find
    unsigned int next;                  // index of the next leaf in the visit
    const policy_node_mr_leaf_t *leaf;  // the leaf, once found
    uint8_t *leaf_hash;
    uint8_t *branch;          // receives the Merkle branch of the leaf
    unsigned int branch_len;  // number of hashes in the branch
} mr_get_leaf_state_t;

/**
 * Computes the hash of a subtree. Returns 1 if the leaf to find is in the subtree (then the
 * hashes of the Merkle branch inside the subtree were added to the branch), 0 if it is not, a
 * negative number on failure.
 */
static int get_leaf_visit(mr_get_leaf_state_t *state,
                          const policy_node_tree_t *tree,
                          uint8_t out[static 32]) {
    if (tree->is_leaf) {
        const policy_node_mr_leaf_t *leaf = (const policy_node_mr_leaf_t *) tree->script;
        if (0 >
            mr_compute_leaf_hash(state->dc, state->keys_merkle_root, state->n_keys, leaf, out)) {
            return -1;
        }
        if (state->next++ == state->target) {
            state->leaf = leaf;
            memcpy(state->leaf_hash, out, 32);
            return 1;
        }
        return 0;
    }

    uint8_t left_h[32], right_h[32];
    int in_left = get_leaf_visit(state, tree->left_tree, left_h);
    if (in_left < 0) {
        return -1;
    }
    int in_right = get_leaf_visit(state, tree->right_tree, right_h);
    if (in_right < 0) {
        return -1;
    }

    if (in_left || in_right) {
        if (state->branch_len >= MAX_MR_TREE_DEPTH) {
            return -1;
        }
        memcpy(state->branch + 32 * state->branch_len, in_left ? right_h : left_h, 32);
        ++state->branch_len;
    }

    crypto_tr_combine_taptree_hashes(left_h, right_h, out);
    return (in_left || in_right) ? 1 : 0;
}

int mr_get_leaf(dispatcher_context_t *dc,
                const uint8_t keys_merkle_root[static 32],
                uint32_t n_keys,
                const policy_node_tree_t *tree,
                unsigned int leaf_index,
                const policy_node_mr_leaf_t **out_leaf,
                uint8_t out_leaf_hash[static 32],
                uint8_t out_control_block[static MR_MAX_CONTROL_BLOCK_SIZE]) {
    mr_get_leaf_state_t state = {.dc = dc,
                                 .keys_merkle_root = keys_merkle_root,
                                 .n_keys = n_keys,
                                 .target = leaf_index,
                                 .next = 0,
                                 .leaf = NULL,
                                 .leaf_hash = out_leaf_hash,
                                 .branch = out_control_block + 1,
                                 .branch_len = 0};

    uint8_t root[32];
    if (1 != get_leaf_visit(&state, tree, root) || state.leaf == NULL) {
        return -1;
    }

    // the lowest bit of the first byte of the control block must be 1
    out_control_block[0] = mr_leaf_version(state.leaf) | 1;
    *out_leaf = state.leaf;
    return 1 + 32 * (int) state.branch_len;
}

static int collect_key_indexes(const policy_node_tree_t *tree, size_t n_keys, uint32_t *used) {
    if (!tree->is_leaf) {
        if (0 > collect_key_indexes(tree->left_tree, n_keys, used)) return -1;
        return collect_key_indexes(tree->right_tree, n_keys, used);
    }

    const policy_node_mr_leaf_t *leaf = (const policy_node_mr_leaf_t *) tree->script;
    for (unsigned int i = 0; i < leaf->n; i++) {
        const policy_node_mr_key_t *key = &leaf->keys[i];
        const uint16_t indexes[3] = {key->key_index_shrincs,
                                     key->key_index_p521,
                                     key->key_index_secp256k1};
        for (unsigned int j = 0; j < 3; j++) {
            if (!(key->schemes & (1 << j))) {
                continue;
            }
            if (indexes[j] >= n_keys) {
                return -1;
            }
            *used |= (uint32_t) 1 << indexes[j];
        }
    }
    return 0;
}

int mr_count_distinct_keys_info(const policy_node_tree_t *tree, size_t n_keys) {
    if (n_keys > 32) {
        return -1;
    }
    uint32_t used = 0;
    if (0 > collect_key_indexes(tree, n_keys, &used)) {
        return -1;
    }
    int count = 0;
    for (; used != 0; used >>= 1) {
        count += used & 1;
    }
    return count;
}

bool mr_tree_has_internal_key(const policy_node_tree_t *tree, uint32_t internal_keys_mask) {
    if (!tree->is_leaf) {
        return mr_tree_has_internal_key(tree->left_tree, internal_keys_mask) ||
               mr_tree_has_internal_key(tree->right_tree, internal_keys_mask);
    }
    const policy_node_mr_leaf_t *leaf = (const policy_node_mr_leaf_t *) tree->script;
    for (unsigned int i = 0; i < leaf->n; i++) {
        if (mr_is_key_internal(&leaf->keys[i], internal_keys_mask)) {
            return true;
        }
    }
    return false;
}

/* ---------------------------- standard policies ---------------------------- */

static bool mr_keys_equal(const policy_node_mr_key_t *a, const policy_node_mr_key_t *b) {
    return a->schemes == b->schemes &&
           (!(a->schemes & MR_SCHEME_SHRINCS) || a->key_index_shrincs == b->key_index_shrincs) &&
           (!(a->schemes & MR_SCHEME_P521) || a->key_index_p521 == b->key_index_p521) &&
           (!(a->schemes & MR_SCHEME_SECP256K1) ||
            a->key_index_secp256k1 == b->key_index_secp256k1);
}

bool mr_is_wallet_policy_standard(dispatcher_context_t *dc,
                                  const policy_map_wallet_header_t *wallet_header,
                                  const policy_node_t *policy,
                                  uint32_t *out_account) {
    if (policy->type != TOKEN_MR) {
        return false;
    }

    // The template must be mr({pk_mr(PQC_KEY),pk_mr(KEY)}), where KEY is an ECC key or PQC_KEY
    const policy_node_tree_t *tree = ((const policy_node_mr_t *) policy)->tree;
    if (tree->is_leaf || !tree->left_tree->is_leaf || !tree->right_tree->is_leaf) {
        return false;
    }
    const policy_node_mr_leaf_t *leaves[2] = {
        (const policy_node_mr_leaf_t *) tree->left_tree->script,
        (const policy_node_mr_leaf_t *) tree->right_tree->script};
    if (leaves[0]->base.type != TOKEN_PK_MR || leaves[1]->base.type != TOKEN_PK_MR) {
        return false;
    }
    const policy_node_mr_key_t *pqc_key = &leaves[0]->keys[0];
    const policy_node_mr_key_t *other_key = &leaves[1]->keys[0];
    if (!(pqc_key->schemes & MR_SCHEME_SHRINCS)) {
        return false;
    }
    if ((other_key->schemes & MR_SCHEME_SHRINCS) && !mr_keys_equal(pqc_key, other_key)) {
        return false;
    }

    // The keys must be, in this order: the SHRINCS key, the P-521 key, the secp256k1 key; the
    // last or the last two are missing if no key of the policy uses them.
    const policy_node_mr_key_t *keys[2] = {pqc_key, other_key};
    uint8_t schemes = 0;
    for (int i = 0; i < 2; i++) {
        schemes |= keys[i]->schemes;
        if (((keys[i]->schemes & MR_SCHEME_SHRINCS) && keys[i]->key_index_shrincs != 0) ||
            ((keys[i]->schemes & MR_SCHEME_P521) && keys[i]->key_index_p521 != 1) ||
            ((keys[i]->schemes & MR_SCHEME_SECP256K1) && keys[i]->key_index_secp256k1 != 2)) {
            return false;
        }
    }
    if ((schemes & MR_SCHEME_SECP256K1) && !(schemes & MR_SCHEME_P521)) {
        return false;
    }
    uint32_t n_keys = (schemes & MR_SCHEME_SECP256K1) ? 3 : (schemes & MR_SCHEME_P521) ? 2 : 1;
    if (wallet_header->n_keys != n_keys) {
        return false;
    }

    // All the keys must be internal, with the standard derivation paths of the same account:
    // m/360'/coin_type'/account'/i', where i is the index of the key in the vector of keys
    const uint32_t H = BIP32_FIRST_HARDENED_CHILD;
    uint32_t master_key_fingerprint = crypto_get_master_key_fingerprint();
    uint32_t account = 0;
    for (uint32_t i = 0; i < n_keys; i++) {
        mr_key_info_t key_info;
        if (0 > mr_get_key_info(dc,
                                wallet_header->keys_info_merkle_root,
                                n_keys,
                                (uint16_t) i,
                                &key_info,
                                NULL)) {
            return false;
        }

        if (!key_info.has_key_origin || key_info.master_key_derivation_len != MR_KEY_PATH_LEN ||
            key_info.master_key_derivation[0] != H + MR_BIP44_PURPOSE ||
            key_info.master_key_derivation[1] != H + BIP44_COIN_TYPE ||
            key_info.master_key_derivation[2] < H ||
            key_info.master_key_derivation[2] > H + MAX_BIP44_ACCOUNT_RECOMMENDED ||
            key_info.master_key_derivation[3] != H + i) {
            return false;
        }
        if (i == 0) {
            account = key_info.master_key_derivation[2] - H;
        } else if (account != key_info.master_key_derivation[2] - H) {
            return false;
        }

        uint8_t scheme = (uint8_t) (1 << i);
        if (!mr_is_key_info_internal(scheme, &key_info, master_key_fingerprint)) {
            return false;
        }
    }

    if (out_account != NULL) {
        *out_account = account;
    }
    return true;
}
