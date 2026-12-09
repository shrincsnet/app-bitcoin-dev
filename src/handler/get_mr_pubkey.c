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

/* SDK headers */
#include "bip32.h"

/* Local headers */
#include "commands.h"
#include "constants.h"
#include "dispatcher.h"
#include "handlers.h"
#include "p2mr.h"
#include "sw.h"

/**
 * The public keys of the Pay-to-Merkle-Root policies are exported without confirmation, like the
 * extended public keys of the standard accounts are; so only the paths
 *   m/360'/coin_type'/account'/index'
 * are allowed, with small values of account and index.
 */
static bool is_path_safe_for_mr_pubkey_export(const uint32_t bip32_path[], size_t bip32_path_len) {
    const uint32_t H = BIP32_FIRST_HARDENED_CHILD;
    return bip32_path_len == MR_KEY_PATH_LEN && bip32_path[0] == H + MR_BIP44_PURPOSE &&
           bip32_path[1] == H + BIP44_COIN_TYPE && bip32_path[2] >= H &&
           bip32_path[2] <= H + MAX_BIP44_ACCOUNT_RECOMMENDED && bip32_path[3] >= H &&
           bip32_path[3] <= H + MAX_BIP44_ACCOUNT_RECOMMENDED;
}

/**
 * GET_MR_PUBKEY: returns the public key that the device derives at a BIP-32 path for one of the
 * signature schemes of Pay-to-Merkle-Root keys.
 *
 * Request:  <scheme: 1 byte> <length of the path: 1 byte> <path: 4 bytes per step, big-endian>
 *           where scheme is 0x01 (SHRINCS), 0x02 (P-521) or 0x04 (secp256k1).
 * Response: the public key: 48 bytes (SHRINCS), 66 bytes (x-only P-521) or 32 bytes (x-only
 *           secp256k1).
 *
 * NOTE: the generation of a SHRINCS key is a long computation (hundreds of thousands of hashes).
 */
void handler_get_mr_pubkey(dispatcher_context_t *dc, uint8_t protocol_version) {
    (void) protocol_version;

    LOG_PROCESSOR(__FILE__, __LINE__, __func__);

    if (!MR_PROTOTYPE_ENABLED) {
        SEND_SW(dc, SW_NOT_SUPPORTED);
        return;
    }

    uint8_t scheme;
    uint8_t bip32_path_len;
    if (!buffer_read_u8(&dc->read_buffer, &scheme) ||
        !buffer_read_u8(&dc->read_buffer, &bip32_path_len)) {
        SEND_SW(dc, SW_WRONG_DATA_LENGTH);
        return;
    }

    if ((scheme != MR_SCHEME_SHRINCS && scheme != MR_SCHEME_P521 &&
         scheme != MR_SCHEME_SECP256K1) ||
        bip32_path_len > MAX_BIP32_PATH_STEPS) {
        SEND_SW(dc, SW_INCORRECT_DATA);
        return;
    }

    uint32_t bip32_path[MAX_BIP32_PATH_STEPS];
    if (bip32_path_len > 0 &&
        !buffer_read_bip32_path(&dc->read_buffer, bip32_path, bip32_path_len)) {
        SEND_SW(dc, SW_WRONG_DATA_LENGTH);
        return;
    }

    if (!is_path_safe_for_mr_pubkey_export(bip32_path, bip32_path_len)) {
        SEND_SW(dc, SW_NOT_SUPPORTED);
        return;
    }

    uint8_t pubkey[MR_P521_PUBKEY_SIZE];
    int pubkey_len = mr_derive_pubkey(scheme, bip32_path, bip32_path_len, pubkey);
    if (pubkey_len < 0) {
        SEND_SW(dc, SW_BAD_STATE);
        return;
    }

    SEND_RESPONSE(dc, pubkey, pubkey_len, SW_OK);
}
