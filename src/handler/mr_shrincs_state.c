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
#include "write.h"

/* Local headers */
#include "commands.h"
#include "constants.h"
#include "dispatcher.h"
#include "display.h"
#include "handlers.h"
#include "p2mr.h"
#include "shrincs_state.h"
#include "sw.h"

#define MR_SHRINCS_STATE_ACTION_GET    0
#define MR_SHRINCS_STATE_ACTION_ENABLE 1

// Only the SHRINCS keys of the standard paths m/360'/coin_type'/account'/0'
static bool is_standard_shrincs_key_path(const uint32_t bip32_path[], size_t bip32_path_len) {
    const uint32_t H = BIP32_FIRST_HARDENED_CHILD;
    return bip32_path_len == MR_KEY_PATH_LEN && bip32_path[0] == H + MR_BIP44_PURPOSE &&
           bip32_path[1] == H + BIP44_COIN_TYPE && bip32_path[2] >= H &&
           bip32_path[2] <= H + MAX_BIP44_ACCOUNT_RECOMMENDED &&
           bip32_path[3] == H + MR_KEY_PATH_INDEX_SHRINCS;
}

/**
 * MR_SHRINCS_STATE: returns the state of the stateful signatures of the SHRINCS key that the
 * device derives at a BIP-32 path and, if asked to, enables them after the user has confirmed
 * on the screen. See shrincs_state.h.
 *
 * Request:  <action: 1 byte> <length of the path: 1 byte> <path: 4 bytes per step, big-endian>
 *           where action is 0x00 (get the state) or 0x01 (enable stateful signing, then get the
 *           state).
 * Response: <status: 1 byte> <counter: 4 bytes, big-endian> <capacity: 4 bytes, big-endian>
 *           where status is 0x00 (not enabled: the key signs stateless), 0x01 (enabled) or 0x02
 *           (the record of the key is damaged: the key signs stateless); counter is the number
 *           of stateful signatures that the key has made, and capacity is the number that it
 *           can make in all. Once the counter has reached the capacity, the key signs stateless.
 *
 * Enabling a key that is already enabled, or whose record is damaged, changes nothing and asks
 * nothing. The status word is SW_DENY if the user refuses, and SW_BAD_STATE if the key cannot be
 * enabled (there is a damaged record, or no room for a new one).
 */
void handler_mr_shrincs_state(dispatcher_context_t *dc, uint8_t protocol_version) {
    (void) protocol_version;

    LOG_PROCESSOR(__FILE__, __LINE__, __func__);

    if (!MR_PROTOTYPE_ENABLED) {
        SEND_SW(dc, SW_NOT_SUPPORTED);
        return;
    }

    uint8_t action;
    uint8_t bip32_path_len;
    if (!buffer_read_u8(&dc->read_buffer, &action) ||
        !buffer_read_u8(&dc->read_buffer, &bip32_path_len)) {
        SEND_SW(dc, SW_WRONG_DATA_LENGTH);
        return;
    }

    if ((action != MR_SHRINCS_STATE_ACTION_GET && action != MR_SHRINCS_STATE_ACTION_ENABLE) ||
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

    if (!is_standard_shrincs_key_path(bip32_path, bip32_path_len)) {
        SEND_SW(dc, SW_NOT_SUPPORTED);
        return;
    }

    uint8_t pubkey[MR_P521_PUBKEY_SIZE];
    if (MR_SHRINCS_PUBKEY_SIZE !=
        mr_derive_pubkey(MR_SCHEME_SHRINCS, bip32_path, bip32_path_len, pubkey)) {
        SEND_SW(dc, SW_BAD_STATE);
        return;
    }

    uint32_t counter;
    mr_shrincs_state_status_t status = mr_shrincs_state_get(pubkey, &counter);

    if (action == MR_SHRINCS_STATE_ACTION_ENABLE && status == MR_SHRINCS_STATE_DISABLED) {
        char path_str[MAX_SERIALIZED_BIP32_PATH_LENGTH + 1];
        if (!bip32_path_format(bip32_path, bip32_path_len, path_str, sizeof(path_str))) {
            SEND_SW(dc, SW_BAD_STATE);
            return;
        }

        if (!ui_confirm_mr_stateful_signing(dc, path_str)) {
            SEND_SW(dc, SW_DENY);
            return;
        }

        if (!mr_shrincs_state_enable(pubkey)) {
            SEND_SW(dc, SW_BAD_STATE);
            return;
        }

        status = mr_shrincs_state_get(pubkey, &counter);
    }

    uint8_t response[1 + 4 + 4];
    response[0] = (uint8_t) status;
    write_u32_be(response, 1, counter);
    write_u32_be(response, 5, MR_SHRINCS_SF_CAPACITY);

    SEND_RESPONSE(dc, response, sizeof(response), SW_OK);
}
