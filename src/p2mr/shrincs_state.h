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

#pragma once

/**
 * The state of the stateful signatures of the SHRINCS keys of the device.
 *
 * A stateful SHRINCS signature is made with a one-time key: a leaf of the stateful tree of the
 * SHRINCS key, chosen by a counter of the stateful signatures that the key has made. Two
 * signatures made with the same counter let anyone forge signatures of that key, so the counter
 * must never be used twice, on any device, for the whole life of the key.
 *
 * The device cannot know by itself that a counter was never used: the same seed may be in
 * another device, and the storage of the app is erased when the app is deleted or updated. So a
 * key signs stateful only after the user has enabled it, on the screen of the device, stating
 * that no other device and no earlier installation of the app has made stateful signatures with
 * it. The counter is then kept in the persistent storage of the app, and is recorded as used
 * before the device signs with it. A key with no record, with a record that is damaged, or with
 * no leaf left, makes stateless signatures, which need no state.
 */

#include <stdbool.h>
#include <stdint.h>

#include "p2mr.h"

// How many SHRINCS keys can have stateful signing enabled in an installation of the app. The
// record of a key is never deleted, as the key could then be enabled again with a new counter.
#define MR_SHRINCS_STATE_SLOTS 4

// How many stateful signatures a SHRINCS key of the device can make: an unbalanced tree of depth
// d has d + 1 leaves.
#define MR_SHRINCS_SF_CAPACITY (MR_SHRINCS_SF_DEPTH + 1)

typedef enum {
    // There is no record of the key: it signs stateless.
    MR_SHRINCS_STATE_DISABLED = 0,
    // Stateful signing is enabled: the key signs stateful while it has leaves left.
    MR_SHRINCS_STATE_ENABLED = 1,
    // The record of the key cannot be trusted: the key signs stateless.
    MR_SHRINCS_STATE_DAMAGED = 2,
} mr_shrincs_state_status_t;

/**
 * Returns the state of the stateful signatures of a SHRINCS key.
 *
 * @param[in]  pubkey
 *   The public key.
 * @param[out] counter
 *   If the result is MR_SHRINCS_STATE_ENABLED, receives the number of stateful signatures that
 *   the key has made; it is MR_SHRINCS_SF_CAPACITY when no leaf is left. Otherwise receives 0.
 */
mr_shrincs_state_status_t mr_shrincs_state_get(const uint8_t pubkey[static MR_SHRINCS_PUBKEY_SIZE],
                                               uint32_t *counter);

/**
 * Enables the stateful signatures of a SHRINCS key, with a counter of 0, if the key has no
 * record. The caller must have the confirmation of the user. A key that has a record keeps it,
 * and its counter: enabling it again changes nothing.
 *
 * @return true if stateful signing is enabled for the key when the function returns; false if
 * the record of the key is damaged, if another record is damaged (so that it cannot be told
 * whether it was the one of this key), if there is no room for a new record, or if the record
 * could not be written.
 */
bool mr_shrincs_state_enable(const uint8_t pubkey[static MR_SHRINCS_PUBKEY_SIZE]);

/**
 * Takes the next counter of a SHRINCS key: records it as used in the persistent storage, checks
 * that the storage holds the new value, and only then returns it. The counter that is returned
 * is never returned again, whatever happens to the signature that is made with it.
 *
 * @param[in]  pubkey
 *   The public key.
 * @param[out] counter
 *   Receives the counter to sign with, on success.
 *
 * @return true on success; false if the key must sign stateless: stateful signing is not
 * enabled for it, its record is damaged, it has no leaf left, or the record could not be
 * updated.
 */
bool mr_shrincs_state_take_counter(const uint8_t pubkey[static MR_SHRINCS_PUBKEY_SIZE],
                                   uint32_t *counter);
