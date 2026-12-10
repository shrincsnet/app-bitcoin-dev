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

#include <string.h>

#include "shrincs_state.h"

/* SDK headers */
#include "cx.h"
#include "os.h"

/* Local headers */
#include "crypto.h"

#define MR_SHRINCS_STATE_TAG 0x53484631  // "SHF1"

// The record of a key in the persistent storage. A slot with no record is all zeros, which is
// how the storage of the app starts.
typedef struct {
    uint32_t tag;            // MR_SHRINCS_STATE_TAG
    uint32_t counter;        // the stateful signatures that the key made, or started to make
    uint32_t counter_check;  // ~counter: a record where this does not hold is damaged
    uint32_t reserved;       // 0
    uint8_t pubkey[MR_SHRINCS_PUBKEY_SIZE];
} mr_shrincs_state_record_t;

_Static_assert(sizeof(mr_shrincs_state_record_t) == 64, "A record must take 64 bytes");

typedef struct {
    // Aligning by 64 makes each record take exactly one page of the storage (see the sessions of
    // MuSig2), so that updating a record does not rewrite another one.
    __attribute__((aligned(64))) mr_shrincs_state_record_t records[MR_SHRINCS_STATE_SLOTS];
} mr_shrincs_state_storage_t;

const mr_shrincs_state_storage_t N_mr_shrincs_state_real;
#define N_mr_shrincs_state \
    (*(const volatile mr_shrincs_state_storage_t *) PIC(&N_mr_shrincs_state_real))

static void read_record(int i, mr_shrincs_state_record_t *out) {
    memcpy(out, (const void *) &N_mr_shrincs_state.records[i], sizeof(*out));
}

static bool is_free(const mr_shrincs_state_record_t *record) {
    return is_array_all_zeros((const uint8_t *) record, sizeof(*record));
}

static bool is_intact(const mr_shrincs_state_record_t *record) {
    return record->tag == MR_SHRINCS_STATE_TAG && record->counter_check == ~record->counter &&
           record->reserved == 0 && record->counter <= MR_SHRINCS_SF_CAPACITY;
}

// Writes a record, and returns true if the storage then holds exactly that record.
static bool write_record(int i, const mr_shrincs_state_record_t *record) {
    nvm_write((void *) &N_mr_shrincs_state.records[i], (void *) record, sizeof(*record));

    mr_shrincs_state_record_t stored;
    read_record(i, &stored);
    return memcmp(&stored, record, sizeof(stored)) == 0;
}

// Returns the index of the slot that holds the record of a key, damaged or not, and copies the
// record; returns -1 if there is none.
static int find_record(const uint8_t pubkey[static MR_SHRINCS_PUBKEY_SIZE],
                       mr_shrincs_state_record_t *out) {
    for (int i = 0; i < MR_SHRINCS_STATE_SLOTS; i++) {
        read_record(i, out);
        if (!is_free(out) && memcmp(out->pubkey, pubkey, MR_SHRINCS_PUBKEY_SIZE) == 0) {
            return i;
        }
    }
    return -1;
}

mr_shrincs_state_status_t mr_shrincs_state_get(const uint8_t pubkey[static MR_SHRINCS_PUBKEY_SIZE],
                                               uint32_t *counter) {
    *counter = 0;

    mr_shrincs_state_record_t record;
    if (find_record(pubkey, &record) < 0) {
        return MR_SHRINCS_STATE_DISABLED;
    }
    if (!is_intact(&record)) {
        return MR_SHRINCS_STATE_DAMAGED;
    }

    *counter = record.counter;
    return MR_SHRINCS_STATE_ENABLED;
}

bool mr_shrincs_state_enable(const uint8_t pubkey[static MR_SHRINCS_PUBKEY_SIZE]) {
    mr_shrincs_state_record_t record;
    if (find_record(pubkey, &record) >= 0) {
        // never a new counter for a key that has a record
        return is_intact(&record);
    }

    // A damaged record that is not the one of this key may have been: its public key is as
    // little to be trusted as the rest of it.
    int free_slot = -1;
    for (int i = 0; i < MR_SHRINCS_STATE_SLOTS; i++) {
        read_record(i, &record);
        if (is_free(&record)) {
            if (free_slot < 0) {
                free_slot = i;
            }
        } else if (!is_intact(&record)) {
            return false;
        }
    }
    if (free_slot < 0) {
        return false;
    }

    memset(&record, 0, sizeof(record));
    record.tag = MR_SHRINCS_STATE_TAG;
    record.counter = 0;
    record.counter_check = ~record.counter;
    memcpy(record.pubkey, pubkey, MR_SHRINCS_PUBKEY_SIZE);
    return write_record(free_slot, &record);
}

bool mr_shrincs_state_take_counter(const uint8_t pubkey[static MR_SHRINCS_PUBKEY_SIZE],
                                   uint32_t *counter) {
    mr_shrincs_state_record_t record;
    int i = find_record(pubkey, &record);
    if (i < 0 || !is_intact(&record) || record.counter >= MR_SHRINCS_SF_CAPACITY) {
        return false;
    }

    // The counter is recorded as used before it is given out: if the device is unplugged from
    // here on, the leaf is lost, and never used twice.
    const uint32_t taken = record.counter;
    record.counter = taken + 1;
    record.counter_check = ~record.counter;
    if (!write_record(i, &record)) {
        return false;
    }

    *counter = taken;
    return true;
}
