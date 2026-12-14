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

#define MR_SHRINCS_STATE_TAG 0x53484632U  // "SHF2"

// 512 bytes covers the flash page size of all supported targets (256 B on Nano X; 512 B on
// Nano S+, Stax, Flex, and Apex P) so each slot occupies its own page(s) and is isolated from
// sibling slots and adjacent N_* persistent storage (such as MuSig2 sessions).
#define MR_SHRINCS_NVM_PAGE_SIZE 512U

// The record of a key in the persistent storage. A slot with no record is all zeros, which is
// how the storage of the app starts.
typedef struct {
    uint32_t tag;            // MR_SHRINCS_STATE_TAG
    uint32_t counter;        // the stateful signatures that the key made, or started to make
    uint32_t counter_check;  // ~counter: a record where this does not hold is damaged
    uint32_t slot_index;     // owning slot index (0 .. MR_SHRINCS_STATE_SLOTS - 1)
    uint8_t pubkey[MR_SHRINCS_PUBKEY_SIZE];
    // Trailing SHA-256 over all preceding fields, authenticating tag, counter, counter_check,
    // slot_index, and all 48 bytes of pubkey.
    uint8_t digest[CX_SHA256_SIZE];
} mr_shrincs_state_record_t;

_Static_assert(sizeof(mr_shrincs_state_record_t) == 96, "A record must take 96 bytes");

typedef struct {
    mr_shrincs_state_record_t record;
    uint8_t padding[MR_SHRINCS_NVM_PAGE_SIZE - sizeof(mr_shrincs_state_record_t)];
} __attribute__((aligned(MR_SHRINCS_NVM_PAGE_SIZE))) mr_shrincs_state_slot_t;

_Static_assert(sizeof(mr_shrincs_state_slot_t) == MR_SHRINCS_NVM_PAGE_SIZE,
               "Each slot must take one 512-byte flash page");

typedef struct {
    mr_shrincs_state_slot_t slots[MR_SHRINCS_STATE_SLOTS];
} mr_shrincs_state_storage_t;

_Static_assert(_Alignof(mr_shrincs_state_storage_t) == MR_SHRINCS_NVM_PAGE_SIZE,
               "Storage must be aligned to MR_SHRINCS_NVM_PAGE_SIZE");
_Static_assert(sizeof(mr_shrincs_state_storage_t) ==
                   MR_SHRINCS_STATE_SLOTS * MR_SHRINCS_NVM_PAGE_SIZE,
               "Storage must be a whole multiple of MR_SHRINCS_NVM_PAGE_SIZE");

const mr_shrincs_state_storage_t N_mr_shrincs_state_real;
#define N_mr_shrincs_state \
    (*(const volatile mr_shrincs_state_storage_t *) PIC(&N_mr_shrincs_state_real))

static void compute_record_digest(const mr_shrincs_state_record_t *record,
                                  uint8_t out[static CX_SHA256_SIZE]) {
    cx_sha256_t hash_context;
    cx_sha256_init(&hash_context);
    crypto_hash_update_u32(&hash_context.header, record->tag);
    crypto_hash_update_u32(&hash_context.header, record->counter);
    crypto_hash_update_u32(&hash_context.header, record->counter_check);
    crypto_hash_update_u32(&hash_context.header, record->slot_index);
    crypto_hash_update(&hash_context.header, record->pubkey, sizeof(record->pubkey));
    crypto_hash_digest(&hash_context.header, out, CX_SHA256_SIZE);
}

static void read_record(int i, mr_shrincs_state_record_t *out) {
    memcpy(out, (const void *) &N_mr_shrincs_state.slots[i].record, sizeof(*out));
}

static bool is_free(const mr_shrincs_state_record_t *record) {
    return is_array_all_zeros((const uint8_t *) record, sizeof(*record));
}

static bool is_intact(const mr_shrincs_state_record_t *record, int slot_index) {
    if (record->tag != MR_SHRINCS_STATE_TAG || record->counter_check != ~record->counter ||
        record->slot_index != (uint32_t) slot_index || record->counter > MR_SHRINCS_SF_CAPACITY) {
        return false;
    }

    uint8_t expected_digest[CX_SHA256_SIZE];
    compute_record_digest(record, expected_digest);
    return memcmp(record->digest, expected_digest, CX_SHA256_SIZE) == 0;
}

// Writes a record, and returns true if the storage then holds exactly that record.
static bool write_record(int i, const mr_shrincs_state_record_t *record) {
    nvm_write((void *) &N_mr_shrincs_state.slots[i].record, (void *) record, sizeof(*record));

    mr_shrincs_state_record_t stored;
    read_record(i, &stored);
    return memcmp(&stored, record, sizeof(stored)) == 0;
}

// Scans all slots for an intact record belonging to `pubkey`, also tracking the first free slot
// and whether any non-free slot is damaged. Returns the matching intact slot index (and copies the
// record into `out`), or -1 if no intact record matches `pubkey`.
static int scan_records(const uint8_t pubkey[static MR_SHRINCS_PUBKEY_SIZE],
                        mr_shrincs_state_record_t *out,
                        int *first_free_out,
                        bool *any_damaged_out) {
    int match = -1;
    int first_free = -1;
    bool any_damaged = false;

    for (int i = 0; i < MR_SHRINCS_STATE_SLOTS; i++) {
        mr_shrincs_state_record_t record;
        read_record(i, &record);
        if (is_free(&record)) {
            if (first_free < 0) {
                first_free = i;
            }
        } else if (!is_intact(&record, i)) {
            any_damaged = true;
        } else if (match < 0 && memcmp(record.pubkey, pubkey, MR_SHRINCS_PUBKEY_SIZE) == 0) {
            match = i;
            if (out != NULL) {
                *out = record;
            }
        }
    }

    if (first_free_out != NULL) {
        *first_free_out = first_free;
    }
    if (any_damaged_out != NULL) {
        *any_damaged_out = any_damaged;
    }
    return match;
}

mr_shrincs_state_status_t mr_shrincs_state_get(const uint8_t pubkey[static MR_SHRINCS_PUBKEY_SIZE],
                                               uint32_t *counter) {
    *counter = 0;

    mr_shrincs_state_record_t record;
    bool any_damaged = false;
    if (scan_records(pubkey, &record, NULL, &any_damaged) >= 0) {
        *counter = record.counter;
        return MR_SHRINCS_STATE_ENABLED;
    }

    // A damaged record whose public key cannot be authenticated may have belonged to this key.
    return any_damaged ? MR_SHRINCS_STATE_DAMAGED : MR_SHRINCS_STATE_DISABLED;
}

bool mr_shrincs_state_enable(const uint8_t pubkey[static MR_SHRINCS_PUBKEY_SIZE]) {
    int free_slot = -1;
    bool any_damaged = false;
    if (scan_records(pubkey, NULL, &free_slot, &any_damaged) >= 0) {
        // never a new counter for a key that already has an intact record
        return true;
    }

    // A damaged record that does not match this key may have been its record: its public key is as
    // little to be trusted as the rest of it.
    if (any_damaged || free_slot < 0) {
        return false;
    }

    mr_shrincs_state_record_t record;
    memset(&record, 0, sizeof(record));
    record.tag = MR_SHRINCS_STATE_TAG;
    record.counter = 0;
    record.counter_check = ~record.counter;
    record.slot_index = (uint32_t) free_slot;
    memcpy(record.pubkey, pubkey, MR_SHRINCS_PUBKEY_SIZE);
    compute_record_digest(&record, record.digest);
    return write_record(free_slot, &record);
}

bool mr_shrincs_state_take_counter(const uint8_t pubkey[static MR_SHRINCS_PUBKEY_SIZE],
                                   uint32_t *counter) {
    mr_shrincs_state_record_t record;
    int i = scan_records(pubkey, &record, NULL, NULL);
    if (i < 0 || record.counter >= MR_SHRINCS_SF_CAPACITY) {
        return false;
    }

    // The counter is recorded as used before it is given out: if the device is unplugged from
    // here on, the leaf is lost, and never used twice.
    const uint32_t taken = record.counter;
    record.counter = taken + 1;
    record.counter_check = ~record.counter;
    compute_record_digest(&record, record.digest);
    if (!write_record(i, &record)) {
        return false;
    }

    *counter = taken;
    return true;
}
