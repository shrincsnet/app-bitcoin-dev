#pragma once

/**
 * Signing of the inputs of Pay-to-Merkle-Root (mr) wallet policies. See p2mr.h.
 *
 * EXPERIMENTAL: prototype for test networks only.
 */

#include <stdbool.h>
#include <stdint.h>

#include "bitvector.h"
#include "constants.h"
#include "dispatcher.h"
#include "sign_psbt.h"

// The key of the proprietary input field of the PSBT with a leaf script of a Pay-to-Merkle-Root
// input, before the control block of the leaf, which ends the key:
//   <0xFC> <0x04> "p2mr" <0x00>
// The value of the field is the leaf script.
extern const uint8_t PSBT_IN_MR_LEAF_SCRIPT_PREFIX[7];

/**
 * Computes what the device needs to sign for a mr() wallet policy: the scriptPubKey of the
 * policy, and which keys of the policy are internal.
 *
 * Returns true on success; on failure, an error status word has already been sent.
 */
bool fill_mr_account(dispatcher_context_t *dc, sign_psbt_state_t *st);

/**
 * Signs all the internal inputs of a mr() wallet policy, and yields the signatures.
 *
 * For each internal input and each leaf of the script tree, the device signs with all the keys
 * of the leaf that it has: those whose public keys are all internal. If the input of the PSBT
 * has leaf scripts (proprietary fields, see PSBT_IN_MR_LEAF_SCRIPT_PREFIX), only the leaves that
 * the PSBT has are signed for; otherwise, all the leaves are.
 *
 * The device cannot know the state of the chain. It does not judge if spending through a leaf is
 * wise, or still valid: in particular, the leaves of the ECC leaf version stop being valid once
 * the Tripwire output is spent, and the device signs for them all the same.
 *
 * Returns true on success; on failure, an error status word has already been sent.
 */
bool sign_transaction_mr(
    dispatcher_context_t *dc,
    sign_psbt_state_t *st,
    signing_state_t *signing_state,
    const uint8_t internal_inputs[static BITVECTOR_REAL_SIZE(MAX_N_INPUTS_CAN_SIGN)]);
