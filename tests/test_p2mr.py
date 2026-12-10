"""Tests of the Pay-to-Merkle-Root (P2MR) prototype.

The expected public keys, scripts and addresses, and the verification of the signatures, come
from the reference implementation: see test_utils/p2mr_reference.py. These tests are skipped if
it is not found (set P2MR_REFERENCE_DIR).

The generation of a SHRINCS key and each stateless SHRINCS signature take a while in the
emulator, so these tests are slow.
"""

import hmac
from hashlib import sha256
from typing import List, Optional, Sequence, Tuple

import pytest

from ledger_bitcoin import WalletPolicy
from ledger_bitcoin import p2mr as mr
from ledger_bitcoin.exception.errors import DenyError, IncorrectDataError, NotSupportedError
from ledger_bitcoin.exception.device_exception import DeviceException

from ragger.error import ExceptionRAPDU
from ragger.firmware import Firmware
from ragger.navigator import Navigator

from ragger_bitcoin import RaggerClient
from ragger_bitcoin.ragger_instructions import Instructions

from test_utils import SpeculosGlobals
from test_utils import p2mr_reference as ref

from .instructions import (bip322_instruction_approve, e2e_register_wallet_instruction,
                           sign_psbt_instruction_approve, sign_psbt_instruction_approve_selftransfer)

pytestmark = pytest.mark.skipif(not ref.HAS_REFERENCE,
                                reason="The P2MR reference implementation was not found")

SHRINCS, P521, SECP = mr.SCHEME_SHRINCS, mr.SCHEME_P521, mr.SCHEME_SECP256K1

# The standard policies: usable without registration, with the keys of an account in the order
# SHRINCS, P-521, secp256k1 (if any key has a secp256k1 one). These are the descriptors that
# the BDK prototype makes.
STANDARD_TEMPLATES = {
    "pqc_and_ecc": ("mr({pk_mr(shrincs(@0)),pk_mr(p521(@1))})", [SHRINCS, P521]),
    "hybrid_and_ecc": ("mr({pk_mr(hybrid(@0,@1)),pk_mr(p521(@1))})", [SHRINCS, P521]),
    "shrincs_only": ("mr({pk_mr(shrincs(@0)),pk_mr(shrincs(@0))})", [SHRINCS]),
    "pqc_and_ecc_secp256k1": ("mr({pk_mr(shrincs(@0)),pk_mr(p521(@1,@2))})", [SHRINCS, P521, SECP]),
    "hybrid_secp256k1_and_ecc": ("mr({pk_mr(hybrid(@0,@1,@2)),pk_mr(p521(@1,@2))})", [SHRINCS, P521, SECP]),
}

# A script that is not of the wallet: a P2TR output
EXTERNAL_SCRIPT = bytes([0x51, 0x20]) + sha256(b"p2mr test external output").digest()


@pytest.fixture
def keys(speculos_globals: SpeculosGlobals) -> ref.DeviceKeys:
    return ref.DeviceKeys(speculos_globals.seed)


@pytest.fixture
def mr_client(client: RaggerClient) -> RaggerClient:
    """The client, patched for slow requests.

    The navigation of the tests assumes that a request with no response after a short time waits
    for the user. That does not hold once signing starts, as SHRINCS signatures take a long time:
    when no screens are left to navigate, just wait for the response."""
    navigate = client.ragger_navigate

    def ragger_navigate(navigator, apdu, instructions, testname, index):
        if instructions is not None and index >= len(instructions.data['text']):
            sw, response = client._apdu_exchange(apdu)
            return sw, response, index
        return navigate(navigator, apdu, instructions, testname, index)

    client.ragger_navigate = ragger_navigate
    return client


def standard_wallet(keys: ref.DeviceKeys, fingerprint: bytes, name: str, account: int = 0) -> WalletPolicy:
    template, schemes = STANDARD_TEMPLATES[name]
    return WalletPolicy("", template, [keys.key_info(fingerprint, scheme, account) for scheme in schemes])


def warm_up(client: RaggerClient, keys: ref.DeviceKeys, account: int = 0) -> None:
    """Makes the device generate its SHRINCS key, which it then keeps until the app exits.

    The key generation takes long; this request has no screens, so the navigation of the tests
    is not confused by it later."""
    path = keys.path(SHRINCS, account)
    assert client.get_mr_pubkey(SHRINCS, path) == keys.shrincs_pubkey(path)


def test_get_mr_pubkey(client: RaggerClient, keys: ref.DeviceKeys):
    for account in (0, 1):
        for scheme in (P521, SECP, SHRINCS):
            path = keys.path(scheme, account)
            assert client.get_mr_pubkey(scheme, path) == keys.pubkey(scheme, path)

    # any scheme at any path m/360'/1'/account'/index'
    assert client.get_mr_pubkey(P521, "m/360'/1'/3'/7'") == keys.p521_pubkey("m/360'/1'/3'/7'")


def test_get_mr_pubkey_unsafe_path(client: RaggerClient):
    for path in ["m/360'/1'/0'", "m/360'/1'/0'/0", "m/86'/1'/0'/0'", "m/360'/0'/0'/0'", "m/360'/1'/101'/0'",
                 "m/360'/1'/0'/0'/0'"]:
        with pytest.raises(ExceptionRAPDU) as e:
            client.get_mr_pubkey(P521, path)
        assert DeviceException.exc.get(e.value.status) == NotSupportedError

    with pytest.raises(ExceptionRAPDU) as e:
        client.get_mr_pubkey(0x03, "m/360'/1'/0'/0'")  # not a single scheme
    assert DeviceException.exc.get(e.value.status) == IncorrectDataError


@pytest.mark.parametrize("name", list(STANDARD_TEMPLATES))
def test_get_wallet_address_standard(client: RaggerClient, keys: ref.DeviceKeys,
                                     speculos_globals: SpeculosGlobals, name: str):
    wallet = standard_wallet(keys, speculos_globals.master_key_fingerprint, name)
    policy = mr.MrPolicy(wallet.descriptor_template, wallet.keys_info)

    address = client.get_wallet_address(wallet, None, 0, 0, False)
    assert address == policy.address()
    assert address.startswith("tb1z")


def test_get_wallet_address_standard_account(client: RaggerClient, keys: ref.DeviceKeys,
                                             speculos_globals: SpeculosGlobals):
    wallet = standard_wallet(keys, speculos_globals.master_key_fingerprint, "hybrid_and_ecc", account=2)
    policy = mr.MrPolicy(wallet.descriptor_template, wallet.keys_info)
    assert client.get_wallet_address(wallet, None, 0, 0, False) == policy.address()


def test_get_wallet_address_not_standard(client: RaggerClient, keys: ref.DeviceKeys,
                                         speculos_globals: SpeculosGlobals):
    fpr = speculos_globals.master_key_fingerprint
    s, p, x = (keys.key_info(fpr, scheme) for scheme in (SHRINCS, P521, SECP))

    not_standard = [
        # a single leaf
        WalletPolicy("", "mr(pk_mr(shrincs(@0)))", [s]),
        # no leaf of the PQC leaf version
        WalletPolicy("", "mr({pk_mr(p521(@0)),pk_mr(p521(@0))})", [p]),
        # the leaves in the other order
        WalletPolicy("", "mr({pk_mr(p521(@1)),pk_mr(shrincs(@0))})", [s, p]),
        # the keys in another order
        WalletPolicy("", "mr({pk_mr(shrincs(@1)),pk_mr(p521(@0))})", [p, s]),
        # multi_mr
        WalletPolicy("", "mr({multi_mr(1,shrincs(@0)),pk_mr(p521(@1))})", [s, p]),
        # keys of different accounts
        WalletPolicy("", "mr({pk_mr(shrincs(@0)),pk_mr(p521(@1))})", [s, keys.key_info(fpr, P521, account=1)]),
        # a key that is not of the device
        WalletPolicy("", "mr({pk_mr(shrincs(@0)),pk_mr(p521(@1))})",
                     [s, mr.make_key_info(fpr, keys.path(P521), bytes(66))]),
        # no key origin
        WalletPolicy("", "mr({pk_mr(shrincs(@0)),pk_mr(p521(@1))})", [s, p[p.index("]") + 1:]]),
    ]
    for wallet in not_standard:
        with pytest.raises(ExceptionRAPDU) as e:
            client.get_wallet_address(wallet, None, 0, 0, False)
        assert DeviceException.exc.get(e.value.status) == IncorrectDataError, wallet.descriptor_template


def test_mr_invalid_templates(client: RaggerClient, keys: ref.DeviceKeys, speculos_globals: SpeculosGlobals):
    fpr = speculos_globals.master_key_fingerprint
    s, p, x = (keys.key_info(fpr, scheme) for scheme in (SHRINCS, P521, SECP))

    invalid = [
        ("mr()", [s]),
        ("mr({pk_mr(shrincs(@0))})", [s]),
        ("mr({pk_mr(shrincs(@0)),pk_mr(p521(@1))}", [s, p]),
        ("mr({pk_mr(shrincs(@0)),pk_mr(p521(@1))})x", [s, p]),
        ("mr(pk(@0/**))", [s]),
        ("mr({pk_mr(shrincs(@0/**)),pk_mr(p521(@1))})", [s, p]),
        # keys of the two leaf versions in the same leaf
        ("mr({multi_mr(1,shrincs(@0),p521(@1)),pk_mr(p521(@1))})", [s, p]),
        ("mr({multi_mr(0,shrincs(@0)),pk_mr(p521(@1))})", [s, p]),
        ("mr({multi_mr(2,shrincs(@0)),pk_mr(p521(@1))})", [s, p]),
        # keys of the wrong kind
        ("mr({pk_mr(shrincs(@1)),pk_mr(p521(@0))})", [s, p]),
        ("mr({pk_mr(hybrid(@0,@1,@1)),pk_mr(p521(@1))})", [s, p]),
        # not at the top level
        ("wsh(mr({pk_mr(shrincs(@0)),pk_mr(p521(@1))}))", [s, p]),
        ("tr(@0/**,pk_mr(p521(@1)))", [s, p]),
    ]
    for template, keys_info in invalid:
        with pytest.raises(ExceptionRAPDU) as e:
            client.get_wallet_address(WalletPolicy("", template, keys_info), None, 0, 0, False)
        assert DeviceException.exc.get(e.value.status) == IncorrectDataError, template


def sign_and_verify(client: RaggerClient, navigator: Navigator, firmware: Firmware, test_name: str,
                    wallet: WalletPolicy, wallet_hmac: Optional[bytes], psbt,
                    expected: Sequence[Tuple[int, int, int]], *, expected_hash_type: Optional[int] = None,
                    self_transfer: bool = False,
                    shrincs_sizes: Optional[Sequence[int]] = None) -> List[Tuple[int, mr.MrSignature]]:
    """Signs the PSBT, verifies the signatures with the reference implementation, and checks that
    the device signed for exactly the expected (input index, leaf index, key index in the leaf).

    The SHRINCS signatures must be stateless, unless `shrincs_sizes` has the size of each one,
    in the order that the device returns them."""
    policy = mr.MrPolicy(wallet.descriptor_template, wallet.keys_info)
    if self_transfer:
        instructions = sign_psbt_instruction_approve_selftransfer(firmware)
        instructions.data['save_screenshot'] = [[False] * len(s) for s in instructions.data['save_screenshot']]
    else:
        instructions = sign_psbt_instruction_approve(firmware, save_screenshot=False,
                                                     has_spend_from_wallet=wallet_hmac is not None)
    result = client.sign_psbt(psbt, wallet, wallet_hmac, navigator, instructions=instructions,
                              testname=test_name)
    assert ref.signed_keys(policy, psbt, result, expected_hash_type, shrincs_sizes) == sorted(expected)
    return result


@pytest.mark.parametrize("name", list(STANDARD_TEMPLATES))
def test_sign_psbt_standard(navigator: Navigator, firmware: Firmware, mr_client: RaggerClient, test_name: str,
                            keys: ref.DeviceKeys, speculos_globals: SpeculosGlobals, name: str):
    # One input, a payment and the change; the PSBT has both leaves, so the device signs for both:
    # the software wallet chooses which one to spend through.
    warm_up(mr_client, keys)
    wallet = standard_wallet(keys, speculos_globals.master_key_fingerprint, name)
    policy = mr.MrPolicy(wallet.descriptor_template, wallet.keys_info)

    psbt = ref.make_psbt(policy, [100_000], [(EXTERNAL_SCRIPT, 60_000), (policy.script_pubkey(), 39_000)])
    # The two leaves of "shrincs_only" are the same leaf: the device signs once for both
    expected = [(0, 0, 0)] if name == "shrincs_only" else [(0, 0, 0), (0, 1, 0)]
    result = sign_and_verify(mr_client, navigator, firmware, test_name, wallet, None, psbt, expected)

    # the witness of a spend through each leaf
    signatures = [signature for _, signature in result]
    for leaf_index, info in enumerate(policy.leaves()):
        stack = policy.witness(signatures, leaf_index)
        assert len(stack) == 3 and stack[1:] == [info.script, info.control_block]
        # the signatures for the PQC leaf version end with SIGHASH_ALL; with the default sighash,
        # those for the ECC one have no hash type
        if info.leaf_version == mr.LEAF_VERSION_PQC:
            assert stack[0][-1] == 0x01
        else:
            assert len(stack[0]) in (132, 196)


def test_sign_psbt_leaf_chosen_by_psbt(navigator: Navigator, firmware: Firmware, mr_client: RaggerClient,
                                       test_name: str, keys: ref.DeviceKeys, speculos_globals: SpeculosGlobals):
    # The PSBT has only the leaf of the ECC leaf version: the device does not sign for the other
    wallet = standard_wallet(keys, speculos_globals.master_key_fingerprint, "hybrid_secp256k1_and_ecc")
    policy = mr.MrPolicy(wallet.descriptor_template, wallet.keys_info)
    warm_up(mr_client, keys)

    psbt = ref.make_psbt(policy, [100_000], [(EXTERNAL_SCRIPT, 99_000)], leaf_indexes=[1])
    sign_and_verify(mr_client, navigator, firmware, test_name, wallet, None, psbt, [(0, 1, 0)],
                    expected_hash_type=0)


def test_sign_psbt_no_leaf_in_psbt(navigator: Navigator, firmware: Firmware, mr_client: RaggerClient,
                                   test_name: str, keys: ref.DeviceKeys, speculos_globals: SpeculosGlobals):
    # A PSBT with no leaf scripts at all: the device signs for all the leaves
    wallet = standard_wallet(keys, speculos_globals.master_key_fingerprint, "pqc_and_ecc")
    policy = mr.MrPolicy(wallet.descriptor_template, wallet.keys_info)
    warm_up(mr_client, keys)

    psbt = ref.make_psbt(policy, [100_000], [(EXTERNAL_SCRIPT, 99_000)], add_leaf_scripts=False)
    sign_and_verify(mr_client, navigator, firmware, test_name, wallet, None, psbt, [(0, 0, 0), (0, 1, 0)])


def test_sign_psbt_two_inputs_self_transfer(navigator: Navigator, firmware: Firmware, mr_client: RaggerClient,
                                            test_name: str, keys: ref.DeviceKeys,
                                            speculos_globals: SpeculosGlobals):
    # Two inputs, and a single output to the address of the wallet, signing through the ECC leaf
    wallet = standard_wallet(keys, speculos_globals.master_key_fingerprint, "pqc_and_ecc")
    policy = mr.MrPolicy(wallet.descriptor_template, wallet.keys_info)
    warm_up(mr_client, keys)

    psbt = ref.make_psbt(policy, [50_000, 70_000], [(policy.script_pubkey(), 119_000)], leaf_indexes=[1])
    sign_and_verify(mr_client, navigator, firmware, test_name, wallet, None, psbt, [(0, 1, 0), (1, 1, 0)],
                    self_transfer=True)


def test_sign_psbt_sighash_all(navigator: Navigator, firmware: Firmware, mr_client: RaggerClient,
                               test_name: str, keys: ref.DeviceKeys, speculos_globals: SpeculosGlobals):
    # With an explicit SIGHASH_ALL, the signature for the ECC leaf version has the hash type too
    wallet = standard_wallet(keys, speculos_globals.master_key_fingerprint, "pqc_and_ecc_secp256k1")
    policy = mr.MrPolicy(wallet.descriptor_template, wallet.keys_info)
    warm_up(mr_client, keys)

    psbt = ref.make_psbt(policy, [100_000], [(EXTERNAL_SCRIPT, 99_000)], leaf_indexes=[1], sighash=1)
    result = sign_and_verify(mr_client, navigator, firmware, test_name, wallet, None, psbt, [(0, 1, 0)],
                             expected_hash_type=1)
    assert len(result[0][1].signature) == 64 + 132 + 1


def register(client: RaggerClient, navigator: Navigator, firmware: Firmware, test_name: str,
             speculos_globals: SpeculosGlobals, wallet: WalletPolicy) -> bytes:
    wallet_id, wallet_hmac = client.register_wallet(wallet, navigator,
                                                    instructions=e2e_register_wallet_instruction(firmware),
                                                    testname=test_name)
    assert wallet_id == wallet.id
    assert hmac.compare_digest(
        hmac.new(speculos_globals.wallet_registration_key, wallet_id, sha256).digest(), wallet_hmac)
    return wallet_hmac


def test_register_and_sign_multi_mr(navigator: Navigator, firmware: Firmware, mr_client: RaggerClient,
                                    test_name: str, keys: ref.DeviceKeys, speculos_globals: SpeculosGlobals):
    # A 2-of-3 of P-521 keys in a leaf of the ECC leaf version, a 2-of-2 of hybrid keys in a leaf
    # of the PQC one, and deeper in the tree a leaf with a SHRINCS key of the device alone.
    # The device has one key in each multi_mr; the other keys are of other signers.
    fpr = speculos_globals.master_key_fingerprint
    warm_up(mr_client, keys)

    other_p521 = [ref.ref_p521.generate_key(bytes([i]))[1] for i in range(3)]
    other_shrincs = bytes(range(48))

    wallet = WalletPolicy(
        "P2MR multisig",
        "mr({multi_mr(2,p521(@0),p521(@1),p521(@2,@3)),"
        "{multi_mr(2,hybrid(@4,@1),hybrid(@5,@6)),pk_mr(shrincs(@5))}})",
        [
            other_p521[0].hex(),
            keys.key_info(fpr, P521),
            "[12345678/360'/1'/0'/1']" + other_p521[1].hex(),
            bytes(range(1, 33)).hex(),
            other_shrincs.hex(),
            keys.key_info(fpr, SHRINCS),
            keys.key_info(fpr, P521, account=1),
        ])
    policy = mr.MrPolicy(wallet.descriptor_template, wallet.keys_info)

    wallet_hmac = register(mr_client, navigator, firmware, test_name, speculos_globals, wallet)
    assert mr_client.get_wallet_address(wallet, wallet_hmac, 0, 0, False) == policy.address()

    # The device signs with its key of the first leaf (the second key of the script), with its
    # key of the second leaf (a hybrid key whose two keys are of the device: the second key of the
    # script), and with the key of the third leaf.
    psbt = ref.make_psbt(policy, [100_000], [(EXTERNAL_SCRIPT, 60_000), (policy.script_pubkey(), 39_000)])
    result = sign_and_verify(mr_client, navigator, firmware, test_name, wallet, wallet_hmac, psbt,
                             [(0, 0, 1), (0, 1, 1), (0, 2, 0)])

    # The third leaf needs nothing else; the control block has the two hashes of its branch
    stack = policy.witness([signature for _, signature in result], 2)
    assert len(stack[-1]) == 1 + 2 * 32


def test_register_and_sign_single_leaf(navigator: Navigator, firmware: Firmware, mr_client: RaggerClient,
                                       test_name: str, keys: ref.DeviceKeys, speculos_globals: SpeculosGlobals):
    # The device does not judge the script tree: it also signs for a tree with a single leaf,
    # whose control block has no hashes.
    fpr = speculos_globals.master_key_fingerprint
    wallet = WalletPolicy("P2MR single leaf", "mr(pk_mr(p521(@0)))", [keys.key_info(fpr, P521)])
    policy = mr.MrPolicy(wallet.descriptor_template, wallet.keys_info)
    assert policy.leaves()[0].control_block == bytes([mr.LEAF_VERSION_ECC | 1])

    wallet_hmac = register(mr_client, navigator, firmware, test_name, speculos_globals, wallet)

    psbt = ref.make_psbt(policy, [100_000], [(EXTERNAL_SCRIPT, 99_000)])
    sign_and_verify(mr_client, navigator, firmware, test_name, wallet, wallet_hmac, psbt, [(0, 0, 0)])


def test_register_wallet_no_internal_key(client: RaggerClient, keys: ref.DeviceKeys,
                                         speculos_globals: SpeculosGlobals):
    fpr = speculos_globals.master_key_fingerprint
    other_p521 = ref.ref_p521.generate_key(bytes([1]))[1]

    # no key of the device at all
    wallet = WalletPolicy("No internal key", "mr({pk_mr(p521(@0)),pk_mr(p521(@0))})", [other_p521.hex()])
    with pytest.raises(ExceptionRAPDU) as e:
        client.register_wallet(wallet)
    assert DeviceException.exc.get(e.value.status) == IncorrectDataError

    # the device has one of the two keys of the only hybrid key: it cannot sign for it
    wallet = WalletPolicy("Half a key", "mr({pk_mr(p521(@0,@1)),pk_mr(p521(@0,@1))})",
                          [other_p521.hex(), keys.key_info(fpr, SECP)])
    with pytest.raises(ExceptionRAPDU) as e:
        client.register_wallet(wallet)
    assert DeviceException.exc.get(e.value.status) == IncorrectDataError


def test_sign_message_bip322(navigator: Navigator, firmware: Firmware, mr_client: RaggerClient,
                             test_name: str, keys: ref.DeviceKeys, speculos_globals: SpeculosGlobals):
    # A BIP-322 signature of a message with the address of a standard policy: the to_sign
    # transaction spends the virtual to_spend output through a leaf, like any other.
    wallet = standard_wallet(keys, speculos_globals.master_key_fingerprint, "hybrid_and_ecc")
    policy = mr.MrPolicy(wallet.descriptor_template, wallet.keys_info)
    warm_up(mr_client, keys)

    psbt = ref.make_bip322_psbt(policy, b"Hello P2MR")
    result = mr_client.sign_psbt(psbt, wallet, None, navigator,
                                 instructions=bip322_instruction_approve(firmware, save_screenshot=False),
                                 testname=test_name)
    assert ref.signed_keys(policy, psbt, result) == [(0, 0, 0), (0, 1, 0)]


# ---------------------------------------------------------------------------------------------
# Stateful SHRINCS signatures: only for the keys that the user has enabled on the device
# ---------------------------------------------------------------------------------------------

# The sizes of the stateful signatures of a key, from its first one to its last one
STATEFUL_SIZES = [mr.shrincs_stateful_signature_size(counter) for counter in range(mr.SHRINCS_SF_CAPACITY)]

NOT_ENABLED = mr.ShrincsState(mr.SHRINCS_STATE_DISABLED, 0, mr.SHRINCS_SF_CAPACITY)


def enabled(counter: int) -> mr.ShrincsState:
    return mr.ShrincsState(mr.SHRINCS_STATE_ENABLED, counter, mr.SHRINCS_SF_CAPACITY)


def stateful_instruction(firmware: Firmware, approve: bool) -> Instructions:
    """The navigation of the confirmation to enable stateful signing."""
    instructions = Instructions(firmware)
    if firmware.name.startswith("nano"):
        instructions.new_request("Approve" if approve else "Reject", save_screenshot=False)
    elif approve:
        instructions.choice_confirm(save_screenshot=False)
        instructions.status_dismiss("enabled", save_screenshot=False)
    else:
        pytest.skip()
    return instructions


def enable_stateful(client: RaggerClient, navigator: Navigator, firmware: Firmware, test_name: str,
                    keys: ref.DeviceKeys, account: int = 0) -> str:
    """Enables stateful signing for the SHRINCS key of an account; returns the path of the key."""
    warm_up(client, keys, account)
    path = keys.path(SHRINCS, account)
    state = client.mr_shrincs_state(path, True, navigator, instructions=stateful_instruction(firmware, True),
                                    testname=test_name)
    assert state == enabled(0)
    return path


def test_stateful_signature_sizes():
    # 548 bytes for the first one, 16 more for each level of the tree, and the last two leaves are
    # at the same depth
    assert STATEFUL_SIZES[0] == 548 and STATEFUL_SIZES[-2] == STATEFUL_SIZES[-1] == 789
    assert len(STATEFUL_SIZES) == 17 and max(STATEFUL_SIZES) < mr.SHRINCS_STATELESS_SIGNATURE_SIZE
    with pytest.raises(ValueError):
        mr.shrincs_stateful_signature_size(mr.SHRINCS_SF_CAPACITY)


def test_shrincs_state_not_enabled(client: RaggerClient, keys: ref.DeviceKeys):
    # no key signs stateful unless the user has enabled it
    state = client.mr_shrincs_state(keys.path(SHRINCS))
    assert state == NOT_ENABLED
    assert not state.signs_stateful and state.next_signature_size() == mr.SHRINCS_STATELESS_SIGNATURE_SIZE


def test_shrincs_state_unsafe_path(client: RaggerClient):
    # only the SHRINCS keys of the standard paths
    for path in ["m/360'/1'/0'", "m/360'/1'/0'/0", "m/86'/1'/0'/0'", "m/360'/0'/0'/0'", "m/360'/1'/101'/0'",
                 "m/360'/1'/0'/1'", "m/360'/1'/0'/2'", "m/360'/1'/0'/0'/0'"]:
        for enable in (False, True):
            with pytest.raises(ExceptionRAPDU) as e:
                client.mr_shrincs_state(path, enable)
            assert DeviceException.exc.get(e.value.status) == NotSupportedError


def test_shrincs_state_enable_rejected(navigator: Navigator, firmware: Firmware, mr_client: RaggerClient,
                                       test_name: str, keys: ref.DeviceKeys):
    warm_up(mr_client, keys)
    path = keys.path(SHRINCS)
    with pytest.raises(ExceptionRAPDU) as e:
        mr_client.mr_shrincs_state(path, True, navigator, instructions=stateful_instruction(firmware, False),
                                   testname=test_name)
    assert DeviceException.exc.get(e.value.status) == DenyError
    assert mr_client.mr_shrincs_state(path) == NOT_ENABLED


def test_sign_psbt_stateful(navigator: Navigator, firmware: Firmware, mr_client: RaggerClient, test_name: str,
                            keys: ref.DeviceKeys, speculos_globals: SpeculosGlobals):
    fingerprint = speculos_globals.master_key_fingerprint
    path = enable_stateful(mr_client, navigator, firmware, test_name, keys)

    # enabling again asks nothing, and does not start the counter again
    assert mr_client.mr_shrincs_state(path, True) == enabled(0)

    # The first stateful signature of the key
    wallet = standard_wallet(keys, fingerprint, "shrincs_only")
    policy = mr.MrPolicy(wallet.descriptor_template, wallet.keys_info)
    psbt = ref.make_psbt(policy, [100_000], [(EXTERNAL_SCRIPT, 60_000), (policy.script_pubkey(), 39_000)])
    result = sign_and_verify(mr_client, navigator, firmware, test_name, wallet, None, psbt, [(0, 0, 0)],
                             shrincs_sizes=[STATEFUL_SIZES[0]])
    assert len(result[0][1].signature) == 548 + 1
    assert mr_client.mr_shrincs_state(path) == enabled(1)
    assert mr_client.mr_shrincs_state(path, True) == enabled(1)

    # The same key, in a hybrid key of another policy, signs with its next leaf; the ECC leaf
    # takes none
    wallet = standard_wallet(keys, fingerprint, "hybrid_secp256k1_and_ecc")
    policy = mr.MrPolicy(wallet.descriptor_template, wallet.keys_info)
    psbt = ref.make_psbt(policy, [100_000], [(EXTERNAL_SCRIPT, 60_000), (policy.script_pubkey(), 39_000)])
    sign_and_verify(mr_client, navigator, firmware, test_name, wallet, None, psbt, [(0, 0, 0), (0, 1, 0)],
                    shrincs_sizes=[STATEFUL_SIZES[1]])
    assert mr_client.mr_shrincs_state(path) == enabled(2)

    # The key of another account is not enabled: it signs stateless
    warm_up(mr_client, keys, 1)
    wallet = standard_wallet(keys, fingerprint, "shrincs_only", 1)
    policy = mr.MrPolicy(wallet.descriptor_template, wallet.keys_info)
    psbt = ref.make_psbt(policy, [100_000], [(EXTERNAL_SCRIPT, 60_000), (policy.script_pubkey(), 39_000)])
    sign_and_verify(mr_client, navigator, firmware, test_name, wallet, None, psbt, [(0, 0, 0)])
    assert mr_client.mr_shrincs_state(keys.path(SHRINCS, 1)) == NOT_ENABLED
    assert mr_client.mr_shrincs_state(path) == enabled(2)


def test_sign_psbt_stateful_until_no_leaf_is_left(navigator: Navigator, firmware: Firmware,
                                                  mr_client: RaggerClient, test_name: str, keys: ref.DeviceKeys,
                                                  speculos_globals: SpeculosGlobals):
    # One input more than the key has leaves: each input takes a leaf, each stateful signature is
    # a little larger than the one before, and the last input gets a stateless signature.
    path = enable_stateful(mr_client, navigator, firmware, test_name, keys)
    wallet = standard_wallet(keys, speculos_globals.master_key_fingerprint, "shrincs_only")
    policy = mr.MrPolicy(wallet.descriptor_template, wallet.keys_info)

    n_inputs = mr.SHRINCS_SF_CAPACITY + 1
    psbt = ref.make_psbt(policy, [10_000] * n_inputs,
                         [(EXTERNAL_SCRIPT, 100_000), (policy.script_pubkey(), 70_000)])
    sign_and_verify(mr_client, navigator, firmware, test_name, wallet, None, psbt,
                    [(i, 0, 0) for i in range(n_inputs)],
                    shrincs_sizes=STATEFUL_SIZES + [mr.SHRINCS_STATELESS_SIGNATURE_SIZE])

    state = mr_client.mr_shrincs_state(path)
    assert state == enabled(mr.SHRINCS_SF_CAPACITY)
    assert not state.signs_stateful and state.next_signature_size() == mr.SHRINCS_STATELESS_SIGNATURE_SIZE

    # and stateless from then on
    psbt = ref.make_psbt(policy, [100_000], [(EXTERNAL_SCRIPT, 60_000), (policy.script_pubkey(), 39_000)])
    sign_and_verify(mr_client, navigator, firmware, test_name, wallet, None, psbt, [(0, 0, 0)])
    assert mr_client.mr_shrincs_state(path) == enabled(mr.SHRINCS_SF_CAPACITY)


def test_sign_message_bip322_is_stateless(navigator: Navigator, firmware: Firmware, mr_client: RaggerClient,
                                          test_name: str, keys: ref.DeviceKeys,
                                          speculos_globals: SpeculosGlobals):
    # The signature of a message does not take a leaf, even when the key signs stateful
    path = enable_stateful(mr_client, navigator, firmware, test_name, keys)
    wallet = standard_wallet(keys, speculos_globals.master_key_fingerprint, "shrincs_only")
    policy = mr.MrPolicy(wallet.descriptor_template, wallet.keys_info)

    psbt = ref.make_bip322_psbt(policy, b"Hello P2MR")
    result = mr_client.sign_psbt(psbt, wallet, None, navigator,
                                 instructions=bip322_instruction_approve(firmware, save_screenshot=False),
                                 testname=test_name)
    assert ref.signed_keys(policy, psbt, result) == [(0, 0, 0)]
    assert mr_client.mr_shrincs_state(path) == enabled(0)
