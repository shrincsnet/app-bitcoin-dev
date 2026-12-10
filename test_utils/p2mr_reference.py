"""Support for the tests of the Pay-to-Merkle-Root (P2MR) prototype.

The expected keys and the verification of the signatures come from the reference implementation:
the functional test framework of the prototype node (https://github.com/shrincsnet/bitcoin-dev,
branch 26-12-08-p2mr-shrincs-p521). Set P2MR_REFERENCE_DIR to the root of a checkout of it; the
tests that need it are skipped if it is not found.
"""

import hashlib
import hmac
import os
import sys
from collections import namedtuple
from io import BytesIO
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

from bip32 import BIP32

# The same package that the tests use (the installed one), so that its classes are the same
from ledger_bitcoin import p2mr as mr
from ledger_bitcoin.psbt import PSBT, PartiallySignedInput, PartiallySignedOutput
from ledger_bitcoin.tx import COutPoint, CTransaction, CTxIn, CTxOut, CTxWitness

_REPO_ROOT = Path(__file__).resolve().parent.parent


def _find_reference() -> Optional[Path]:
    candidates = [
        os.getenv("P2MR_REFERENCE_DIR"),
        "/reference",
        _REPO_ROOT.parent / "bitcoin-shrincs" / "bitcoin-dev",
    ]
    for candidate in candidates:
        if candidate and (Path(candidate) / "test" / "functional" / "test_framework" / "p2mr.py").is_file():
            return Path(candidate)
    return None


REFERENCE_DIR = _find_reference()
HAS_REFERENCE = REFERENCE_DIR is not None

if HAS_REFERENCE:
    sys.path.insert(0, str(REFERENCE_DIR / "test" / "functional"))
    from test_framework import p2mr as ref_p2mr  # noqa: E402
    from test_framework import key as ref_key  # noqa: E402
    from test_framework import messages as ref_messages  # noqa: E402
    from test_framework.crypto import p521 as ref_p521  # noqa: E402
    from test_framework.crypto import shrincs as ref_shrincs  # noqa: E402

# The structure of the stateful tree of the SHRINCS keys of the device: unbalanced, of depth 16
SHRINCS_SF_STRUCTURE = bytes([0, 16])
SHRINCS_STATELESS_SIG_SIZE = 5777

_RefLeaf = namedtuple("_RefLeaf", "script,version")


class DeviceKeys:
    """The keys that a device with the given seed derives for Pay-to-Merkle-Root policies, as
    the reference implementation computes them."""

    def __init__(self, seed: bytes, network: str = "test") -> None:
        self.bip32 = BIP32.from_seed(seed, network)
        self._shrincs_cache = {}

    @staticmethod
    def path(scheme: int, account: int = 0, coin_type: int = 1) -> str:
        return f"m/{mr.BIP44_PURPOSE}'/{coin_type}'/{account}'/{mr.KEY_PATH_INDEXES[scheme]}'"

    def privkey(self, path: str) -> bytes:
        return self.bip32.get_privkey_from_path(path)

    def shrincs_seed(self, path: str) -> bytes:
        return hmac.new(b"bdk SHRINCS seed", self.privkey(path), hashlib.sha512).digest()[:48]

    def shrincs_pubkey(self, path: str) -> bytes:
        if path not in self._shrincs_cache:
            result = ref_shrincs.shrincs_keygen(self.shrincs_seed(path), SHRINCS_SF_STRUCTURE)
            assert isinstance(result, tuple)
            self._shrincs_cache[path] = result[1]
        return self._shrincs_cache[path]

    def p521_seckey(self, path: str) -> bytes:
        seed = self.privkey(path)
        wide = ref_p521.tagged_hash("P521Schnorr/keygen", b"\x00" + seed) + \
            ref_p521.tagged_hash("P521Schnorr/keygen", b"\x01" + seed)
        return (int.from_bytes(wide, "big") % ref_p521.ORDER).to_bytes(ref_p521.ELEMENT_SIZE, "big")

    def p521_pubkey(self, path: str) -> bytes:
        return ref_p521.compute_xonly_pubkey(self.p521_seckey(path))[0]

    def secp256k1_pubkey(self, path: str) -> bytes:
        return ref_key.compute_xonly_pubkey(self.privkey(path))[0]

    def pubkey(self, scheme: int, path: str) -> bytes:
        return {
            mr.SCHEME_SHRINCS: self.shrincs_pubkey,
            mr.SCHEME_P521: self.p521_pubkey,
            mr.SCHEME_SECP256K1: self.secp256k1_pubkey,
        }[scheme](path)

    def key_info(self, fingerprint: bytes, scheme: int, account: int = 0) -> str:
        path = self.path(scheme, account)
        return mr.make_key_info(fingerprint, path, self.pubkey(scheme, path))


def make_psbt(policy: mr.MrPolicy,
              input_amounts: Sequence[int],
              outputs: Sequence[Tuple[bytes, int]],
              *,
              leaf_indexes: Optional[Sequence[int]] = None,
              add_leaf_scripts: bool = True,
              sighash: Optional[int] = None) -> PSBT:
    """A PSBT that spends outputs of the policy with the given amounts (from made-up transactions)
    to the given (scriptPubKey, amount) outputs."""
    tx = CTransaction()
    tx.nVersion = 2
    tx.wit = CTxWitness()
    for i, _ in enumerate(input_amounts):
        txid = int.from_bytes(hashlib.sha256(b"p2mr test prevout %d" % i).digest(), "little")
        tx.vin.append(CTxIn(COutPoint(txid, i), b"", 0xfffffffd))
    for script, amount in outputs:
        tx.vout.append(CTxOut(amount, script))

    psbt = PSBT()
    psbt.version = 0
    psbt.tx = tx
    psbt.inputs = [PartiallySignedInput(0) for _ in input_amounts]
    psbt.outputs = [PartiallySignedOutput(0) for _ in outputs]
    for psbt_input, amount in zip(psbt.inputs, input_amounts):
        psbt_input.witness_utxo = CTxOut(amount, policy.script_pubkey())
        if sighash is not None:
            psbt_input.sighash = sighash
        if add_leaf_scripts:
            policy.add_leaf_scripts(psbt_input, leaf_indexes)
    return psbt


def make_bip322_psbt(policy: mr.MrPolicy, message: bytes, *,
                     leaf_indexes: Optional[Sequence[int]] = None) -> PSBT:
    """The PSBT of the BIP-322 to_sign transaction for the address of the policy and the message."""
    from test_utils.bip0322 import build_to_spend_tx

    to_spend = build_to_spend_tx(message, policy.script_pubkey())

    tx = CTransaction()
    tx.nVersion = 0
    tx.nLockTime = 0
    tx.vin = [CTxIn(COutPoint(to_spend.sha256, 0), b"", 0)]
    tx.vout = [CTxOut(0, b"\x6a")]
    tx.wit = CTxWitness()

    psbt = PSBT()
    psbt.version = 0
    psbt.tx = tx
    psbt_input = PartiallySignedInput(0)
    psbt_input.witness_utxo = to_spend.vout[0]
    policy.add_leaf_scripts(psbt_input, leaf_indexes)
    psbt.inputs = [psbt_input]
    psbt.outputs = [PartiallySignedOutput(0)]
    psbt.generic_signed_message = message
    return psbt


def verify_signature(policy: mr.MrPolicy,
                     psbt: PSBT,
                     input_index: int,
                     signature: mr.MrSignature,
                     expected_hash_type: Optional[int] = None,
                     expected_shrincs_size: int = SHRINCS_STATELESS_SIG_SIZE) -> Tuple[int, int]:
    """Verifies a signature that the device returned for an input, with the verifiers of the
    reference implementation. Returns the index of the leaf and of the key in the leaf.

    The SHRINCS signature of a key of a PQC leaf must have the expected size: that of a stateless
    signature, unless the test expects a stateful one.

    Each scheme of the key must have signed the signature message of the reference implementation
    followed by the signatures of the weaker schemes."""
    for leaf_index, info in enumerate(policy.leaves()):
        if info.leaf_hash == signature.leaf_hash and signature.pubkey in info.script_keys:
            break
    else:
        raise AssertionError("Signature for a key that is not in the policy")
    key_index = info.script_keys.index(signature.pubkey)
    key = info.leaf.keys[key_index]

    pubkeys = dict(zip(key.scheme_list(), (policy.pubkeys[i] for i in key.key_indexes)))
    has_secp = mr.SCHEME_SECP256K1 in pubkeys
    has_p521 = mr.SCHEME_P521 in pubkeys

    sig = signature.signature
    ecc_len = (mr.SECP256K1_SIGNATURE_SIZE if has_secp else 0) + (mr.P521_SIGNATURE_SIZE if has_p521 else 0)
    if key.is_pqc:
        # the hash type is always there, and it is not 0
        assert len(sig) == ecc_len + expected_shrincs_size + 1, f"Unexpected length: {len(sig)}"
        hash_type = sig[-1]
        assert hash_type != 0
        body = sig[:-1]
    else:
        # the hash type is there only if it is not SIGHASH_DEFAULT
        assert len(sig) in (ecc_len, ecc_len + 1), f"Unexpected length: {len(sig)}"
        hash_type = sig[ecc_len] if len(sig) == ecc_len + 1 else 0
        assert len(sig) == ecc_len or hash_type != 0
        body = sig[:ecc_len]
    if expected_hash_type is not None:
        assert hash_type == expected_hash_type

    tx = ref_messages.CTransaction()
    tx.deserialize(BytesIO(psbt.tx.serialize_without_witness()))
    spent_utxos = [
        ref_messages.CTxOut(psbt_input.witness_utxo.nValue, psbt_input.witness_utxo.scriptPubKey)
        for psbt_input in psbt.inputs
    ]
    msg = ref_p2mr.p2mr_sighash(tx, spent_utxos, hash_type, input_index,
                                _RefLeaf(info.script, info.leaf_version), key_version=key.key_version)

    pos = 0
    if has_secp:
        secp_sig = body[pos:pos + mr.SECP256K1_SIGNATURE_SIZE]
        assert ref_key.verify_schnorr(pubkeys[mr.SCHEME_SECP256K1], secp_sig, msg), "Invalid secp256k1 signature"
        msg += secp_sig
        pos += mr.SECP256K1_SIGNATURE_SIZE
    if has_p521:
        p521_sig = body[pos:pos + mr.P521_SIGNATURE_SIZE]
        assert ref_p521.verify_schnorr(pubkeys[mr.SCHEME_P521], p521_sig, msg), "Invalid P-521 signature"
        msg += p521_sig
        pos += mr.P521_SIGNATURE_SIZE
    if key.is_pqc:
        assert ref_shrincs.shrincs_verify(msg, body[pos:], b"", pubkeys[mr.SCHEME_SHRINCS]), \
            "Invalid SHRINCS signature"
    else:
        assert pos == len(body)

    return leaf_index, key_index


def signed_keys(policy: mr.MrPolicy, psbt: PSBT, results: List[Tuple[int, mr.MrSignature]],
                expected_hash_type: Optional[int] = None,
                expected_shrincs_sizes: Optional[Sequence[int]] = None) -> List[Tuple[int, int, int]]:
    """Verifies all the signatures that sign_psbt returned; returns the sorted list of the
    (input index, leaf index, key index in the leaf) that were signed for.

    `expected_shrincs_sizes` has the size of the SHRINCS signature of each signature for a PQC
    leaf, in the order that the device returned them; without it, all must be stateless."""
    shrincs_sizes = None if expected_shrincs_sizes is None else list(expected_shrincs_sizes)
    signed = []
    for input_index, signature in results:
        assert isinstance(signature, mr.MrSignature)
        shrincs_size = SHRINCS_STATELESS_SIG_SIZE
        # the keys of the PQC leaves are pushed with a byte for their type before the public keys
        if shrincs_sizes is not None and len(signature.pubkey) in (49, 115, 147):
            shrincs_size = shrincs_sizes.pop(0)
        signed.append((input_index, *verify_signature(policy, psbt, input_index, signature, expected_hash_type,
                                                      shrincs_size)))
    assert len(set(signed)) == len(signed), "Repeated signatures"
    assert not shrincs_sizes, "Fewer signatures for PQC leaves than expected"
    return sorted(signed)
