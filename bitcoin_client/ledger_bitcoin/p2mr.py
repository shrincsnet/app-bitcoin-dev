"""Pay-to-Merkle-Root (P2MR, witness version 2) wallet policies.

EXPERIMENTAL: prototype for test networks only. It follows the consensus rules of the prototype
node of https://github.com/shrincsnet/bitcoin-dev (doc/p2mr-pqc.md), which may change.

A P2MR output is `OP_2 <merkle root>`: the root of a tree of scripts, with no key path. The
descriptor template of a wallet policy is `mr(TREE)`, where TREE is a leaf or `{TREE,TREE}`, a
leaf is

    pk_mr(KEY)                     <KEY> OP_CHECKSIG
    multi_mr(k,KEY_1,...,KEY_n)    <KEY_1> OP_CHECKSIG <KEY_2> OP_CHECKSIGADD ... <k> OP_NUMEQUAL

and KEY is one of

    shrincs(@S)         PQC leaf version (0xc2): 0x01 || S
    hybrid(@S,@P)       PQC leaf version (0xc2): 0x03 || S || P
    hybrid(@S,@P,@X)    PQC leaf version (0xc2): 0x07 || S || P || X
    p521(@P)            ECC leaf version (0xc4): P
    p521(@P,@X)         ECC leaf version (0xc4): P || X

where S is a SHRINCS public key (48 bytes), P an x-only P-521 one (66 bytes) and X an x-only
secp256k1 one (32 bytes). Each key information of the wallet policy is an optional key origin
followed by one such public key in hex, for instance `[f5acc2fd/360'/1'/0'/0']8f2a...`. There are
no derivations: a wallet policy has exactly one address.
"""

import hashlib
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple, Union

from . import segwit_addr
from .common import Chain

SCHEME_SHRINCS = 0x01
SCHEME_P521 = 0x02
SCHEME_SECP256K1 = 0x04

LEAF_VERSION_PQC = 0xc2
LEAF_VERSION_ECC = 0xc4

SHRINCS_PUBKEY_SIZE = 48
P521_PUBKEY_SIZE = 66
SECP256K1_PUBKEY_SIZE = 32

P521_SIGNATURE_SIZE = 132
SECP256K1_SIGNATURE_SIZE = 64
SHRINCS_STATELESS_SIGNATURE_SIZE = 5777

# The stateful tree of the SHRINCS keys of the device: unbalanced, of depth 16. It has 17 leaves,
# each good for one stateful signature.
SHRINCS_SF_DEPTH = 16
SHRINCS_SF_CAPACITY = SHRINCS_SF_DEPTH + 1

# The states of the stateful signatures of a SHRINCS key of the device (MR_SHRINCS_STATE)
SHRINCS_STATE_DISABLED = 0  # the key signs stateless
SHRINCS_STATE_ENABLED = 1   # the key signs stateful while it has leaves left
SHRINCS_STATE_DAMAGED = 2   # the record of the key is damaged: the key signs stateless

# The lengths of the public keys of each scheme
PUBKEY_SIZES = {
    SCHEME_SHRINCS: SHRINCS_PUBKEY_SIZE,
    SCHEME_P521: P521_PUBKEY_SIZE,
    SCHEME_SECP256K1: SECP256K1_PUBKEY_SIZE,
}

# BIP-44 purpose of the standard derivation paths: m/360'/coin_type'/account'/i', where i is 0
# for the SHRINCS key, 1 for the P-521 key, 2 for the secp256k1 key
BIP44_PURPOSE = 360
KEY_PATH_INDEXES = {SCHEME_SHRINCS: 0, SCHEME_P521: 1, SCHEME_SECP256K1: 2}

OP_PUSHDATA1 = 0x4c


@dataclass(frozen=True)
class ShrincsState:
    """The state of the stateful signatures of a SHRINCS key of the device."""
    status: int    # SHRINCS_STATE_DISABLED, SHRINCS_STATE_ENABLED or SHRINCS_STATE_DAMAGED
    counter: int   # the stateful signatures that the key has made
    capacity: int  # the stateful signatures that the key can make in all

    @property
    def signs_stateful(self) -> bool:
        """True if the next signature of a transaction by the key is a stateful one."""
        return self.status == SHRINCS_STATE_ENABLED and self.counter < self.capacity

    def next_signature_size(self) -> int:
        """The size of the next SHRINCS signature of a transaction by the key."""
        if self.signs_stateful:
            return shrincs_stateful_signature_size(self.counter)
        return SHRINCS_STATELESS_SIGNATURE_SIZE


def shrincs_stateful_signature_size(counter: int) -> int:
    """The size of the stateful signature that a SHRINCS key of the device makes when it has made
    `counter` of them before: 548 bytes for the first one, 16 more for each of the next ones up to
    789 bytes."""
    if not 0 <= counter < SHRINCS_SF_CAPACITY:
        raise ValueError("The key has no leaf for this counter")
    # The leaves hang from a spine, one at each depth, and two at the last one
    depth = min(counter + 1, SHRINCS_SF_DEPTH)
    # the height of the leaf, the randomizer, the index of the leaf, the grinding counter, the 32
    # chains of the one-time signature, and the authentication path
    return 1 + 16 + (depth + 7) // 8 + 2 + 32 * 16 + 16 * depth
OP_1 = 0x51
OP_2 = 0x52
OP_NUMEQUAL = 0x9c
OP_CHECKSIG = 0xac
OP_CHECKSIGADD = 0xba

# The proprietary input fields of the PSBT: the key is 0xFC, the identifier "p2mr" with its
# length, a subtype and the key data.
# - PSBT_P2MR_LEAF_SCRIPT: the key data is the control block of a leaf; the value is its script.
# - PSBT_P2MR_SIG: the key data is the public key as the script pushes it, then the leaf hash;
#   the value is the signature as it goes in the witness.
PSBT_IN_PROPRIETARY = 0xfc
PSBT_P2MR_PREFIX = b"p2mr"
PSBT_P2MR_LEAF_SCRIPT_SUBTYPE = 0x00
PSBT_P2MR_SIG_SUBTYPE = 0x01


def _psbt_key(subtype: int, key_data: bytes) -> bytes:
    return bytes([PSBT_IN_PROPRIETARY, len(PSBT_P2MR_PREFIX)]) + PSBT_P2MR_PREFIX + bytes([subtype]) + key_data


def psbt_leaf_script_key(control_block: bytes) -> bytes:
    """The key of the PSBT input field with the script of the leaf with this control block."""
    return _psbt_key(PSBT_P2MR_LEAF_SCRIPT_SUBTYPE, control_block)


def psbt_sig_key(script_key: bytes, leaf_hash: bytes) -> bytes:
    """The key of the PSBT input field with the signature of a key of a leaf."""
    return _psbt_key(PSBT_P2MR_SIG_SUBTYPE, script_key + leaf_hash)


def tagged_hash(tag: str, data: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(tag_hash + tag_hash + data).digest()


def _compact_size(n: int) -> bytes:
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + n.to_bytes(2, "little")
    return b"\xfe" + n.to_bytes(4, "little")


def _push(data: bytes) -> bytes:
    if len(data) < OP_PUSHDATA1:
        return bytes([len(data)]) + data
    if len(data) <= 0xff:
        return bytes([OP_PUSHDATA1, len(data)]) + data
    raise ValueError("Push too long")


def leaf_hash(script: bytes, leaf_version: int) -> bytes:
    """The hash of a leaf: the TapLeaf hash of BIP 341, which commits to the leaf version."""
    return tagged_hash("TapLeaf", bytes([leaf_version]) + _compact_size(len(script)) + script)


def branch_hash(a: bytes, b: bytes) -> bytes:
    """The hash of a branch: the TapBranch hash of BIP 341."""
    return tagged_hash("TapBranch", min(a, b) + max(a, b))


def parse_key_info(key_info: str) -> Tuple[Optional[Tuple[bytes, List[int]]], bytes]:
    """Parses the key information of a P2MR key: returns the key origin, if any (the fingerprint
    and the derivation steps), and the public key."""
    origin = None
    if key_info.startswith("["):
        end = key_info.index("]")
        fingerprint, *steps = key_info[1:end].split("/")
        path = []
        for step in steps:
            hardened = step.endswith("'")
            path.append(int(step.rstrip("'")) | (0x80000000 if hardened else 0))
        origin = (bytes.fromhex(fingerprint), path)
        key_info = key_info[end + 1:]
    pubkey = bytes.fromhex(key_info)
    if len(pubkey) not in PUBKEY_SIZES.values():
        raise ValueError("Not a P2MR public key: it must be 32, 48 or 66 bytes long")
    return origin, pubkey


def make_key_info(fingerprint: bytes, path: str, pubkey: bytes) -> str:
    """The key information of a public key that the device with the given master key fingerprint
    derives at a path such as "m/360'/1'/0'/0'"."""
    if path.startswith("m/"):
        path = path[2:]
    return f"[{fingerprint.hex()}/{path}]{pubkey.hex()}"


@dataclass(frozen=True)
class MrKey:
    """A key of a leaf: `schemes` is the bitmask of its signature schemes, and `key_indexes` has
    the index in the keys information of the public key of each of its schemes, strongest first
    (SHRINCS, P-521, secp256k1)."""
    schemes: int
    key_indexes: Tuple[int, ...]

    @property
    def is_pqc(self) -> bool:
        return bool(self.schemes & SCHEME_SHRINCS)

    @property
    def key_version(self) -> int:
        """The key_version of the signature message."""
        if self.is_pqc:
            return self.schemes
        return SCHEME_P521 | SCHEME_SECP256K1 if self.schemes & SCHEME_SECP256K1 else 0

    def scheme_list(self) -> List[int]:
        return [s for s in (SCHEME_SHRINCS, SCHEME_P521, SCHEME_SECP256K1) if self.schemes & s]

    def script_key(self, pubkeys: Sequence[bytes]) -> bytes:
        """The public key as the leaf script pushes it."""
        parts = []
        for scheme, key_index in zip(self.scheme_list(), self.key_indexes):
            pubkey = pubkeys[key_index]
            if len(pubkey) != PUBKEY_SIZES[scheme]:
                raise ValueError(f"The key @{key_index} is not of the right kind")
            parts.append(pubkey)
        return (bytes([self.schemes]) if self.is_pqc else b"") + b"".join(parts)


@dataclass(frozen=True)
class MrLeaf:
    """A leaf: pk_mr(KEY) if `threshold` is None, multi_mr(threshold,KEY,...) otherwise."""
    threshold: Optional[int]
    keys: Tuple[MrKey, ...]

    @property
    def leaf_version(self) -> int:
        return LEAF_VERSION_PQC if self.keys[0].is_pqc else LEAF_VERSION_ECC

    def script(self, pubkeys: Sequence[bytes]) -> bytes:
        script = b""
        for i, key in enumerate(self.keys):
            script += _push(key.script_key(pubkeys)) + bytes([OP_CHECKSIG if i == 0 else OP_CHECKSIGADD])
        if self.threshold is not None:
            script += bytes([OP_1 - 1 + self.threshold, OP_NUMEQUAL])
        return script


MrTree = Union[MrLeaf, Tuple["MrTree", "MrTree"]]


class _Parser:
    def __init__(self, text: str) -> None:
        self.text = text
        self.pos = 0

    def peek(self) -> str:
        return self.text[self.pos:self.pos + 1]

    def expect(self, s: str) -> None:
        if not self.text.startswith(s, self.pos):
            raise ValueError(f"Expected '{s}' at position {self.pos} of '{self.text}'")
        self.pos += len(s)

    def accept(self, s: str) -> bool:
        if self.text.startswith(s, self.pos):
            self.pos += len(s)
            return True
        return False

    def number(self) -> int:
        start = self.pos
        while self.peek().isdigit():
            self.pos += 1
        if start == self.pos:
            raise ValueError(f"Expected a number at position {self.pos} of '{self.text}'")
        return int(self.text[start:self.pos])

    def key_index(self) -> int:
        self.expect("@")
        return self.number()

    def key(self) -> MrKey:
        if self.accept("shrincs("):
            key = MrKey(SCHEME_SHRINCS, (self.key_index(),))
        elif self.accept("hybrid("):
            indexes = [self.key_index()]
            self.expect(",")
            indexes.append(self.key_index())
            schemes = SCHEME_SHRINCS | SCHEME_P521
            if self.accept(","):
                indexes.append(self.key_index())
                schemes |= SCHEME_SECP256K1
            key = MrKey(schemes, tuple(indexes))
        elif self.accept("p521("):
            indexes = [self.key_index()]
            schemes = SCHEME_P521
            if self.accept(","):
                indexes.append(self.key_index())
                schemes |= SCHEME_SECP256K1
            key = MrKey(schemes, tuple(indexes))
        else:
            raise ValueError(f"Expected a key at position {self.pos} of '{self.text}'")
        self.expect(")")
        return key

    def leaf(self) -> MrLeaf:
        if self.accept("pk_mr("):
            leaf = MrLeaf(None, (self.key(),))
        elif self.accept("multi_mr("):
            threshold = self.number()
            keys = []
            while self.accept(","):
                keys.append(self.key())
            if not 1 <= threshold <= len(keys) <= 16:
                raise ValueError("Invalid threshold or number of keys in multi_mr")
            leaf = MrLeaf(threshold, tuple(keys))
        else:
            raise ValueError(f"Expected a leaf at position {self.pos} of '{self.text}'")
        self.expect(")")
        if len(set(key.is_pqc for key in leaf.keys)) != 1:
            raise ValueError("Keys of the PQC and ECC leaf versions mixed in a leaf")
        return leaf

    def tree(self) -> MrTree:
        if self.accept("{"):
            left = self.tree()
            self.expect(",")
            right = self.tree()
            self.expect("}")
            return (left, right)
        return self.leaf()


def parse_descriptor_template(descriptor_template: str) -> MrTree:
    """Parses a mr() descriptor template into its tree of leaves."""
    parser = _Parser(descriptor_template)
    parser.expect("mr(")
    tree = parser.tree()
    parser.expect(")")
    if parser.pos != len(descriptor_template):
        raise ValueError("Unexpected characters after the descriptor template")
    if isinstance(tree, MrLeaf):
        raise ValueError("A single-leaf mr() tree is spendable by anyone: use two leaves or more")
    return tree


def is_mr_descriptor_template(descriptor_template: str) -> bool:
    return descriptor_template.startswith("mr(")


@dataclass(frozen=True)
class MrLeafInfo:
    """A leaf of a policy, with all that spending through it takes."""
    leaf: MrLeaf
    script: bytes
    leaf_version: int
    leaf_hash: bytes
    control_block: bytes
    # the public keys of the leaf as the script pushes them, in the order of the script
    script_keys: Tuple[bytes, ...]


@dataclass(frozen=True)
class MrSignature:
    """A signature for a key of a leaf of a Pay-to-Merkle-Root input, returned by sign_psbt.

    `pubkey` is the public key as the leaf script pushes it, and `signature` is the signature as it
    goes in the witness: the signatures of the schemes of the key, weakest first, then the hash
    type if there is one."""
    pubkey: bytes
    leaf_hash: bytes
    signature: bytes


class MrPolicy:
    """The scripts of a mr() wallet policy."""

    def __init__(self, descriptor_template: str, keys_info: Sequence[str]) -> None:
        self.descriptor_template = descriptor_template
        self.tree = parse_descriptor_template(descriptor_template)
        self.pubkeys = [parse_key_info(key_info)[1] for key_info in keys_info]

        # each leaf with its Merkle branch: the hashes of its siblings, from the leaf to the root
        found: List[Tuple[MrLeaf, List[bytes]]] = []
        self._root = self._visit(self.tree, found)
        self._leaves = []
        for leaf, branch in found:
            script = leaf.script(self.pubkeys)
            self._leaves.append(MrLeafInfo(
                leaf=leaf,
                script=script,
                leaf_version=leaf.leaf_version,
                leaf_hash=leaf_hash(script, leaf.leaf_version),
                control_block=bytes([leaf.leaf_version | 1]) + b"".join(branch),
                script_keys=tuple(key.script_key(self.pubkeys) for key in leaf.keys),
            ))

    def _visit(self, tree: MrTree, found: List[Tuple[MrLeaf, List[bytes]]]) -> bytes:
        """The hash of a subtree; adds its leaves to `found`, in the order of the template."""
        if isinstance(tree, MrLeaf):
            found.append((tree, []))
            return leaf_hash(tree.script(self.pubkeys), tree.leaf_version)
        first = len(found)
        left = self._visit(tree[0], found)
        middle = len(found)
        right = self._visit(tree[1], found)
        # The siblings nearer to the leaves were added by the visits of the subtrees
        for _, branch in found[first:middle]:
            branch.append(right)
        for _, branch in found[middle:]:
            branch.append(left)
        return branch_hash(left, right)

    def leaves(self) -> List[MrLeafInfo]:
        """The leaves, in the order of the descriptor template."""
        return list(self._leaves)

    def merkle_root(self) -> bytes:
        return self._root

    def script_pubkey(self) -> bytes:
        return bytes([OP_2, 32]) + self._root

    def address(self, chain: Chain = Chain.TEST) -> str:
        hrp = {Chain.MAIN: "bc", Chain.REGTEST: "bcrt"}.get(chain, "tb")
        return segwit_addr.encode(hrp, 2, self._root)

    def add_leaf_scripts(self, psbt_input, leaf_indexes: Optional[Sequence[int]] = None) -> None:
        """Adds the leaf scripts to an input of a PSBT: all of them, or only those with the given
        indexes. The device signs for the leaves that the input has (or for all the leaves, if it
        has none)."""
        for i, info in enumerate(self._leaves):
            if leaf_indexes is None or i in leaf_indexes:
                psbt_input.unknown[psbt_leaf_script_key(info.control_block)] = info.script

    def witness(self, signatures: Sequence[MrSignature], leaf_index: Optional[int] = None) -> List[bytes]:
        """The witness stack of a spend with some of the given signatures: through the leaf with
        the given index, or through the first leaf that the signatures satisfy."""
        by_key: Dict[Tuple[bytes, bytes], bytes] = {(s.pubkey, s.leaf_hash): s.signature for s in signatures}
        for i, info in enumerate(self._leaves):
            if leaf_index is not None and i != leaf_index:
                continue
            needed = info.leaf.threshold if info.leaf.threshold is not None else 1
            stack = []
            # the signature for the first key of the script is the last one of the stack
            for script_key in reversed(info.script_keys):
                signature = by_key.get((script_key, info.leaf_hash), b"")
                if signature and needed > 0:
                    needed -= 1
                else:
                    signature = b""
                stack.append(signature)
            if needed == 0:
                return stack + [info.script, info.control_block]
        raise ValueError("Not enough signatures to spend through a leaf")
