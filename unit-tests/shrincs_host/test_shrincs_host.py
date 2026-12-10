#!/usr/bin/env python3
"""
Compares src/shrincs (C) byte for byte with the reference implementation of SHRINCS (Python).

Run `make test` (or `make quick`) in this directory: it builds build/shrincs_host and
build/shrincs_internals with the system C compiler, then runs this script.

The reference implementation is shrincs.py of the SHRINCS BIP, as vendored in the functional
test framework of the Bitcoin node that implements it. It is looked for in a checkout of the
node at bitcoin-shrincs/bitcoin-dev next to this repository; set SHRINCS_REFERENCE_PATH to the
`test/functional` directory of another checkout to use that one (or P2MR_REFERENCE_DIR to its
root). The script only ever reads from there.

Exit status: 0 if every check passed, 1 otherwise.
"""

import argparse
import concurrent.futures
import hashlib
import hmac
import json
import os
import subprocess
import sys
import time


def find_reference() -> str:
    """The `test/functional` directory of a checkout of the reference node: the one of
    SHRINCS_REFERENCE_PATH, or of the checkout at P2MR_REFERENCE_DIR, or of a checkout at
    bitcoin-shrincs/bitcoin-dev next to this repository."""
    here = os.path.dirname(os.path.abspath(__file__))
    candidates = [os.environ.get("SHRINCS_REFERENCE_PATH")]
    if os.environ.get("P2MR_REFERENCE_DIR"):
        candidates.append(os.path.join(os.environ["P2MR_REFERENCE_DIR"], "test", "functional"))
    candidates.append(os.path.join(here, "..", "..", "..", "bitcoin-shrincs", "bitcoin-dev", "test", "functional"))
    for candidate in candidates:
        if candidate and os.path.isfile(os.path.join(candidate, "test_framework", "crypto", "shrincs.py")):
            return os.path.abspath(candidate)
    sys.exit("The reference implementation of SHRINCS was not found: set SHRINCS_REFERENCE_PATH to the "
             "test/functional directory of a checkout of the reference node")


REFERENCE_PATH = find_reference()
sys.path.insert(0, REFERENCE_PATH)
from test_framework.crypto import shrincs  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
HOST = os.path.join(HERE, "build", "shrincs_host")
INTERNALS = os.path.join(HERE, "build", "shrincs_internals")
VECTORS = os.path.join(REFERENCE_PATH, "..", "..", "src", "test", "data", "shrincs_vectors.json")

UNBALANCED = shrincs.FXMSS_SHAPE_UNBALANCED
BALANCED = shrincs.FXMSS_SHAPE_BALANCED

# Return values of the C module (shrincs.h).
ERR_INVALID_STRUCTURE = -1
ERR_UNSUPPORTED_DEPTH = -2
ERR_INVALID_ARGUMENT = -3
ERR_KEY_MISMATCH = -4
ERR_NO_LEAF = -5
BALANCED_DEPTH_SUPPORTED = 16

SL_SIG_SIZE = shrincs.SHRINCS_SL_SIGNATURE_SIZE
assert SL_SIG_SIZE == 5777
# SHRINCS_SF_SIGNATURE_SIZE_MIN and _MAX of shrincs.h.
assert (shrincs.SHRINCS_SF_SIGNATURE_SIZE_MIN, shrincs.SHRINCS_SF_SIGNATURE_SIZE_MAX) == (548, 4619)

# A stateful signature starts with the indicator byte and R; the index of the leaf follows.
SF_HEAD_SIZE = 17
# Nodes of an authentication path that the C module keeps while it checks the root
# (SHR_FXMSS_PATH_NODES of shrincs.c): it computes the nodes beyond them twice.
SF_PATH_NODES_KEPT = 16

# SHA-256 compressions the C module needs, derived from the structure of the scheme. Every F,
# H and PRF is one compression after the shared midstate.
WOTS_TW_PK_COST = 35 * 16 + 10  # 35 chains of a PRF and 15 F, then T_sl over 22 + 560 bytes
WOTS_C_PK_COST = 32 * 16 + 9  # 32 chains, then T_sf over 22 + 512 bytes
XMSS_ROOT_COST = 512 * WOTS_TW_PK_COST + 511


def det_bytes(label: str, n: int) -> bytes:
    """Deterministic test data."""
    return hashlib.shake_256(label.encode()).digest(n)


def fxmss_leaf_count(shape: int, depth: int) -> int:
    if shape == BALANCED:
        return 2**depth
    return 1 if depth == 0 else depth + 1


def keygen_cost(shape: int, depth: int) -> int:
    leaves = fxmss_leaf_count(shape, depth)
    return 1 + XMSS_ROOT_COST + leaves * WOTS_C_PK_COST + (leaves - 1)


def sf_leaf(shape: int, depth: int, state_ctr: int):
    """(index, depth) of the leaf that shrincs_sf_leaf_select gives, or None."""
    leaf = shrincs.shrincs_sf_leaf_select(bytes([shape, depth]), state_ctr)
    if leaf is None:
        return None
    return leaf[0], shrincs.FXMSS_HEIGHT - leaf[1]


def sf_index_size(leaf_depth: int) -> int:
    """Bytes of the leaf index in a stateful signature, as shrincs_sign encodes it."""
    return shrincs.ceildiv(min(leaf_depth, shrincs.FXMSS_INDEX_BITS), 8)


def sf_sig_size(shape: int, depth: int, state_ctr: int) -> int:
    """The size of the stateful signature that shrincs_sign makes, or 0 if it signs stateless."""
    leaf = sf_leaf(shape, depth, state_ctr)
    if leaf is None:
        return 0
    return SF_HEAD_SIZE + sf_index_size(leaf[1]) + 2 + shrincs.WOTS_C_CHAINS_SIZE + 16 * leaf[1]


def sf_grind_attempts(sig: bytes) -> int:
    """How many counters the grinding of a stateful signature tried: the lowest good one is in
    the signature."""
    offset = SF_HEAD_SIZE + sf_index_size(shrincs.FXMSS_HEIGHT - sig[0])
    return int.from_bytes(sig[offset : offset + 2], "big") + 1


def sign_stateful_cost(msg: bytes, sig: bytes, shape: int, depth: int, path_nodes_emitted=None) -> int:
    """
    The exact number of compressions that stateful signing must take, from the structure of the
    scheme and the grinding counter that the signature reveals. path_nodes_emitted is how many
    nodes of the authentication path were emitted, if signing was aborted while emitting them.
    """
    leaf_depth = shrincs.FXMSS_HEIGHT - sig[0]

    def blocks(n: int) -> int:  # SHA-256 blocks of a message of n bytes
        return (n + 9 + 63) // 64

    # What the message hashes take: the leaf (9 bytes), then 0x00 || 0x00 || sl_root || msg.
    bound = 9 + 2 + 16 + len(msg)
    # HMAC inner and outer, then the two hashes of H_msg_sf.
    hashing = blocks(64 + 16 + bound) + blocks(64 + 32) + blocks(48 + bound) + blocks(64 + 9)
    # The 32 secrets of the WOTS+C signature, and its chains: their lengths add up to a constant.
    wots_c_sig = shrincs.WOTS_C_CHAIN_COUNT + shrincs.WOTS_C_CONSTANT_SUM
    # The signing leaf and its authentication path are the whole tree: every leaf, and every
    # pair of nodes joined, once. That is what the root costs in key generation.
    leaves = fxmss_leaf_count(shape, depth)
    tree = leaves * WOTS_C_PK_COST + (leaves - 1)
    # The nodes of the path that are not kept are leaves, computed again when they are emitted.
    again = max(0, (leaf_depth if path_nodes_emitted is None else path_nodes_emitted) - SF_PATH_NODES_KEPT)
    return 1 + hashing + sf_grind_attempts(sig) + wots_c_sig + tree + again * WOTS_C_PK_COST


def sign_cost(msg: bytes, sig: bytes, pubkey: bytes) -> int:
    """
    The exact number of compressions that signing must take, from the structure of the scheme
    and the lengths of the WOTS-TW chains that the signature reveals.
    """
    pk_seed, sl_root, sf_root = pubkey[0:16], pubkey[16:32], pubkey[32:48]
    contextualized = b"\x00\x00" + sf_root + msg
    fors_digest, tree, leaf = shrincs.slh_dsa_digest_message(sig[1:17], pk_seed, sl_root, contextualized)
    fors_sig = sig[17 : 17 + shrincs.FORS_SIGNATURE_SIZE]
    hypertree_sig = sig[17 + shrincs.FORS_SIGNATURE_SIZE :]
    node = shrincs.fors_pubkey_from_sig(fors_sig, fors_digest, pk_seed, 0, tree, leaf)
    chain_steps = 0
    for layer in range(shrincs.SPHX_LAYER_COUNT):
        chain_steps += sum(shrincs.wots_tw_message_to_indexes(node))
        size = shrincs.SPHX_XMSS_SIGNATURE_SIZE
        node = shrincs.xmss_pubkey_from_sig(leaf, hypertree_sig[layer * size : (layer + 1) * size], node, pk_seed, layer, tree)
        leaf = tree % 512
        tree >>= 9
    assert node == sl_root

    def blocks(n: int) -> int:  # SHA-256 blocks of a message of n bytes
        return (n + 9 + 63) // 64

    # HMAC inner and outer, then the two hashes of H_msg_sl.
    hashing = blocks(64 + 16 + len(contextualized)) + blocks(64 + 32) + blocks(48 + len(contextualized)) + blocks(68)
    # Each FORS tree: the revealed secret and its leaf; the 13 sibling subtrees, of 2^j leaves
    # (a PRF and an F each) and 2^j - 1 inner nodes; the 13 nodes on the path. Then T_k.
    fors = 10 * (2 + sum(3 * 2**j - 1 + 1 for j in range(13))) + blocks(64 + 22 + 160) - 1
    # Each layer: the 35 secrets of the signature; the public key of the signing leaf; the 9
    # sibling subtrees, of 2^j leaves and 2^j - 1 inner nodes; the 9 nodes on the path.
    layer = 35 + WOTS_TW_PK_COST + sum(2**j * WOTS_TW_PK_COST + 2**j - 1 + 1 for j in range(9))
    return 1 + hashing + fors + 5 * layer + chain_steps


# ---------------------------------------------------------------------------------------------
# The reference, run in worker processes because it is slow.
# ---------------------------------------------------------------------------------------------


def ref_keygen(seed: bytes, shape: int, depth: int):
    start = time.time()
    result = shrincs.shrincs_keygen(seed, bytes([shape, depth]))
    if isinstance(result, shrincs.Err):
        return None, None, time.time() - start
    seckey, pubkey = result
    return seckey, pubkey, time.time() - start


def ref_sign(msg: bytes, seckey: bytes):
    start = time.time()
    sig = shrincs.shrincs_sign(msg, b"", seckey, None, None)
    assert not isinstance(sig, shrincs.Err)
    return sig, time.time() - start


def ref_sign_stateful(msg: bytes, seckey: bytes, state_ctr: int):
    start = time.time()
    sig = shrincs.shrincs_sign(msg, b"", seckey, state_ctr, None)
    assert not isinstance(sig, shrincs.Err)
    return sig, time.time() - start


# ---------------------------------------------------------------------------------------------
# The C module.
# ---------------------------------------------------------------------------------------------


def run_host(args):
    out = subprocess.run([HOST] + [str(a) for a in args], capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(f"shrincs_host {args} failed: {out.stderr}")
    kv = dict(line.split("=", 1) for line in out.stdout.splitlines())
    for key in kv:
        if key in ("pubkey", "sig"):
            kv[key] = bytes.fromhex(kv[key])
        elif key == "seconds":
            kv[key] = float(kv[key])
        else:
            kv[key] = int(kv[key])
    return kv


def c_keygen(seed: bytes, shape: int, depth: int, tick: bool = True):
    return run_host(["keygen", seed.hex(), shape, depth, "tick" if tick else "notick"])


def c_sign(seed: bytes, pubkey: bytes, msg: bytes, tick: bool = True, abort=None):
    args = ["sign", seed.hex(), pubkey.hex(), msg.hex() or "-", "tick" if tick else "notick"]
    if abort is not None:
        args += [abort[0], abort[1]]
    return run_host(args)


def c_sign_stateful(seed: bytes, pubkey: bytes, shape: int, depth: int, state_ctr: int, msg: bytes, tick: bool = True, abort=None, null=None):
    """null names an argument that the function gets as NULL: seed, pubkey, msg or emit."""
    args = ["signsf", seed.hex(), pubkey.hex(), msg.hex() or "-", "tick" if tick else "notick", shape, depth, state_ctr]
    if abort is not None or null is not None:
        args += list(abort) if abort is not None else [-1, 0]
    if null is not None:
        args.append(null)
    return run_host(args)


def c_stateful_size(shape: int, depth: int, state_ctr: int) -> int:
    return run_host(["sfsize", shape, depth, state_ctr])["size"]


def run_internals(commands):
    """Runs a batch of commands of shrincs_internals; returns one bytes result per command."""
    out = subprocess.run(
        [INTERNALS], input="\n".join(commands) + "\n", capture_output=True, text=True
    )
    if out.returncode != 0:
        raise RuntimeError(f"shrincs_internals failed: {out.stderr}")
    lines = out.stdout.splitlines()
    assert len(lines) == len(commands), (len(lines), len(commands))
    return [bytes.fromhex(line) for line in lines]


# ---------------------------------------------------------------------------------------------
# Bookkeeping.
# ---------------------------------------------------------------------------------------------


class Report:
    def __init__(self):
        self.sections = []  # (title, passed, failed, [failure descriptions])
        self.notes = []

    def section(self, title):
        self.sections.append([title, 0, 0, []])
        print(f"\n== {title}", flush=True)

    def check(self, ok: bool, what: str, detail: str = ""):
        sec = self.sections[-1]
        if ok:
            sec[1] += 1
        else:
            sec[2] += 1
            sec[3].append(what)
        print(f"  [{'PASS' if ok else 'FAIL'}] {what}" + (f"  {detail}" if detail else ""), flush=True)
        return ok

    def note(self, text):
        self.notes.append(text)
        print(f"  {text}", flush=True)

    def summary(self) -> bool:
        print("\n== Summary")
        all_ok = True
        for title, passed, failed, failures in self.sections:
            all_ok = all_ok and failed == 0
            print(f"  {'PASS' if failed == 0 else 'FAIL'}  {title}: {passed} passed, {failed} failed")
            for what in failures:
                print(f"          failed: {what}")
        for text in self.notes:
            print(f"  note: {text}")
        print("\nALL CHECKS PASSED" if all_ok else "\nSOME CHECKS FAILED")
        return all_ok


def first_diff(a: bytes, b: bytes) -> str:
    if len(a) != len(b):
        return f"lengths {len(a)} != {len(b)}"
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            return f"first difference at byte {i}"
    return "equal"


def sf_sig_region(sig: bytes, offset: int) -> str:
    """Names the part of a stateful signature that a byte offset falls in."""
    index_size = sf_index_size(shrincs.FXMSS_HEIGHT - sig[0])
    if offset == 0:
        return "indicator byte"
    if offset < SF_HEAD_SIZE:
        return "randomizer R"
    offset -= SF_HEAD_SIZE
    if offset < index_size:
        return "leaf index"
    offset -= index_size
    if offset < 2:
        return "grinding counter"
    offset -= 2
    if offset < shrincs.WOTS_C_CHAINS_SIZE:
        return f"WOTS+C chain {offset // 16}"
    return f"auth path node {(offset - shrincs.WOTS_C_CHAINS_SIZE) // 16}"


def sig_region(offset: int) -> str:
    """Names the part of a stateless signature that a byte offset falls in."""
    if offset == 0:
        return "indicator byte"
    if offset < 17:
        return "randomizer R"
    offset -= 17
    if offset < shrincs.FORS_SIGNATURE_SIZE:
        tree, rest = divmod(offset, 16 * (shrincs.SPHX_FORS_HEIGHT + 1))
        part = "secret" if rest < 16 else f"auth path node {rest // 16 - 1}"
        return f"FORS tree {tree}, {part}"
    offset -= shrincs.FORS_SIGNATURE_SIZE
    layer, rest = divmod(offset, shrincs.SPHX_XMSS_SIGNATURE_SIZE)
    if rest < shrincs.WOTS_TW_CHAINS_SIZE:
        return f"hypertree layer {layer}, WOTS-TW chain {rest // 16}"
    return f"hypertree layer {layer}, auth path node {(rest - shrincs.WOTS_TW_CHAINS_SIZE) // 16}"


# ---------------------------------------------------------------------------------------------
# The checks.
# ---------------------------------------------------------------------------------------------


def check_reference_vectors(report: Report):
    report.section("0. Reference sanity: the node's consensus vectors verify as labelled")
    if not os.path.exists(VECTORS):
        report.note(f"skipped: {VECTORS} not found")
        return
    vectors = json.load(open(VECTORS))
    wrong = []
    stateless_valid = 0
    for i, v in enumerate(vectors):
        ok = shrincs.shrincs_verify(
            bytes.fromhex(v["msg"]),
            bytes.fromhex(v["sig"]),
            bytes.fromhex(v["ctx"]),
            bytes.fromhex(v["pubkey"]),
        )
        if ok != v["valid"]:
            wrong.append(i)
        if v["valid"] and len(v["sig"]) // 2 == SL_SIG_SIZE:
            stateless_valid += 1
    report.check(
        not wrong,
        f"reference shrincs_verify agrees with all {len(vectors)} vectors",
        f"({stateless_valid} of them valid stateless signatures)" if not wrong else f"wrong: {wrong}",
    )


def check_internals(report: Report, quick: bool):
    report.section("0. Building blocks against the reference (intermediate values)")

    # SHA-256 itself, every length around the block and padding boundaries, in pieces.
    cases = []
    for n in list(range(0, 301)) + [511, 512, 513, 1000, 4096, 65536]:
        for chunk in (1, 7, 64, 65, 100000):
            if n > 600 and chunk < 64:
                continue
            cases.append((chunk, det_bytes(f"sha256/{n}", n)))
    results = run_internals([f"sha256 {chunk} {data.hex() or '-'}" for chunk, data in cases])
    bad = [
        (chunk, len(data))
        for (chunk, data), got in zip(cases, results)
        if got != hashlib.sha256(data).digest()
    ]
    report.check(not bad, f"SHA-256 streaming equals hashlib ({len(cases)} cases)", str(bad[:5]) if bad else "")

    # Randomizer R (HMAC) and message digest, for every message length from 0 to 300.
    cases = []
    for n in range(0, 301):
        seed = det_bytes(f"digest/seed/{n % 7}", 48)
        pubkey = seed[32:48] + det_bytes(f"digest/roots/{n % 5}", 32)
        cases.append((seed, pubkey, det_bytes(f"digest/msg/{n}", n)))
    results = run_internals(
        [f"digest {seed.hex()} {pubkey.hex()} {msg.hex() or '-'}" for seed, pubkey, msg in cases]
    )
    bad_r, bad_d, bad_hmac = [], [], []
    for (seed, pubkey, msg), got in zip(cases, results):
        sk_prf, pk_seed, sl_root, sf_root = seed[16:32], pubkey[0:16], pubkey[16:32], pubkey[32:48]
        # What slh_dsa_sign hashes for an empty context, after shrincs_sign prepended sf_root.
        contextualized = b"\x00\x00" + sf_root + msg
        ref_r = shrincs.PRF_msg_sl(sk_prf, pk_seed, contextualized)
        ref_digest = shrincs.H_msg_sl(ref_r, pk_seed, sl_root, contextualized)
        if got[:16] != ref_r:
            bad_r.append(len(msg))
        if got[16:] != ref_digest:
            bad_d.append(len(msg))
        # The reference's HMAC is the standard one.
        if ref_r != hmac.new(sk_prf, pk_seed + contextualized, "sha256").digest()[:16]:
            bad_hmac.append(len(msg))
    report.check(not bad_r, "randomizer R equals PRF_msg_sl for message lengths 0..300", str(bad_r[:5]) if bad_r else "")
    report.check(not bad_d, "message digest equals H_msg_sl for message lengths 0..300", str(bad_d[:5]) if bad_d else "")
    report.check(not bad_hmac, "the reference's PRF_msg_sl is standard HMAC-SHA-256", str(bad_hmac[:5]) if bad_hmac else "")

    seeds = [det_bytes(f"internals/seed/{i}", 48) for i in range(2)]

    # The same for the stateful path, with leaves all over the range of heights and indexes.
    cases = []
    for n in range(0, 301):
        seed = det_bytes(f"sf_digest/seed/{n % 7}", 48)
        pubkey = seed[32:48] + det_bytes(f"sf_digest/roots/{n % 5}", 32)
        height = (0, 1, 127, 239, 253, 254)[n % 6]
        index = (0, 1, 255, 256, 0x0123456789ABCDEF, 2**64 - 1, 2**32)[n % 7]
        cases.append((seed, pubkey, height, index, det_bytes(f"sf_digest/msg/{n}", n)))
    results = run_internals(
        [f"sf_digest {seed.hex()} {pubkey.hex()} {h} {ix} {msg.hex() or '-'}" for seed, pubkey, h, ix, msg in cases]
    )
    bad_r, bad_d, bad_hmac = [], [], []
    for (seed, pubkey, height, index, msg), got in zip(cases, results):
        sk_prf, pk_seed, sl_root, sf_root = seed[16:32], pubkey[0:16], pubkey[16:32], pubkey[32:48]
        # What the stateful path of shrincs_sign hashes for an empty context.
        bound = b"\x00\x00" + sl_root + msg
        ref_r = shrincs.PRF_msg_sf(sk_prf, pk_seed, height, index, bound)
        ref_digest = shrincs.H_msg_sf(ref_r, pk_seed, sf_root, height, index, bound)
        if got[:16] != ref_r:
            bad_r.append(len(msg))
        if got[16:] != ref_digest:
            bad_d.append(len(msg))
        leaf = bytes([height]) + index.to_bytes(8, "big")
        if ref_r != hmac.new(sk_prf + b"\xff" * 48, pk_seed + leaf + bound, "sha256").digest()[:16]:
            bad_hmac.append(len(msg))
    report.check(not bad_r, "stateful randomizer R equals PRF_msg_sf for message lengths 0..300", str(bad_r[:5]) if bad_r else "")
    report.check(not bad_d, "stateful message digest equals H_msg_sf for message lengths 0..300", str(bad_d[:5]) if bad_d else "")
    report.check(not bad_hmac, "the reference's PRF_msg_sf is standard HMAC-SHA-256 with the key sk_prf || 0xFF^48", str(bad_hmac[:5]) if bad_hmac else "")

    # WOTS-TW public keys: every layer, extreme and ordinary tree addresses and key pairs.
    cases = []
    for i, (layer, tree, keypair) in enumerate(
        [
            (0, 0, 0),
            (0, 2**36 - 1, 511),
            (1, 2**27 - 1, 0),
            (2, 0x2A5A5, 0x155),
            (3, 511, 256),
            (4, 0, 511),
            (0, 0x123456789, 77),
            (0, 2**64 - 1, 2**32 - 1),  # beyond what the scheme uses: the full ADRS fields
        ]
    ):
        cases.append((seeds[i % 2], layer, tree, keypair))
    results = run_internals([f"wots_tw_pk {s.hex()} {la} {t} {k}" for s, la, t, k in cases])
    bad = [
        (la, t, k)
        for (s, la, t, k), got in zip(cases, results)
        if got != shrincs.wots_tw_pubkey_gen(s[0:16], s[32:48], la, t, k)
    ]
    report.check(not bad, f"wots_tw_pubkey_gen ({len(cases)} addresses)", str(bad) if bad else "")

    # WOTS+C public keys: leaf positions of unbalanced and balanced trees.
    cases = []
    for i, (height, index, balanced, depth) in enumerate(
        [
            (255, 0, 0, 0),
            (255, 0, 1, 0),
            (254, 1, 0, 16),
            (239, 0, 0, 16),
            (239, 1, 0, 16),
            (0, 0, 0, 255),
            (0, 1, 0, 255),
            (252, 7, 1, 3),
            (191, 2**64 - 1, 1, 64),
            (223, 0x89ABCDEF, 1, 32),
        ]
    ):
        cases.append((seeds[i % 2], height, index, balanced, depth))
    results = run_internals([f"wots_c_pk {s.hex()} {h} {ix} {b} {d}" for s, h, ix, b, d in cases])
    bad = [
        (h, ix, b, d)
        for (s, h, ix, b, d), got in zip(cases, results)
        if got != shrincs.wots_c_pubkey_gen(s[0:16], s[32:48], h, ix, bool(b), d)
    ]
    report.check(not bad, f"wots_c_pubkey_gen ({len(cases)} leaves)", str(bad) if bad else "")

    # WOTS+C grinding: the counter and the chain lengths.
    cases = []
    for n in range(100 if quick else 1000):
        height = (254, 239, 0, 191, 250)[n % 5]
        index = (1, 0, 2**64 - 1, 0xFEDCBA9876543210, 77)[n % 5]
        cases.append((seeds[n % 2], height, index, det_bytes(f"grind/{n}", 32)))
    results = run_internals([f"wots_c_grind {s.hex()} {h} {ix} {d.hex()}" for s, h, ix, d in cases])
    bad = []
    attempts = []
    for (s, h, ix, d), got in zip(cases, results):
        counter, indexes = shrincs.wots_c_grind_to_constant_sum(s[32:48], d, h, ix)
        attempts.append(counter + 1)
        if got[:2] != counter.to_bytes(2, "big") or shrincs.base_2b(got[2:], 4, 32) != indexes:
            bad.append((h, ix, d.hex()))
    report.check(
        not bad,
        f"wots_c_grind_to_constant_sum: counter and chain lengths ({len(cases)} digests)",
        str(bad[:3]) if bad else f"(the lowest good counter is found after {min(attempts)}..{max(attempts)} attempts, {sum(attempts) / len(attempts):.1f} on average)",
    )

    # XMSS subtrees.
    cases = []
    for i, (layer, tree, index, height) in enumerate(
        [(0, 0, 0, 0), (0, 2**36 - 1, 255, 1), (2, 12345, 127, 2), (4, 0, 63, 3), (1, 2**27 - 1, 0, 4)]
        + ([] if quick else [(3, 300, 15, 5), (0, 0xABCDEF012, 1, 6)])
    ):
        cases.append((seeds[i % 2], layer, tree, index, height))
    results = run_internals([f"xmss_node {s.hex()} {la} {t} {ix} {h}" for s, la, t, ix, h in cases])
    bad = [
        (la, t, ix, h)
        for (s, la, t, ix, h), got in zip(cases, results)
        if got != shrincs.xmss_node(s[0:16], ix, h, s[32:48], la, t)
    ]
    report.check(not bad, f"xmss_node ({len(cases)} subtrees)", str(bad) if bad else "")

    # FORS subtrees, with forest-wide indexes in several trees.
    cases = []
    for i, (tree, keypair, index, height) in enumerate(
        [
            (0, 0, 0, 0),
            (2**36 - 1, 511, 10 * 2**13 - 1, 0),
            (99, 3, 9 * 2**12 + 5, 1),
            (0x555555555, 0x1AA, 3 * 2**9 + 7, 4),
            (7, 300, 9 * 2**5 + 31, 8),
            (1, 1, 5, 12),
            (2**20, 256, 9, 13),
        ]
    ):
        cases.append((seeds[i % 2], tree, keypair, index, height))
    results = run_internals([f"fors_node {s.hex()} {t} {k} {ix} {h}" for s, t, k, ix, h in cases])
    bad = [
        (t, k, ix, h)
        for (s, t, k, ix, h), got in zip(cases, results)
        if got != shrincs.fors_node(s[0:16], ix, h, s[32:48], 0, t, k)
    ]
    report.check(not bad, f"fors_node ({len(cases)} subtrees)", str(bad) if bad else "")

    # Roots of stateful trees, including a balanced one deeper than the default build computes
    # in keygen (the treehash handles any depth; only its stack is sized by the build).
    cases = [(seeds[0], 0, 3), (seeds[1], 1, 4), (seeds[0], 0, 40), (seeds[1], 1, 7)]
    if not quick:
        cases += [(seeds[0], 1, 10)]
    results = run_internals([f"fxmss_root {s.hex()} {b} {d}" for s, b, d in cases])
    bad = [
        (b, d)
        for (s, b, d), got in zip(cases, results)
        if got != shrincs.fxmss_node(s[0:16], 0, shrincs.FXMSS_HEIGHT, s[32:48], bool(b), d)
    ]
    report.check(not bad, f"fxmss_node of the root ({len(cases)} structures)", str(bad) if bad else "")

    # Nodes of authentication paths of the stateful tree: (balanced, depth, leaf depth, leaf
    # index, level). In an unbalanced tree the first node of the path of a leaf of index 1 is
    # all the tree below that leaf.
    cases = [
        (0, 16, 1, 1, 0),
        (0, 16, 9, 1, 0),
        (0, 16, 16, 1, 0),
        (0, 16, 16, 0, 0),
        (0, 16, 16, 1, 15),
        (0, 16, 16, 0, 7),
        (0, 1, 1, 0, 0),
        (0, 1, 1, 1, 0),
        (0, 255, 255, 1, 254),
        (0, 255, 200, 1, 100),
        (0, 255, 250, 1, 0),
        (1, 1, 1, 0, 0),
        (1, 5, 5, 21, 0),
        (1, 5, 5, 21, 1),
        (1, 5, 5, 21, 4),
        (1, 5, 5, 0, 4),
        (1, 5, 5, 31, 3),
        (1, 7, 7, 100, 6),
    ]
    results = run_internals([f"fxmss_sibling {seeds[i % 2].hex()} {b} {d} {ld} {li} {lv}" for i, (b, d, ld, li, lv) in enumerate(cases)])
    bad = [
        case
        for i, (case, got) in enumerate(zip(cases, results))
        if got
        != shrincs.fxmss_node(
            seeds[i % 2][0:16], (case[3] >> case[4]) ^ 1, shrincs.FXMSS_HEIGHT - case[2] + case[4], seeds[i % 2][32:48], bool(case[0]), case[1]
        )
    ]
    report.check(not bad, f"fxmss_node of the nodes of authentication paths ({len(cases)} nodes)", str(bad) if bad else "")

    # The leaf that a counter selects, and the size of its signature: every unbalanced depth
    # with every counter up to past its last leaf, every balanced depth around its last leaf,
    # and counters that only differ from good ones beyond their low 8, 16 or 32 bits. The
    # balanced depths above the one that the module computes select their leaf as well, but
    # have no signature.
    far = [2**8, 2**8 + 1, 2**16, 2**16 + 3, 2**32, 2**32 + 1, 2**63, 2**64 - 2, 2**64 - 1]
    cases = [(UNBALANCED, d, c) for d in range(256) for c in list(range(d + 3)) + far]
    for d in range(shrincs.BXMSS_MAX_DEPTH + 1):
        near = {0, 1, 2, 2**d - 2, 2**d - 1, 2**d, 2**d + 1, 2 ** (d // 2)}
        cases += [(BALANCED, d, c) for c in sorted(near | set(far)) if 0 <= c < 2**64]
    results = run_internals([f"sf_leaf {shape} {d} {c}" for shape, d, c in cases])
    bad = []
    selected = 0
    for (shape, d, c), got in zip(cases, results):
        supported = shape == UNBALANCED or d <= BALANCED_DEPTH_SUPPORTED
        leaf = shrincs.shrincs_sf_leaf_select(bytes([shape, d]), c)
        want = (sf_sig_size(shape, d, c) if supported else 0).to_bytes(4, "big") + bytes([0 if supported else 2])
        want += bytes(10) if leaf is None else bytes([1, leaf[1]]) + leaf[0].to_bytes(8, "big")
        selected += leaf is not None
        if got != want:
            bad.append((shape, d, c))
    report.check(
        not bad,
        f"shrincs_sf_leaf_select and the size of the stateful signature ({len(cases)} structures and counters, {selected} of which select a leaf)",
        str(bad[:5]) if bad else "",
    )
    cases = [(2, 0, 0), (2, 16, 1), (255, 255, 0), (BALANCED, 65, 0), (BALANCED, 255, 3)]
    results = run_internals([f"sf_leaf {shape} {d} {c}" for shape, d, c in cases])
    bad = [case for case, got in zip(cases, results) if got != bytes(4) + bytes([1]) + bytes(10)]
    report.check(not bad, f"no size for the structures that the reference rejects ({len(cases)} cases)", str(bad) if bad else "")


def check_keygen(report: Report, pool, quick: bool):
    report.section("1. Key generation equals shrincs_keygen(seed, bytes([shape, depth]))[1]")

    seeds = [bytes(range(48)), det_bytes("keygen/seed/1", 48), det_bytes("keygen/seed/2", 48)]
    structures = [(UNBALANCED, d) for d in (0, 1, 2, 4, 8, 16, 255)]
    structures += [(BALANCED, d) for d in (0, 1, 3, 5)]
    cases = [(seed, shape, depth) for seed in seeds for shape, depth in structures]
    # The configuration that ships, with more seeds, including degenerate ones.
    extra_seeds = [det_bytes("keygen/seed/3", 48), bytes(48), bytes([0xFF] * 48)]
    cases += [(seed, UNBALANCED, 16) for seed in extra_seeds]
    # More structures for the stateful signatures of section 8.
    cases += [(seeds[1], BALANCED, 2), (seeds[1], BALANCED, 4), (seeds[1], BALANCED, 8), (seeds[2], UNBALANCED, 17)]
    if not quick:
        cases += [(seeds[1], BALANCED, 9), (seeds[2], BALANCED, 12), (seeds[0], UNBALANCED, 100)]
        cases += [(seeds[0], BALANCED, BALANCED_DEPTH_SUPPORTED)]

    futures = [pool.submit(ref_keygen, *case) for case in cases]
    keys = {}  # (seed, shape, depth) -> (seckey, pubkey computed in C)
    ref_seconds = []
    for (seed, shape, depth), future in zip(cases, futures):
        got = c_keygen(seed, shape, depth)
        seckey, ref_pubkey, seconds = future.result()
        ref_seconds.append(seconds)
        ok = got["rc"] == 0 and got["pubkey"] == ref_pubkey
        detail = ""
        if not ok:
            parts = ["pk_seed", "sl_root", "sf_root"]
            wrong = [p for i, p in enumerate(parts) if got["pubkey"][16 * i : 16 * i + 16] != ref_pubkey[16 * i : 16 * i + 16]]
            detail = f"rc={got['rc']} wrong parts: {wrong}"
        name = "seed all-0x00" if seed == bytes(48) else "seed all-0xFF" if seed == bytes([0xFF] * 48) else f"seed {seed[:4].hex()}.."
        shape_name = "unbalanced" if shape == UNBALANCED else "balanced"
        report.check(ok, f"{name} {shape_name:10} depth {depth:3}", detail)
        cost_ok = got["compressions"] == keygen_cost(shape, depth)
        if not cost_ok:
            report.check(False, f"compressions of that keygen are {keygen_cost(shape, depth)}", str(got["compressions"]))
        keys[(seed, shape, depth)] = (seckey, got["pubkey"])

    # The callback is optional.
    seed = seeds[0]
    got = c_keygen(seed, UNBALANCED, 16, tick=False)
    report.check(
        got["rc"] == 0 and got["pubkey"] == keys[(seed, UNBALANCED, 16)][1] and got["ticks"] == 0,
        "same public key with a NULL tick callback",
    )

    # Invalid and unsupported structures. The reference rejects exactly the first four.
    untouched = bytes([0xA5] * 48)
    for shape, depth, want in [
        (2, 0, ERR_INVALID_STRUCTURE),
        (255, 16, ERR_INVALID_STRUCTURE),
        (BALANCED, 65, ERR_INVALID_STRUCTURE),
        (BALANCED, 255, ERR_INVALID_STRUCTURE),
        (BALANCED, BALANCED_DEPTH_SUPPORTED + 1, ERR_UNSUPPORTED_DEPTH),
        (BALANCED, 64, ERR_UNSUPPORTED_DEPTH),
    ]:
        got = c_keygen(seed, shape, depth)
        ok = got["rc"] == want and got["pubkey"] == untouched and got["compressions"] == 0
        if want == ERR_INVALID_STRUCTURE:
            # The reference rejects these too (and at once). The unsupported depths are valid
            # for the reference, which would take from minutes to forever on them.
            ok = ok and isinstance(shrincs.shrincs_keygen(seed, bytes([shape, depth])), shrincs.Err)
        report.check(ok, f"shape {shape} depth {depth} is rejected with {want}, pubkey untouched", "" if ok else str(got["rc"]))

    return seeds, keys, ref_seconds


def check_sign(report: Report, pool, quick: bool, seeds, keys):
    report.section("2. Stateless signatures equal shrincs_sign(msg, b'', seckey, None, None)")

    lengths = [0, 32, 164, 228, 300]
    # (seed, shape, depth): the shipped structure, then a balanced tree, then another seed.
    key_a = (seeds[0], UNBALANCED, 16)
    key_b = (seeds[1], BALANCED, 3)
    key_c = (seeds[2], UNBALANCED, 16)
    cases = [(key_a, det_bytes(f"sign/a/{n}", n)) for n in lengths]
    cases += [(key_b, det_bytes(f"sign/b/{n}", n)) for n in lengths]
    cases += [(key_c, det_bytes("sign/c/32", 32)), (key_c, det_bytes("sign/c/228", 228))]
    # A long message: many blocks to hash before the first tweaked hash.
    cases += [(key_b, det_bytes("sign/b/20000", 20000))]
    if not quick:
        cases += [(key_c, det_bytes(f"sign/c/{n}", n)) for n in (0, 164, 300)]
        # Other structures and lengths: more FORS keys and hypertree paths.
        more_keys = [(seeds[0], UNBALANCED, 0), (seeds[1], UNBALANCED, 255), (seeds[2], BALANCED, 5), (seeds[0], BALANCED, 0)]
        for i, n in enumerate([1, 21, 22, 29, 30, 53, 54, 61, 62, 63, 64, 65, 119, 1000, 5000, 70000]):
            cases.append((more_keys[i % len(more_keys)], det_bytes(f"sign/more/{n}", n)))

    futures = [pool.submit(ref_sign, msg, keys[key][0]) for key, msg in cases]
    signatures = []  # (key, msg, signature computed in C, stats)
    ref_seconds = []
    emit_ok = True
    for (key, msg), future in zip(cases, futures):
        seed, shape, depth = key
        pubkey = keys[key][1]
        got = c_sign(seed, pubkey, msg)
        ref_sig, seconds = future.result()
        ref_seconds.append(seconds)
        ok = got["rc"] == 0 and got["sig"] == ref_sig
        detail = ""
        if not ok:
            detail = f"rc={got['rc']} {first_diff(got['sig'], ref_sig)}"
            if len(got["sig"]) == len(ref_sig):
                where = next(i for i in range(len(ref_sig)) if got["sig"][i] != ref_sig[i])
                detail += f" ({sig_region(where)})"
        shape_name = "unbalanced" if shape == UNBALANCED else "balanced"
        report.check(ok, f"seed {seed[:4].hex()}.. {shape_name:10} depth {depth:3}, message of {len(msg):5} bytes", detail)
        emit_ok = emit_ok and got["emit_bytes"] == SL_SIG_SIZE and got["emit_overflow"] == 0 and got["emit_max_chunk"] <= 600
        signatures.append((key, msg, got["sig"], got))

    return signatures, ref_seconds, emit_ok


def check_verify(report: Report, keys, signatures):
    report.section("3. shrincs_verify(msg, sig, b'', pubkey) accepts the C signatures, rejects altered ones")

    accepted = 0
    for key, msg, sig, _ in signatures:
        pubkey = keys[key][1]  # the public key computed in C
        if shrincs.shrincs_verify(msg, sig, b"", pubkey):
            accepted += 1
    report.check(accepted == len(signatures), f"accepts all {len(signatures)} signatures against the C public key", f"accepted {accepted}")

    # One flipped bit, in each part of the signature.
    key, msg, sig, _ = signatures[1]
    pubkey = keys[key][1]
    offsets = [0, 1, 16, 17, 33, 1200, 2256, 2257, 2816, 2817, 2960, 5000, 5776]
    wrongly_accepted = []
    for offset in offsets:
        bad = bytearray(sig)
        bad[offset] ^= 0x01
        if shrincs.shrincs_verify(msg, bytes(bad), b"", pubkey):
            wrongly_accepted.append(offset)
    report.check(not wrongly_accepted, f"rejects the signature with one bit flipped at each of offsets {offsets}", str(wrongly_accepted) if wrongly_accepted else "")
    report.check(not shrincs.shrincs_verify(msg + b"\x00", sig, b"", pubkey), "rejects it for an extended message")
    report.check(not shrincs.shrincs_verify(msg, sig, b"x", pubkey), "rejects it for another context")
    report.check(not shrincs.shrincs_verify(msg, sig[:-1], b"", pubkey), "rejects it truncated")
    other = bytearray(pubkey)
    other[40] ^= 0x80  # sf_root, which only the binding of the message involves
    report.check(not shrincs.shrincs_verify(msg, sig, b"", bytes(other)), "rejects it under a public key with another sf_root")


def check_emit(report: Report, keys, signatures, emit_ok):
    report.section("4. The emit callback gets exactly 5777 bytes in order; aborting returns its value")

    report.check(emit_ok, f"every signing emitted exactly {SL_SIG_SIZE} bytes, in pieces of at most 600 bytes")
    key, msg, sig, stats = signatures[1]
    seed = key[0]
    pubkey = keys[key][1]
    report.note(f"a signature arrives in {stats['emit_calls']} calls, the largest of {stats['emit_max_chunk']} bytes; the order is checked by section 2 (the concatenation equals the reference signature)")

    # abort_after: the call that brings the total to that many bytes returns the code.
    full = stats["compressions"]
    for abort_after, code in [(1, 7), (17, -99), (18, 1), (2257, 12345), (2258, -1), (3000, 7), (5776, 2), (5777, 9)]:
        got = c_sign(seed, pubkey, msg, abort=(abort_after, code))
        # Pieces are 17 bytes, then 16 bytes each: the bytes received when the abort happens.
        received = 17 if abort_after <= 17 else 17 + 16 * -(-(abort_after - 17) // 16)
        ok = (
            got["rc"] == code
            and got["sig"] == sig[:received]
            and got["emit_calls_after_abort"] == 0
            and (got["compressions"] < full or received == SL_SIG_SIZE)
        )
        report.check(
            ok,
            f"abort with {code} once {abort_after} bytes are received: returns {code}, no further call",
            f"({got['compressions']} compressions done)" if ok else f"rc={got['rc']} received={got['emit_bytes']} after={got['emit_calls_after_abort']}",
        )

    got = c_sign(seed, pubkey, msg, tick=False)
    report.check(got["rc"] == 0 and got["sig"] == sig and got["ticks"] == 0, "same signature with a NULL tick callback")

    # A public key that is not the seed's.
    bad = bytearray(pubkey)
    bad[3] ^= 1
    got = c_sign(seed, bytes(bad), msg)
    report.check(got["rc"] == ERR_KEY_MISMATCH and got["emit_calls"] == 0, "a public key with another pk_seed is refused before anything is emitted")
    bad = bytearray(pubkey)
    bad[20] ^= 1
    got = c_sign(seed, bytes(bad), msg)
    report.check(got["rc"] == ERR_KEY_MISMATCH and got["emit_bytes"] == SL_SIG_SIZE, "a public key with another sl_root makes signing fail (at the end)")


def check_costs(report: Report, seeds, keys, signatures, ref_keygen_seconds, ref_sign_seconds):
    report.section("5. SHA-256 compressions")
    seed = seeds[0]
    got = c_keygen(seed, UNBALANCED, 16)
    expected = keygen_cost(UNBALANCED, 16)
    report.check(
        got["compressions"] == expected,
        f"keygen, unbalanced depth 16: {got['compressions']} compressions",
        f"= 1 (midstate) + {XMSS_ROOT_COST} (sl_root) + 17 * {WOTS_C_PK_COST} + 16 (sf_root)",
    )
    report.check(got["tick_max_gap"] <= 2 * 256, f"keygen ticks: {got['ticks']}, at most {got['tick_max_gap']} compressions apart")

    counts = [stats["compressions"] for _, _, _, stats in signatures]
    gaps = [stats["tick_max_gap"] for _, _, _, stats in signatures]
    ticks = [stats["ticks"] for _, _, _, stats in signatures]
    key, msg, _, stats = signatures[1]
    report.check(
        stats["compressions"] == sign_cost(msg, signatures[1][2], keys[key][1]),
        f"stateless sign, unbalanced depth 16, 32-byte message: {stats['compressions']} compressions",
        f"(over {len(counts)} signatures: min {min(counts)}, mean {sum(counts) // len(counts)}, max {max(counts)})",
    )
    wrong = [len(m) for k, m, sig, st in signatures if st["compressions"] != sign_cost(m, sig, keys[k][1])]
    report.check(not wrong, f"every signing took exactly the compressions the scheme requires ({len(signatures)} signatures)", str(wrong) if wrong else "")
    report.check(max(gaps) <= 2 * 256, f"sign ticks: {min(ticks)}..{max(ticks)} per signature, at most {max(gaps)} compressions apart")

    report.section("6. Wall-clock time, native (this machine)")
    keygen_times = sorted(c_keygen(seed, UNBALANCED, 16)["seconds"] for _ in range(5))
    pubkey = keys[key][1]
    sign_times = sorted(c_sign(key[0], pubkey, msg)["seconds"] for _ in range(5))
    report.note(f"C keygen (unbalanced depth 16): {keygen_times[0] * 1000:.1f} ms best, {keygen_times[2] * 1000:.1f} ms median of 5")
    report.note(f"C stateless sign (32-byte message): {sign_times[0] * 1000:.1f} ms best, {sign_times[2] * 1000:.1f} ms median of 5")
    report.note(f"Python reference keygen: {min(ref_keygen_seconds):.1f}..{max(ref_keygen_seconds):.1f} s; sign: {min(ref_sign_seconds):.1f}..{max(ref_sign_seconds):.1f} s (run in parallel)")
    report.check(True, "timings measured")


def check_wipe(report: Report, seeds, keys):
    report.section("7. The module's copies of sk_seed and of the HMAC key are wiped from the stack")
    seed = seeds[1]
    state_ctr = 3
    # The secrets of the one-time key that makes the stateful signature of wipecheck: every
    # value of its 32 chains below the one that the signature reveals. Any of them forges.
    seckey, pubkey = keys[(seed, UNBALANCED, 16)]
    sk_seed, pk_seed, sl_root, sf_root = seed[0:16], pubkey[0:16], pubkey[16:32], pubkey[32:48]
    msg = bytes([1, 2, 3]) + bytes(29)  # the message of wipecheck
    sig = shrincs.shrincs_sign(msg, b"", seckey, state_ctr, None)
    leaf_index, leaf_height = shrincs.shrincs_sf_leaf_select(bytes([UNBALANCED, 16]), state_ctr)
    digest = shrincs.H_msg_sf(sig[1:17], pk_seed, sf_root, leaf_height, leaf_index, b"\x00\x00" + sl_root + msg)
    lengths = shrincs.wots_c_map_digest(pk_seed, digest, leaf_height, leaf_index, sf_grind_attempts(sig) - 1)
    chain_secrets = []
    for i, length in enumerate(lengths):
        value = shrincs.PRF(pk_seed, sk_seed, shrincs.WotsCPrf(leaf_height, leaf_index, False, 16, i))
        for j in range(length):
            chain_secrets.append(value)
            value = shrincs.F(pk_seed, shrincs.WotsCHash(leaf_height, leaf_index, i, j), value)
        assert value in sig
    assert len(chain_secrets) == shrincs.WOTS_C_CONSTANT_SUM

    args = ["wipecheck", seed.hex(), UNBALANCED, 16, state_ctr, b"".join(chain_secrets).hex()]
    out = subprocess.run([HOST] + [str(a) for a in args], capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(f"shrincs_host wipecheck failed: {out.stderr}")
    kv = {k: int(v) for k, v in (line.split("=", 1) for line in out.stdout.splitlines())}
    if not kv["supported"]:
        # A build with AddressSanitizer, which does not let a program read its dead frames.
        report.note("skipped: the stack cannot be observed in this build")
        return
    report.check(kv["control_residue_found"] == 1, "control: a secret left in a dead stack frame is found")
    for op in ("keygen", "sign", "signsf"):
        name = "stateful sign" if op == "signsf" else op
        report.check(kv[f"{op}_rc"] == 0 and kv[f"{op}_sk_seed_seen_during"] == 1, f"{name}: the module's copy of sk_seed is on the stack during the call (seen from the tick callback)")
        report.check(kv[f"{op}_sk_seed_left_after"] == 0, f"{name}: it is not there after the call")
        if op != "keygen":
            report.check(kv[f"{op}_hmac_key_left_after"] == 0, f"{name}: the HMAC key blocks (sk_prf ^ ipad, sk_prf ^ opad) are not there after the call")
    report.check(
        kv["signsf_chain_secrets"] == len(chain_secrets) and kv["signsf_chain_secrets_left_after"] == 0,
        f"stateful sign: none of the {len(chain_secrets)} secret values of the chains of the one-time key (those below the values in the signature) is there after the call",
    )


def stateful_groups(quick: bool, seeds):
    """
    The stateful signatures to compare with the reference, in groups that are reported together:
    (title, key, [(state_ctr, msg), ...]). The keys are among those of check_keygen.
    """
    key_a = (seeds[0], UNBALANCED, 16)  # the structure that the app uses
    groups = []
    for n in (32, 164, 228):
        groups.append((f"every counter 0..16, messages of {n} bytes", key_a, [(c, det_bytes(f"sf/a/{c}/{n}", n)) for c in range(17)]))
    groups.append(("counters 5 and 16, messages of 0 and 1000 bytes", key_a, [(5, b""), (16, det_bytes("sf/a/1000", 1000))]))
    for seed in (seeds[2], bytes(48), bytes([0xFF] * 48)):
        groups.append(("counters 0, 7, 15 and 16", (seed, UNBALANCED, 16), [(c, det_bytes(f"sf/seeds/{c}", 32)) for c in (0, 7, 15, 16)]))

    # Other unbalanced trees: the first, a middle and the last counters. Depth 17 has the
    # shortest path that the module does not keep whole; the last signatures of depth 255 are
    # the longest that exist.
    groups.append(("counters 0 and 1 (all)", (seeds[0], UNBALANCED, 1), [(c, det_bytes(f"sf/u1/{c}", 32)) for c in (0, 1)]))
    groups.append(("counters 0, 1 and 2 (all)", (seeds[1], UNBALANCED, 2), [(c, det_bytes(f"sf/u2/{c}", 164)) for c in (0, 1, 2)]))
    groups.append(("counters 0, 8 and 14..17", (seeds[2], UNBALANCED, 17), [(c, det_bytes(f"sf/u17/{c}", 32)) for c in (0, 8, 14, 15, 16, 17)]))
    groups.append(("counters 0, 127, 254 and 255", (seeds[1], UNBALANCED, 255), [(c, det_bytes(f"sf/u255/{c}", 228)) for c in (0, 127, 254, 255)]))

    # Balanced trees: every counter of the small ones, a few of depth 8.
    for depth in (1, 3):
        groups.append(
            (f"every counter 0..{2**depth - 1}", (seeds[0], BALANCED, depth), [(c, det_bytes(f"sf/b{depth}/{c}", 32 + c)) for c in range(2**depth)])
        )
    for depth in (2, 4):
        groups.append(
            (f"every counter 0..{2**depth - 1}", (seeds[1], BALANCED, depth), [(c, det_bytes(f"sf/b{depth}/{c}", 32 + c)) for c in range(2**depth)])
        )
    groups.append(("counters 0, 165 and 255", (seeds[1], BALANCED, 8), [(c, det_bytes(f"sf/b8/{c}", 32)) for c in (0, 165, 255)]))
    groups.append(("counter 19, messages of 0 and 1000 bytes", (seeds[2], BALANCED, 5), [(19, b""), (19, det_bytes("sf/b5/1000", 1000))]))

    if not quick:
        # Every path length there is, and every size of the leaf index.
        groups.append(("every counter 0..255", (seeds[1], UNBALANCED, 255), [(c, det_bytes(f"sf/u255/all/{c}", 32)) for c in range(256)]))
        groups.append(("counters 0, 50, 98, 99 and 100", (seeds[0], UNBALANCED, 100), [(c, det_bytes(f"sf/u100/{c}", 32)) for c in (0, 50, 98, 99, 100)]))
        groups.append(("every counter 0..31", (seeds[2], BALANCED, 5), [(c, det_bytes(f"sf/b5/{c}", 164)) for c in range(32)]))
        groups.append(("every seventh counter, and the last", (seeds[1], BALANCED, 8), [(c, det_bytes(f"sf/b8/all/{c}", 32)) for c in list(range(0, 256, 7)) + [255]]))
        groups.append(("counters 0, 341 and 511", (seeds[1], BALANCED, 9), [(c, det_bytes(f"sf/b9/{c}", 32)) for c in (0, 341, 511)]))
        groups.append(("counters 0, 2652 and 4095", (seeds[2], BALANCED, 12), [(c, det_bytes(f"sf/b12/{c}", 32)) for c in (0, 2652, 4095)]))
        # The deepest balanced tree that the module computes: its path fills the buffer.
        groups.append(("counter 42435", (seeds[0], BALANCED, BALANCED_DEPTH_SUPPORTED), [(42435, det_bytes("sf/b16", 32))]))
    return groups


def submit_stateful(pool, quick: bool, seeds, keys):
    """Starts the reference's stateful signatures; check_sign_stateful collects them."""
    groups = stateful_groups(quick, seeds)
    return [(title, key, [(c, msg, pool.submit(ref_sign_stateful, msg, keys[key][0], c)) for c, msg in cases]) for title, key, cases in groups]


def check_sign_stateful(report: Report, seeds, keys, submitted):
    report.section("8. Stateful signatures equal shrincs_sign(msg, b'', seckey, state_ctr, None), have the size announced, and verify")

    signatures = []  # (key, state_ctr, msg, signature computed in C, stats)
    ref_seconds = []
    emit_ok = True
    for title, key, cases in submitted:
        seed, shape, depth = key
        pubkey = keys[key][1]
        failures = []
        for state_ctr, msg, future in cases:
            got = c_sign_stateful(seed, pubkey, shape, depth, state_ctr, msg)
            ref_sig, seconds = future.result()
            ref_seconds.append(seconds)
            problems = []
            if got["rc"] != 0 or got["sig"] != ref_sig:
                detail = f"rc={got['rc']} {first_diff(got['sig'], ref_sig)}"
                if got["sig"] and len(got["sig"]) == len(ref_sig):
                    where = next(i for i in range(len(ref_sig)) if got["sig"][i] != ref_sig[i])
                    detail += f" ({sf_sig_region(ref_sig, where)})"
                problems.append(detail)
            if not (got["size"] == got["emit_bytes"] == len(ref_sig) == sf_sig_size(shape, depth, state_ctr)):
                problems.append(f"size {got['size']}, emitted {got['emit_bytes']}, reference {len(ref_sig)}")
            # Against the public key computed in C.
            if not shrincs.shrincs_verify(msg, got["sig"], b"", pubkey):
                problems.append("does not verify")
            if problems:
                failures.append(f"counter {state_ctr}: " + "; ".join(problems))
            emit_ok = emit_ok and got["emit_bytes"] == len(ref_sig) and got["emit_overflow"] == 0 and got["emit_max_chunk"] <= 17
            signatures.append((key, state_ctr, msg, got["sig"], got))
        name = "seed all-0x00" if seed == bytes(48) else "seed all-0xFF" if seed == bytes([0xFF] * 48) else f"seed {seed[:4].hex()}.."
        shape_name = "unbalanced" if shape == UNBALANCED else "balanced"
        sizes = sorted({len(future.result()[0]) for _, _, future in cases})
        size_text = f"{sizes[0]} bytes" if len(sizes) == 1 else f"{sizes[0]}..{sizes[-1]} bytes"
        report.check(
            not failures,
            f"{name} {shape_name:10} depth {depth:3}, {title}",
            "; ".join(failures[:3]) if failures else f"({len(cases)} signatures of {size_text})",
        )

    # Where the reference signs stateless, there is no stateful signature: nothing is emitted
    # and nothing is computed. The counter is tested before the public key is looked at.
    seed = seeds[0]
    pubkey = keys[(seed, UNBALANCED, 16)][1]
    msg = det_bytes("sf/noleaf", 32)
    no_leaf = [(UNBALANCED, 16, c) for c in (17, 18, 2**8 + 16, 2**16 + 3, 2**32, 2**32 + 5, 2**63, 2**64 - 1)]
    no_leaf += [(UNBALANCED, 0, 0), (UNBALANCED, 0, 1), (UNBALANCED, 1, 2), (UNBALANCED, 2, 3), (UNBALANCED, 255, 256), (UNBALANCED, 255, 2**64 - 1)]
    no_leaf += [(BALANCED, 0, 0), (BALANCED, 1, 2), (BALANCED, 2, 4), (BALANCED, 3, 8), (BALANCED, 4, 16), (BALANCED, 4, 2**32 + 1), (BALANCED, 8, 256)]
    no_leaf += [(BALANCED, BALANCED_DEPTH_SUPPORTED, 2**BALANCED_DEPTH_SUPPORTED), (BALANCED, 4, 2**64 - 1)]
    wrong = []
    for shape, depth, state_ctr in no_leaf:
        got = c_sign_stateful(seed, pubkey, shape, depth, state_ctr, msg)
        ok = got["rc"] == ERR_NO_LEAF and got["emit_calls"] == 0 and got["compressions"] == 0 and got["size"] == 0
        ok = ok and c_stateful_size(shape, depth, state_ctr) == 0
        ok = ok and shrincs.shrincs_sf_leaf_select(bytes([shape, depth]), state_ctr) is None
        if not ok:
            wrong.append((shape, depth, state_ctr, got["rc"]))
    report.check(
        not wrong,
        f"no leaf, no size and nothing emitted where shrincs_sf_leaf_select returns None ({len(no_leaf)} cases: unbalanced depth 16 with counters 17 and 2^64-1, depth 0, one past the last leaf, ...)",
        str(wrong) if wrong else "",
    )

    # Structures that are invalid, or valid but too deep for the module: as key generation.
    wrong = []
    structures = [
        (2, 0, ERR_INVALID_STRUCTURE),
        (255, 16, ERR_INVALID_STRUCTURE),
        (BALANCED, 65, ERR_INVALID_STRUCTURE),
        (BALANCED, 255, ERR_INVALID_STRUCTURE),
        (BALANCED, BALANCED_DEPTH_SUPPORTED + 1, ERR_UNSUPPORTED_DEPTH),
        (BALANCED, 64, ERR_UNSUPPORTED_DEPTH),
    ]
    for shape, depth, want in structures:
        got = c_sign_stateful(seed, pubkey, shape, depth, 0, msg)
        keygen = c_keygen(seed, shape, depth)
        ok = got["rc"] == want == keygen["rc"] and got["emit_calls"] == 0 and got["compressions"] == 0 and got["size"] == 0
        if not ok:
            wrong.append((shape, depth, got["rc"]))
    report.check(not wrong, f"the {len(structures)} invalid or unsupported structures are rejected as key generation rejects them, with no size and nothing emitted", str(wrong) if wrong else "")

    return signatures, ref_seconds, emit_ok


def pick(signatures, key, state_ctr):
    """The first of the stateful signatures made with that key and counter."""
    return next(entry for entry in signatures if entry[0] == key and entry[1] == state_ctr)


def check_verify_stateful(report: Report, seeds, keys, signatures):
    report.section("9. shrincs_verify(msg, sig, b'', pubkey) rejects altered stateful signatures")

    # A leaf at depth 10 (two bytes of index) of the structure that the app uses, and the
    # longest signature there is.
    for key, state_ctr in [((seeds[0], UNBALANCED, 16), 9), ((seeds[1], UNBALANCED, 255), 254)]:
        _, _, msg, sig, _ = pick(signatures, key, state_ctr)
        pubkey = keys[key][1]
        index_size = sf_index_size(shrincs.FXMSS_HEIGHT - sig[0])
        chains = SF_HEAD_SIZE + index_size + 2
        path = chains + shrincs.WOTS_C_CHAINS_SIZE
        offsets = [0, 1, 16, 17, 17 + index_size - 1, chains - 2, chains - 1, chains, chains + 200, path - 1, path, path + 16, len(sig) - 1]
        wrongly_accepted = []
        for offset in offsets:
            for bit in (0x01, 0x80):
                bad = bytearray(sig)
                bad[offset] ^= bit
                if shrincs.shrincs_verify(msg, bytes(bad), b"", pubkey):
                    wrongly_accepted.append((offset, bit))
        name = f"the {len(sig)}-byte signature of counter {state_ctr}, unbalanced depth {key[2]}"
        report.check(
            shrincs.shrincs_verify(msg, sig, b"", pubkey) and not wrongly_accepted,
            f"accepts {name}, rejects it with one bit flipped at each of offsets {offsets}",
            str(wrongly_accepted) if wrongly_accepted else "",
        )
        report.check(not shrincs.shrincs_verify(msg + b"\x00", sig, b"", pubkey), "rejects it for an extended message")
        report.check(not shrincs.shrincs_verify(msg, sig, b"x", pubkey), "rejects it for another context")
        report.check(not shrincs.shrincs_verify(msg, sig[:-1], b"", pubkey) and not shrincs.shrincs_verify(msg, sig + b"\x00", b"", pubkey), "rejects it truncated or extended")
        for part, offset in (("sl_root", 20), ("sf_root", 40)):
            other = bytearray(pubkey)
            other[offset] ^= 0x80
            report.check(not shrincs.shrincs_verify(msg, sig, b"", bytes(other)), f"rejects it under a public key with another {part}")


def check_emit_stateful(report: Report, seeds, keys, signatures, emit_ok):
    report.section("10. Stateful: the emit callback gets the signature in order; aborting returns its value; arguments and keys are checked")

    report.check(emit_ok, f"each of the {len(signatures)} signings emitted exactly the bytes of its signature, in pieces of at most 17 bytes")
    key = (seeds[0], UNBALANCED, 16)
    state_ctr = 9
    _, _, msg, sig, stats = pick(signatures, key, state_ctr)
    seed, shape, depth = key
    pubkey = keys[key][1]
    index_size = sf_index_size(shrincs.FXMSS_HEIGHT - sig[0])
    report.note(
        f"the {len(sig)}-byte signature of counter {state_ctr} arrives in {stats['emit_calls']} calls: {SF_HEAD_SIZE} bytes (indicator, R), {index_size + 2} bytes (leaf index, grinding counter), then 16 bytes at a time; the order is checked by section 8"
    )

    def received_at(abort_after: int, size: int, head: int) -> int:
        """The bytes received when the callback aborts: pieces are never split."""
        for bound in [SF_HEAD_SIZE, head] + list(range(head + 16, size + 1, 16)):
            if bound >= abort_after:
                return bound
        raise AssertionError

    # abort_after: the call that brings the total to that many bytes returns the code.
    head = SF_HEAD_SIZE + index_size + 2
    full = stats["compressions"]
    for abort_after, code in [(1, 7), (17, -99), (18, 1), (head, 12345), (head + 1, -1), (300, 7), (head + 512, 3), (head + 513, -6), (len(sig) - 1, 2), (len(sig), 9)]:
        got = c_sign_stateful(seed, pubkey, shape, depth, state_ctr, msg, abort=(abort_after, code))
        received = received_at(abort_after, len(sig), head)
        # Everything but the WOTS+C chain values is computed before the first byte is emitted.
        ok = (
            got["rc"] == code
            and got["sig"] == sig[:received]
            and got["emit_calls_after_abort"] == 0
            and (got["compressions"] < full if received < head + 512 else got["compressions"] == full)
        )
        report.check(
            ok,
            f"abort with {code} once {abort_after} bytes are received: returns {code}, no further call",
            f"({got['compressions']} compressions done)" if ok else f"rc={got['rc']} received={got['emit_bytes']} after={got['emit_calls_after_abort']}",
        )

    # In a path longer than the module keeps, the nodes beyond are computed as they are
    # emitted: aborting stops that too.
    long_key = (seeds[1], UNBALANCED, 255)
    _, _, long_msg, long_sig, long_stats = pick(signatures, long_key, 254)
    long_pubkey = keys[long_key][1]
    long_head = SF_HEAD_SIZE + 8 + 2
    for nodes in (1, SF_PATH_NODES_KEPT, SF_PATH_NODES_KEPT + 1, 100):
        abort_after = long_head + 512 + 16 * nodes
        got = c_sign_stateful(long_key[0], long_pubkey, long_key[1], long_key[2], 254, long_msg, abort=(abort_after, 77))
        want = sign_stateful_cost(long_msg, long_sig, long_key[1], long_key[2], path_nodes_emitted=nodes)
        ok = got["rc"] == 77 and got["sig"] == long_sig[:abort_after] and got["emit_calls_after_abort"] == 0 and got["compressions"] == want
        report.check(
            ok,
            f"unbalanced depth 255, counter 254: abort at node {nodes} of the 255 of the path stops the computation of the others",
            f"({got['compressions']} compressions done, {long_stats['compressions']} for the whole signature)" if ok else f"rc={got['rc']} compressions={got['compressions']}, expected {want}",
        )

    got = c_sign_stateful(seed, pubkey, shape, depth, state_ctr, msg, tick=False)
    report.check(got["rc"] == 0 and got["sig"] == sig and got["ticks"] == 0, "same signature with a NULL tick callback")

    # NULL arguments. (A NULL message of length 0 is what every empty message above was.)
    for null in ("seed", "pubkey", "emit", "msg"):
        got = c_sign_stateful(seed, pubkey, shape, depth, state_ctr, msg, null=null)
        what = "msg with a length of 32" if null == "msg" else null
        report.check(
            got["rc"] == ERR_INVALID_ARGUMENT and got["emit_calls"] == 0 and got["compressions"] == 0,
            f"a NULL {what} is refused with {ERR_INVALID_ARGUMENT}, nothing computed or emitted",
            "" if got["rc"] == ERR_INVALID_ARGUMENT else str(got["rc"]),
        )

    # A public key that is not the seed's.
    bad = bytearray(pubkey)
    bad[3] ^= 1
    got = c_sign_stateful(seed, bytes(bad), shape, depth, state_ctr, msg)
    report.check(
        got["rc"] == ERR_KEY_MISMATCH and got["emit_calls"] == 0 and got["compressions"] == 0,
        "a public key with another pk_seed is refused before anything is computed or emitted",
    )
    # sf_root is checked against the root that the leaf and its path lead to, before anything
    # is emitted: with paths that the module keeps whole, and one that it does not.
    mismatches = [(key, 0), (key, 9), (key, 16), ((seeds[1], BALANCED, 4), 11), ((seeds[1], BALANCED, 8), 165), (long_key, 0), (long_key, 254), (long_key, 255)]
    wrong = []
    for (k_seed, k_shape, k_depth), ctr in mismatches:
        for offset, bit in ((32, 0x80), (47, 0x01)):
            bad = bytearray(keys[(k_seed, k_shape, k_depth)][1])
            bad[offset] ^= bit
            got = c_sign_stateful(k_seed, bytes(bad), k_shape, k_depth, ctr, msg)
            if not (got["rc"] == ERR_KEY_MISMATCH and got["emit_calls"] == 0 and got["size"] > 0):
                wrong.append((k_shape, k_depth, ctr, offset, got["rc"], got["emit_bytes"]))
    report.check(not wrong, f"a public key with another sf_root is refused before anything is emitted ({2 * len(mismatches)} cases)", str(wrong) if wrong else "")
    # The right public key, of another structure: the tree is not the one of that sf_root.
    wrong = []
    for other_shape, other_depth, ctr in [(UNBALANCED, 15, 0), (UNBALANCED, 17, 16), (BALANCED, 4, 3), (BALANCED, 8, 0)]:
        got = c_sign_stateful(seed, pubkey, other_shape, other_depth, ctr, msg)
        if not (got["rc"] == ERR_KEY_MISMATCH and got["emit_calls"] == 0):
            wrong.append((other_shape, other_depth, got["rc"]))
    report.check(not wrong, "the public key of an unbalanced tree of depth 16 is refused for another structure, before anything is emitted", str(wrong) if wrong else "")

    # sl_root is not checked: the signature is that of the key with that sl_root.
    bad = bytearray(pubkey)
    bad[20] ^= 1
    got = c_sign_stateful(seed, bytes(bad), shape, depth, state_ctr, msg)
    report.check(
        got["rc"] == 0
        and len(got["sig"]) == len(sig)
        and got["sig"] != sig
        and not shrincs.shrincs_verify(msg, got["sig"], b"", pubkey)
        and shrincs.shrincs_verify(msg, got["sig"], b"", bytes(bad)),
        "a public key with another sl_root is not detected: the signature does not verify under the real public key (it does under the one given)",
    )


def check_costs_stateful(report: Report, seeds, keys, signatures, ref_seconds):
    report.section("11. Stateful: SHA-256 compressions, ticks and time")

    key = (seeds[0], UNBALANCED, 16)
    wrong = [(k[1], k[2], ctr, st["compressions"]) for k, ctr, m, sig, st in signatures if st["compressions"] != sign_stateful_cost(m, sig, k[1], k[2])]
    report.check(not wrong, f"every signing took exactly the compressions the scheme requires ({len(signatures)} signatures)", str(wrong[:5]) if wrong else "")

    # The structure that the app uses, by counter, for the messages of 32 bytes.
    rows = [(ctr, len(sig), st["compressions"], sf_grind_attempts(sig)) for k, ctr, m, sig, st in signatures if k == key and len(m) == 32 and m == det_bytes(f"sf/a/{ctr}/32", 32)]
    assert [row[0] for row in rows] == list(range(17))
    print("  unbalanced depth 16, messages of 32 bytes:")
    print("    counter  leaf depth  signature bytes  compressions  grinding attempts")
    for ctr, size, compressions, attempts in rows:
        print(f"    {ctr:7}  {sf_leaf(UNBALANCED, 16, ctr)[1]:10}  {size:15}  {compressions:12}  {attempts:17}", flush=True)
    fixed = {compressions - attempts for _, _, compressions, attempts in rows}
    report.check(
        len(fixed) == 1,
        f"unbalanced depth 16, 32-byte message: {min(row[2] for row in rows)}..{max(row[2] for row in rows)} compressions",
        f"= {fixed.pop()} + the grinding attempts, whatever the counter (17 * {WOTS_C_PK_COST} + 16 for the tree, 272 for the WOTS+C signature, 9 for the message, 1 for the midstate)" if len(fixed) == 1 else str(fixed),
    )
    attempts = [sf_grind_attempts(sig) for _, _, _, sig, _ in signatures]
    report.note(f"grinding attempts over the {len(signatures)} signatures: {min(attempts)}..{max(attempts)}, {sum(attempts) / len(attempts):.1f} on average (one counter in 65.7 is good)")

    gaps = [st["tick_max_gap"] for _, _, _, _, st in signatures]
    ticks = [st["ticks"] for _, _, _, _, st in signatures]
    report.check(max(gaps) <= 2 * 256, f"stateful sign ticks: {min(ticks)}..{max(ticks)} per signature, at most {max(gaps)} compressions apart")
    sparse = [(k[1], k[2], ctr) for k, ctr, _, _, st in signatures if st["ticks"] < st["compressions"] // (2 * 256)]
    report.check(not sparse, "and never fewer than one for each 512 compressions of a signature", str(sparse[:5]) if sparse else "")

    _, _, msg, _, _ = pick(signatures, key, 16)
    pubkey = keys[key][1]
    times = sorted(c_sign_stateful(key[0], pubkey, key[1], key[2], 16, msg)["seconds"] for _ in range(5))
    report.note(f"C stateful sign (unbalanced depth 16, counter 16, 32-byte message): {times[0] * 1000:.2f} ms best, {times[2] * 1000:.2f} ms median of 5")
    report.note(f"Python reference stateful sign: {min(ref_seconds):.2f}..{max(ref_seconds):.2f} s (run in parallel)")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--quick", action="store_true", help="a reduced set of comparisons")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 2, help="reference computations run in parallel")
    parser.add_argument("--bindir", default=os.path.join(HERE, "build"), help="directory of shrincs_host and shrincs_internals")
    args = parser.parse_args()

    global HOST, INTERNALS
    HOST = os.path.join(args.bindir, "shrincs_host")
    INTERNALS = os.path.join(args.bindir, "shrincs_internals")

    for binary in (HOST, INTERNALS):
        if not os.path.exists(binary):
            print(f"{binary} is missing: run `make` in {HERE} first", file=sys.stderr)
            return 1

    print(f"reference: {shrincs.__file__}")
    print(f"C module:  {os.path.normpath(os.path.join(HERE, '..', '..', 'src', 'shrincs'))}")
    print(f"binaries:  {os.path.normpath(args.bindir)}")
    started = time.time()
    report = Report()

    check_reference_vectors(report)
    check_internals(report, args.quick)
    with concurrent.futures.ProcessPoolExecutor(max_workers=args.jobs) as pool:
        seeds, keys, ref_keygen_seconds = check_keygen(report, pool, args.quick)
        # Most are quick for the reference: they go before its stateless signatures.
        submitted = submit_stateful(pool, args.quick, seeds, keys)
        signatures, ref_sign_seconds, emit_ok = check_sign(report, pool, args.quick, seeds, keys)
        check_verify(report, keys, signatures)
        check_emit(report, keys, signatures, emit_ok)
        check_costs(report, seeds, keys, signatures, ref_keygen_seconds, ref_sign_seconds)
        check_wipe(report, seeds, keys)
        sf_signatures, ref_sf_seconds, sf_emit_ok = check_sign_stateful(report, seeds, keys, submitted)
    check_verify_stateful(report, seeds, keys, sf_signatures)
    check_emit_stateful(report, seeds, keys, sf_signatures, sf_emit_ok)
    check_costs_stateful(report, seeds, keys, sf_signatures, ref_sf_seconds)

    ok = report.summary()
    print(f"({time.time() - started:.0f} s)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
