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
ERR_KEY_MISMATCH = -4
BALANCED_DEPTH_SUPPORTED = 16

SL_SIG_SIZE = shrincs.SHRINCS_SL_SIGNATURE_SIZE
assert SL_SIG_SIZE == 5777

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


def check_keygen(report: Report, pool, quick: bool):
    report.section("1. Key generation equals shrincs_keygen(seed, bytes([shape, depth]))[1]")

    seeds = [bytes(range(48)), det_bytes("keygen/seed/1", 48), det_bytes("keygen/seed/2", 48)]
    structures = [(UNBALANCED, d) for d in (0, 1, 2, 4, 8, 16, 255)]
    structures += [(BALANCED, d) for d in (0, 1, 3, 5)]
    cases = [(seed, shape, depth) for seed in seeds for shape, depth in structures]
    # The configuration that ships, with more seeds, including degenerate ones.
    extra_seeds = [det_bytes("keygen/seed/3", 48), bytes(48), bytes([0xFF] * 48)]
    cases += [(seed, UNBALANCED, 16) for seed in extra_seeds]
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


def check_wipe(report: Report, seeds):
    report.section("7. The module's copies of sk_seed and of the HMAC key are wiped from the stack")
    args = ["wipecheck", seeds[1].hex(), UNBALANCED, 16]
    out = subprocess.run([HOST] + [str(a) for a in args], capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError(f"shrincs_host wipecheck failed: {out.stderr}")
    kv = {k: int(v) for k, v in (line.split("=", 1) for line in out.stdout.splitlines())}
    if not kv["supported"]:
        # A build with AddressSanitizer, which does not let a program read its dead frames.
        report.note("skipped: the stack cannot be observed in this build")
        return
    report.check(kv["control_residue_found"] == 1, "control: a secret left in a dead stack frame is found")
    for op in ("keygen", "sign"):
        report.check(kv[f"{op}_rc"] == 0 and kv[f"{op}_sk_seed_seen_during"] == 1, f"{op}: the module's copy of sk_seed is on the stack during the call (seen from the tick callback)")
        report.check(kv[f"{op}_sk_seed_left_after"] == 0, f"{op}: it is not there after the call")
    report.check(kv["sign_hmac_key_left_after"] == 0, "sign: the HMAC key blocks (sk_prf ^ ipad, sk_prf ^ opad) are not there after the call")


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
        signatures, ref_sign_seconds, emit_ok = check_sign(report, pool, args.quick, seeds, keys)
    check_verify(report, keys, signatures)
    check_emit(report, keys, signatures, emit_ok)
    check_costs(report, seeds, keys, signatures, ref_keygen_seconds, ref_sign_seconds)
    check_wipe(report, seeds)

    ok = report.summary()
    print(f"({time.time() - started:.0f} s)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
