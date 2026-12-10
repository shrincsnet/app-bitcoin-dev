#!/usr/bin/env python3
"""Demo of the Pay-to-Merkle-Root (P2MR) prototype of the app, on SHRINCSnet.

EXPERIMENTAL: for test networks only.

It talks to the app (in the Speculos emulator, or on a device with --hid), and to the faucet
and the block explorer of SHRINCSnet (https://shrincsnet.com):

    p2mr_demo.py address            # the address of the account; --display shows it on the device
    p2mr_demo.py fund               # asks the faucet for coins
    p2mr_demo.py utxos              # the coins of the address
    p2mr_demo.py spend --leaf 1     # spends them through a leaf, back to the address;
                                    # --to/--sats to pay someone, --broadcast to send it

utxos and spend ask the explorer for the coins of the address; with --txid (once or more), they
look for them in those transactions instead, which also works when the explorer cannot answer
for addresses.

The account is one of the standard shapes (--shape), with the keys that the device derives at
m/360'/1'/account'/{0',1',2'} (SHRINCS, P-521, secp256k1):

    pqc_and_ecc                 mr({pk_mr(shrincs(@0)),pk_mr(p521(@1))})
    hybrid_and_ecc              mr({pk_mr(hybrid(@0,@1)),pk_mr(p521(@1))})
    shrincs_only                mr({pk_mr(shrincs(@0)),pk_mr(shrincs(@0))})
    pqc_and_ecc_secp256k1       mr({pk_mr(shrincs(@0)),pk_mr(p521(@1,@2))})
    hybrid_secp256k1_and_ecc    mr({pk_mr(hybrid(@0,@1,@2)),pk_mr(p521(@1,@2))})

Leaf 0 is the one of the PQC leaf version, leaf 1 the one of the ECC leaf version. The SHRINCS
signature of leaf 0 is stateless (5777 bytes, which takes the device a while) unless stateful
signing is enabled for the SHRINCS key of the account: see the `stateful` command. A key makes 17
stateful signatures, of 548 to 789 bytes, then stateless ones again.

With --auto-approve, the screens of the emulator are approved through its REST API; without it,
approve them yourself (the emulator serves its screen and buttons at --speculos-url).
"""

import argparse
import hashlib
import itertools
import json
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from typing import List, Optional, Sequence, Tuple

from ledger_bitcoin import Chain, TransportClient, WalletPolicy, createClient
from ledger_bitcoin.exception.errors import InsNotSupportedError
from ledger_bitcoin import p2mr as mr
from ledger_bitcoin import segwit_addr
from ledger_bitcoin.psbt import PSBT, PartiallySignedInput, PartiallySignedOutput
from ledger_bitcoin.tx import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, CTxWitness

EXPLORER_API = "https://mempool.shrincsnet.com/api"
FAUCET_API = "https://faucet.shrincsnet.com/api"

SHAPES = {
    "pqc_and_ecc": ("mr({pk_mr(shrincs(@0)),pk_mr(p521(@1))})", 2),
    "hybrid_and_ecc": ("mr({pk_mr(hybrid(@0,@1)),pk_mr(p521(@1))})", 2),
    "shrincs_only": ("mr({pk_mr(shrincs(@0)),pk_mr(shrincs(@0))})", 1),
    "pqc_and_ecc_secp256k1": ("mr({pk_mr(shrincs(@0)),pk_mr(p521(@1,@2))})", 3),
    "hybrid_secp256k1_and_ecc": ("mr({pk_mr(hybrid(@0,@1,@2)),pk_mr(p521(@1,@2))})", 3),
}
SCHEMES = [mr.SCHEME_SHRINCS, mr.SCHEME_P521, mr.SCHEME_SECP256K1]

DUST = 1000
MAX_FEE_RATE = 10  # sat/vB, unless --fee-rate says otherwise


def http(url: str, data: Optional[bytes] = None, content_type: Optional[str] = None) -> bytes:
    request = urllib.request.Request(url, data=data, headers={"User-Agent": "p2mr-demo"})
    if content_type:
        request.add_header("Content-Type", content_type)
    # only what is safe to repeat is tried again when the network fails
    attempts = 4 if data is None else 1
    for attempt in range(attempts):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return response.read()
        except urllib.error.HTTPError as e:
            raise SystemExit(f"{url}: HTTP {e.code}: {e.read().decode(errors='replace')}")
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            if attempt == attempts - 1:
                raise SystemExit(f"{url}: {e}")
            time.sleep(3)
    raise AssertionError("unreachable")


class AutoApprover:
    """Approves the screens of the emulator while a request to the app is pending: it presses the
    right button until a screen has the text of an approval, which it confirms with both."""

    APPROVE = re.compile(r"Sign transaction|Sign message|Register account|Approve|Confirm")

    def __init__(self, speculos_url: str) -> None:
        self.url = speculos_url.rstrip("/")
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)

    def __enter__(self) -> "AutoApprover":
        self.thread.start()
        return self

    def __exit__(self, *_) -> None:
        self.stop.set()
        self.thread.join()

    def screen(self) -> str:
        events = json.loads(http(f"{self.url}/events?currentscreenonly=true"))["events"]
        return " ".join(event.get("text", "") for event in events)

    def press(self, button: str) -> None:
        http(f"{self.url}/button/{button}", json.dumps({"action": "press-and-release"}).encode(),
             "application/json")

    def run(self) -> None:
        last = None
        while not self.stop.wait(0.5):
            try:
                text = self.screen()
                if self.APPROVE.search(text):
                    print(f"  [screen] {text} -> approved")
                    self.press("both")
                    last = None
                elif text and text != last and not re.search(r"Processing|Loading|Signing|ready", text):
                    print(f"  [screen] {text}")
                    self.press("right")
                    last = text
            except Exception as e:  # the emulator is busy, or gone
                print(f"  [auto-approve] {e}")
                time.sleep(2)


class Demo:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        transport = TransportClient("hid") if args.hid else TransportClient("tcp", port=args.apdu_port)
        self.client = createClient(transport, chain=Chain.TEST)
        self.fingerprint = self.client.get_master_fingerprint()

        template, n_keys = SHAPES[args.shape]
        self.shrincs_path = f"m/{mr.BIP44_PURPOSE}'/1'/{args.account}'/{mr.KEY_PATH_INDEXES[mr.SCHEME_SHRINCS]}'"
        keys_info = []
        for scheme in SCHEMES[:n_keys]:
            path = f"m/{mr.BIP44_PURPOSE}'/1'/{args.account}'/{mr.KEY_PATH_INDEXES[scheme]}'"
            if scheme == mr.SCHEME_SHRINCS:
                print("Getting the SHRINCS public key (the first time, the device generates it)...")
            start = time.time()
            pubkey = self.client.get_mr_pubkey(scheme, path)
            if scheme == mr.SCHEME_SHRINCS:
                # a stateless signature is about 5.7 times the work of the key generation
                print(f"  got it in {time.time() - start:.1f} seconds")
            keys_info.append(mr.make_key_info(self.fingerprint, path, pubkey))
        self.wallet = WalletPolicy("", template, keys_info)
        self.policy = mr.MrPolicy(template, keys_info)
        self.address = self.policy.address(Chain.TEST)

    def approving(self):
        if self.args.auto_approve and not self.args.hid:
            return AutoApprover(self.args.speculos_url)
        return threading.Lock()  # a context manager that does nothing here

    def cmd_address(self) -> None:
        print(f"Descriptor template: {self.wallet.descriptor_template}")
        for i, key_info in enumerate(self.wallet.keys_info):
            print(f"  @{i}: {key_info}")
        for i, leaf in enumerate(self.policy.leaves()):
            print(f"  leaf {i}: version {leaf.leaf_version:#04x}, script of {len(leaf.script)} bytes")
        with self.approving():
            address = self.client.get_wallet_address(self.wallet, None, 0, 0, self.args.display)
        assert address == self.address, f"The device says {address}, this script {self.address}"
        print(f"Address: {address}")

    def cmd_fund(self) -> None:
        challenge = json.loads(http(f"{FAUCET_API}/challenge"))
        print(f"Solving the proof of work of the faucet ({challenge['bits']} bits)...")
        for nonce in itertools.count():
            digest = hashlib.sha256(f"{challenge['challenge']}:{nonce}".encode()).digest()
            if int.from_bytes(digest, "big") >> (256 - challenge["bits"]) == 0:
                break
        claim = {"address": self.address, "sats": self.args.sats, "challenge": challenge["challenge"],
                 "nonce": str(nonce)}
        result = json.loads(http(f"{FAUCET_API}/claim", json.dumps(claim).encode(), "application/json"))
        print(f"The faucet sent {self.args.sats} sats to {self.address}: {result['txid']}")

    def utxos(self) -> List[dict]:
        if not self.args.txid:
            return json.loads(http(f"{EXPLORER_API}/address/{self.address}/utxo"))

        # The unspent outputs of the given transactions that pay to the address
        script = self.policy.script_pubkey().hex()
        utxos = []
        for txid in self.args.txid:
            tx = json.loads(http(f"{EXPLORER_API}/tx/{txid}"))
            spends = json.loads(http(f"{EXPLORER_API}/tx/{txid}/outspends"))
            for vout, (output, spend) in enumerate(zip(tx["vout"], spends)):
                if output["scriptpubkey"] == script and not spend["spent"]:
                    utxos.append({"txid": txid, "vout": vout, "value": output["value"], "status": tx["status"]})
        return utxos

    def cmd_utxos(self) -> None:
        utxos = self.utxos()
        print(f"Address: {self.address}")
        for utxo in utxos:
            status = "confirmed" if utxo["status"]["confirmed"] else "unconfirmed"
            print(f"  {utxo['txid']}:{utxo['vout']}  {utxo['value']} sats  ({status})")
        print(f"Total: {sum(utxo['value'] for utxo in utxos)} sats in {len(utxos)} outputs")

    def shrincs_state(self, enable: bool = False) -> Optional[mr.ShrincsState]:
        """The state of the stateful signatures of the SHRINCS key of the account, or None if the
        app on the device does not have them."""
        try:
            with self.approving():
                return self.client.mr_shrincs_state(self.shrincs_path, enable)
        except InsNotSupportedError:
            return None

    def cmd_stateful(self) -> None:
        if self.args.enable:
            print("Stateful signing must only be enabled for a key that no other device, and no earlier\n"
                  "installation of the app, has made stateful signatures with: two signatures made with\n"
                  "the same counter break the key. Review and approve on the device...")
        state = self.shrincs_state(self.args.enable)
        if state is None:
            raise SystemExit("The app on the device does not make stateful signatures")
        status = {mr.SHRINCS_STATE_DISABLED: "not enabled: the key signs stateless",
                  mr.SHRINCS_STATE_ENABLED: "enabled",
                  mr.SHRINCS_STATE_DAMAGED: "the record is damaged: the key signs stateless"}[state.status]
        print(f"Stateful signatures of the SHRINCS key at {self.shrincs_path}: {status}")
        if state.status == mr.SHRINCS_STATE_ENABLED:
            print(f"  {state.counter} of {state.capacity} made")
            if state.signs_stateful:
                print(f"  the next one is of {state.next_signature_size()} bytes")
            else:
                print("  none left: the key signs stateless")

    def witness_sizes(self, leaf_index: int, n_inputs: int) -> Tuple[List[List[int]], List[str]]:
        """The sizes of the items of the witness of each input of a spend through a leaf, and the
        kind of SHRINCS signature expected in each ("stateful" or "stateless"; none for an ECC
        leaf). Each stateful signature is a little larger than the one before."""
        info = self.policy.leaves()[leaf_index]
        key = info.leaf.keys[0]
        ecc_size = (mr.SECP256K1_SIGNATURE_SIZE if key.schemes & mr.SCHEME_SECP256K1 else 0) + \
            (mr.P521_SIGNATURE_SIZE if key.schemes & mr.SCHEME_P521 else 0)
        if not key.is_pqc:
            return [[ecc_size, len(info.script), len(info.control_block)]] * n_inputs, []

        state = self.shrincs_state()
        sizes, kinds = [], []
        for i in range(n_inputs):
            if state is not None and state.status == mr.SHRINCS_STATE_ENABLED and \
                    state.counter + i < state.capacity:
                shrincs_size = mr.shrincs_stateful_signature_size(state.counter + i)
                kinds.append("stateful")
            else:
                shrincs_size = mr.SHRINCS_STATELESS_SIGNATURE_SIZE
                kinds.append("stateless")
            sizes.append([ecc_size + shrincs_size + 1, len(info.script), len(info.control_block)])
        return sizes, kinds

    def make_tx(self, utxos: Sequence[dict], outputs: Sequence[Tuple[bytes, int]]) -> CTransaction:
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(COutPoint(int(utxo["txid"], 16), utxo["vout"]), b"", 0xfffffffd) for utxo in utxos]
        tx.vout = [CTxOut(amount, script) for script, amount in outputs]
        tx.wit = CTxWitness()
        return tx

    def cmd_spend(self) -> None:
        utxos = self.utxos()
        if not utxos:
            raise SystemExit(f"No coins found at {self.address}: use the fund command, and wait for the transaction")
        total = sum(utxo["value"] for utxo in utxos)

        if self.args.to:
            version, program = segwit_addr.decode("tb", self.args.to)
            if version is None:
                raise SystemExit("Not a segwit address of this network")
            to_script = bytes([0x50 + version if version else 0, len(program)]) + bytes(program)
        else:
            to_script = self.policy.script_pubkey()

        # The fee, from the size of the transaction with a witness of the size of the real one
        fee_rate = self.args.fee_rate
        if fee_rate is None:
            # the estimate of the explorer can jump on a network with few transactions
            recommended = max(1, json.loads(http(f"{EXPLORER_API}/v1/fees/recommended")).get("fastestFee", 1))
            fee_rate = min(recommended, MAX_FEE_RATE)
            if recommended > MAX_FEE_RATE:
                print(f"The explorer recommends {recommended} sat/vB: using {MAX_FEE_RATE} (see --fee-rate)")
        sizes, shrincs_kinds = self.witness_sizes(self.args.leaf, len(utxos))
        tx = self.make_tx(utxos, [(to_script, 0), (self.policy.script_pubkey(), 0)])
        for input_sizes in sizes:
            witness = CTxInWitness()
            witness.scriptWitness.stack = [bytes(size) for size in input_sizes]
            tx.wit.vtxinwit.append(witness)
        weight = 3 * len(tx.serialize_without_witness()) + len(tx.serialize_with_witness())
        fee = fee_rate * ((weight + 3) // 4)

        amount = self.args.sats if self.args.to and self.args.sats else total - fee
        change = total - fee - amount
        if amount < DUST or change < 0:
            raise SystemExit(f"Not enough coins: {total} sats, and the fee is {fee} sats")
        outputs = [(to_script, amount)]
        if change >= DUST:
            outputs.append((self.policy.script_pubkey(), change))
        else:
            fee += change

        tx = self.make_tx(utxos, outputs)
        psbt = PSBT()
        psbt.version = 0
        psbt.tx = tx
        psbt.inputs = [PartiallySignedInput(0) for _ in utxos]
        psbt.outputs = [PartiallySignedOutput(0) for _ in outputs]
        for psbt_input, utxo in zip(psbt.inputs, utxos):
            psbt_input.witness_utxo = CTxOut(utxo["value"], self.policy.script_pubkey())
            # only the leaf to spend through: the device signs for the leaves that the PSBT has
            self.policy.add_leaf_scripts(psbt_input, [self.args.leaf])

        info = self.policy.leaves()[self.args.leaf]
        print(f"Spending {len(utxos)} outputs ({total} sats) through leaf {self.args.leaf} "
              f"(version {info.leaf_version:#04x}): {amount} sats to "
              f"{self.args.to or 'the same address'}, fee {fee} sats ({fee_rate} sat/vB)")
        if shrincs_kinds:
            print(f"  SHRINCS signatures expected: {', '.join(shrincs_kinds)}")
        print("Review and approve the transaction on the device...")
        start = time.time()
        with self.approving():
            result = self.client.sign_psbt(psbt, self.wallet, None)
        print(f"Signed in {time.time() - start:.0f} seconds")

        tx.wit.vtxinwit = []
        for i in range(len(utxos)):
            signatures = [signature for input_index, signature in result if input_index == i]
            witness = CTxInWitness()
            witness.scriptWitness.stack = self.policy.witness(signatures, self.args.leaf)
            print(f"  input {i}: witness of {[len(item) for item in witness.scriptWitness.stack]} bytes")
            tx.wit.vtxinwit.append(witness)

        tx_hex = tx.serialize_with_witness().hex()
        txid = hashlib.sha256(hashlib.sha256(tx.serialize_without_witness()).digest()).digest()[::-1].hex()
        print(f"Transaction {txid} ({len(tx_hex) // 2} bytes):\n{tx_hex}")
        if self.args.broadcast:
            txid = http(f"{EXPLORER_API}/tx", tx_hex.encode(), "text/plain").decode()
            print(f"Broadcast: https://mempool.shrincsnet.com/tx/{txid}")
        else:
            print("Not broadcast (use --broadcast)")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--hid", action="store_true", help="use a device, not the emulator")
    parser.add_argument("--apdu-port", type=int, default=9999, help="the APDU port of the emulator")
    parser.add_argument("--speculos-url", default="http://127.0.0.1:5000", help="the REST API of the emulator")
    parser.add_argument("--auto-approve", action="store_true", help="approve the screens of the emulator")
    parser.add_argument("--shape", choices=list(SHAPES), default="hybrid_and_ecc")
    parser.add_argument("--account", type=int, default=0)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("address").add_argument("--display", action="store_true")
    commands.add_parser("fund").add_argument("--sats", type=int, default=100_000)
    txid_help = "look for the coins of the address in this transaction (can be repeated)"
    commands.add_parser("utxos").add_argument("--txid", action="append", help=txid_help)
    commands.add_parser("stateful", help="the state of the stateful signatures of the SHRINCS key").add_argument(
        "--enable", action="store_true", help="ask the device to enable them")
    spend = commands.add_parser("spend")
    spend.add_argument("--txid", action="append", help=txid_help)
    spend.add_argument("--leaf", type=int, choices=[0, 1], required=True)
    spend.add_argument("--to", help="the address to pay (default: the address of the account)")
    spend.add_argument("--sats", type=int, help="the amount to pay (default: everything)")
    spend.add_argument("--fee-rate", type=int, help=f"in sat/vB (default: the explorer's estimate, at most {MAX_FEE_RATE})")
    spend.add_argument("--broadcast", action="store_true")
    args = parser.parse_args()

    demo = Demo(args)
    getattr(demo, f"cmd_{args.command}")()


if __name__ == "__main__":
    sys.exit(main())
