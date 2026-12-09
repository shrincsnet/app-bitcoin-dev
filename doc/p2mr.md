# Pay-to-Merkle-Root (P2MR) prototype

> **EXPERIMENTAL.** A prototype for test networks (SHRINCSnet). It follows `doc/p2mr-pqc.md` of
> [shrincsnet/bitcoin-dev](https://github.com/shrincsnet/bitcoin-dev) (branch
> `26-12-08-p2mr-shrincs-p521`), which may still change. The code has not been reviewed.

It works only in the builds for test networks (`COIN=bitcoin_testnet`, addresses `tb1z…`). The
other builds refuse `mr()` wallet policies and `GET_MR_PUBKEY` (see `MR_PROTOTYPE_ENABLED`):
where the proposal is not active, anyone can spend an output with witness version 2.

A P2MR output is `OP_2 <32-byte Merkle root>` (witness version 2, addresses `bc1z…`/`tb1z…`): the
root of a tree of scripts, with no key path. A leaf is spent with the witness
`<signatures…> <script> <control block>`, where the control block is `leaf_version | 1` followed
by the hashes of the Merkle branch. The leaf and branch hashes are those of BIP-341.

| Leaf version | Keys | Key as pushed in the script | `key_version` |
|---|---|---|---|
| `0xc2` (PQC) | SHRINCS | `01 ‖ S` (49 bytes) | `0x01` |
| `0xc2` (PQC) | SHRINCS + P-521 | `03 ‖ S ‖ P` (115 bytes) | `0x03` |
| `0xc2` (PQC) | SHRINCS + P-521 + secp256k1 | `07 ‖ S ‖ P ‖ X` (147 bytes) | `0x07` |
| `0xc4` (ECC) | P-521 | `P` (66 bytes) | `0x00` |
| `0xc4` (ECC) | P-521 + secp256k1 | `P ‖ X` (98 bytes) | `0x06` |

`S` is a SHRINCS public key (48 bytes), `P` an x-only P-521 public key (66 bytes), `X` an x-only
secp256k1 public key (32 bytes).

## Wallet policies

The descriptor template is `mr(TREE)`, in a version 2 wallet policy. `TREE` is a leaf or
`{TREE,TREE}`, at most 8 levels deep; a leaf is one of

    pk_mr(KEY)                     <KEY> OP_CHECKSIG
    multi_mr(k,KEY_1,...,KEY_n)    <KEY_1> OP_CHECKSIG <KEY_2> OP_CHECKSIGADD ... <KEY_n> OP_CHECKSIGADD <k> OP_NUMEQUAL

with `1 <= k <= n <= 16`, and `KEY` is one of

    shrincs(@S)    hybrid(@S,@P)    hybrid(@S,@P,@X)        (PQC leaf version)
    p521(@P)       p521(@P,@X)                              (ECC leaf version)

The keys of a leaf are all of the same leaf version. There are no derivations: a wallet policy
has a single address, the same for every `change` and `address_index`.

Each `@i` is the index of a key information, which is a raw public key in lowercase hex (96, 132
or 64 characters for SHRINCS, P-521 and secp256k1), optionally with its key origin:

    [f5acc2fd/360'/1'/0'/0']<96 hex characters>

A key is *internal* if its fingerprint is the one of the device and the device derives the
same public key at that path. The device signs with a `KEY` only if all the keys in it are
internal.

### Keys of the device

The keys are derived at `m/360'/coin_type'/account'/i'`, like the wallet of
[shrincsnet/bdk-dev](https://github.com/shrincsnet/bdk-dev) does:

| `i` | Scheme | Derivation from the BIP-32 private key `k` at the path |
|---|---|---|
| 0 | SHRINCS | seed = first 48 bytes of `HMAC-SHA512(key = "bdk SHRINCS seed", k)`; stateful tree unbalanced, of depth 16 |
| 1 | P-521 | secret key = `(tagged("P521Schnorr/keygen", 00 ‖ k) ‖ tagged("P521Schnorr/keygen", 01 ‖ k)) mod n` |
| 2 | secp256k1 | `k` itself; the public key is x-only, with no tweak |

### Standard policies

These need no registration, with `@0`, `@1`, `@2` the SHRINCS, P-521 and secp256k1 keys of the
same account, in this order (and no keys that the template does not use):

    mr({pk_mr(PQC_KEY),pk_mr(KEY)})

where `PQC_KEY` is a key of the PQC leaf version, and `KEY` is a key of the ECC leaf version, or
`PQC_KEY` again. Any other policy must be registered; the device registers any policy that has a
key it can sign with. It does not judge the tree (a single leaf, no PQC leaf, ...): what can be
spent, and when, is for consensus to say.

## GET_MR_PUBKEY (INS 0x06)

Returns the public key of the device at a path, with no confirmation.

| Request | Length | |
|---|---|---|
| `scheme` | 1 | `0x01` SHRINCS, `0x02` P-521, `0x04` secp256k1 |
| `n` | 1 | number of steps of the path |
| `path` | 4·n | must be `m/360'/coin_type'/account'/i'`, with `account` and `i` at most 100 |

The response is the public key (48, 66 or 32 bytes). Generating a SHRINCS key takes hundreds of
thousands of hashes; the device keeps the last ones in memory until the app is closed.

## Signing

`SIGN_PSBT` is the same command. All the inputs and outputs with the scriptPubKey of the policy
are internal (so an output to the address of the policy is not shown, as change). The witness
UTXO of each input is required.

The PSBT fields of P2MR are proprietary fields (`0xFC`) with the identifier `p2mr`; in an input:

| Subtype | Key data | Value |
|---|---|---|
| `0x00` | control block | leaf script |
| `0x01` | key as pushed ‖ leaf hash | signature, as in the witness |

For each internal input, the device signs with each of its keys in each leaf *that the input has
the leaf script field of*; if the input has no leaf script fields, it signs for every leaf.
Leaves with the same script are signed for once. Leave in the PSBT only the leaf to spend
through: a stateless SHRINCS signature is a long computation.

The signature of a key is the concatenation of those of its schemes, each one signing the
signature message followed by the signatures before it:

    secp_sig    = BIP340(sighash)                                  (64 bytes)
    p521_sig    = P521Schnorr(sighash ‖ secp_sig)                  (132 bytes)
    shrincs_sig = SHRINCS(sighash ‖ secp_sig ‖ p521_sig)           (5777 bytes; stateless)
    signature   = secp_sig ‖ p521_sig ‖ shrincs_sig ‖ hash_type

`sighash` is the BIP-341 signature message with the BIP-342 extension, with the `key_version` of
the table above. The hash type is the one of `PSBT_IN_SIGHASH_TYPE` (`SIGHASH_DEFAULT` if
missing). For the PQC leaf version it is always appended and it cannot be 0: `SIGHASH_ALL` is
used instead of `SIGHASH_DEFAULT`. For the ECC leaf version it is appended only if it is not
`SIGHASH_DEFAULT`. SHRINCS signatures are always stateless.

A signature does not fit in a response, so it is yielded in parts:

    <0xfffffffd> <input index> <len> <key as pushed ‖ leaf hash> <signature length>
    <0xfffffffc> <input index> <at most 240 bytes of the signature>       (repeated)

where the tags, the input index and the signature length are varints, and `len` is one byte. The
parts of a signature are consecutive. The Python client returns each signature as an
`MrSignature`, and `MrPolicy.witness()` makes the witness of a spend.

BIP-322 messages are signed like transactions, with the same fields.

During the key generation and the signatures of SHRINCS, the device processes its events from
time to time, so that it shows its "Processing..." screen instead of looking frozen.

## Building and testing

With the images of [ledger-app-builder](https://github.com/LedgerHQ/ledger-app-builder), from
the root of the repository:

    # the app for Nano S+ (testnet and signet addresses: tb1z...)
    docker run --rm -v "$PWD":/app -w /app ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest \
        bash -c 'BOLOS_SDK=$NANOSP_SDK make COIN=bitcoin_testnet DEBUG=1'

    # the unit tests (the parser of mr() policies is in test_wallet)
    docker run --rm -v "$PWD":/app -w /app/unit-tests ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:latest \
        bash -c 'cmake -Bbuild -H. && make -C build && CTEST_OUTPUT_ON_FAILURE=1 make -C build test'

    # SHRINCS against the reference implementation, on the host (see unit-tests/shrincs_host)
    make -C unit-tests/shrincs_host quick

The functional tests of P2MR ([tests/test_p2mr.py](../tests/test_p2mr.py)) run the app in the
Speculos emulator, and check its public keys, addresses and signatures with the Python
implementation of the reference node (its `test/functional/test_framework`). They are skipped
if it is not found: set `P2MR_REFERENCE_DIR` to the root of a checkout of the node. In a
container of the dev-tools image with `ragger`, `pytest`, `bip32` and `embit` installed in
`/opt/venv`, and the checkout mounted at `/reference`:

    cd tests && PYTHONPATH=../bitcoin_client P2MR_REFERENCE_DIR=/reference \
        /opt/venv/bin/python -m pytest --device nanosp test_p2mr.py

## On a Nano S+

The app is built for one version of the firmware: the image above builds for API level 27,
which is firmware 1.7.0 of the Nano S+ (`api_levels.json` in the SDK has the table). Build
without `DEBUG=1`, and load the app from the host (a container on macOS cannot reach USB), with
the device unlocked and showing its dashboard:

    pip install ledgerblue "ledgercomm[hid]"
    python -m ledgerblue.runScript --scp --fileName bin/app.apdu --elfFile bin/app.elf

The device asks to allow an unsafe manager, then to install the app. Use a seed that holds
nothing: the app is not reviewed. Then the demo below works with `--hid` instead of the
emulator.

Measured on a Nano S+ with firmware 1.7.0 (2026-12-09): the first `GET_MR_PUBKEY` of a SHRINCS
key takes 14.8 seconds (the key is then kept in RAM until the app exits); a stateless SHRINCS
signature takes 84.5 seconds, with up to 14 seconds between two parts of it; the keys and
signatures of P-521 and secp256k1 take well under a second. The PIN lock of the device must be
longer than a signature: a locked device answers `0x5515` instead of the app.

All the measurements, with the sizes on chain and the transactions, are in
[p2mr-analytics.md](p2mr-analytics.md).

## Demo on SHRINCSnet

[dev-tools/p2mr_demo.py](../dev-tools/p2mr_demo.py) gets the address of an account from the
app, asks the faucet of SHRINCSnet for coins, and spends them through a leaf of the tree, with
the transaction signed by the app. With the emulator running the app (`speculos --model nanosp
--display headless bin/app.elf`, with `SPECULOS_APPNAME="Bitcoin Test:<version>"` in its
environment so that the client library sees the version of the app), in the same container:

    p2mr_demo.py --shape hybrid_secp256k1_and_ecc address
    p2mr_demo.py --shape hybrid_secp256k1_and_ecc fund --sats 1000000
    p2mr_demo.py --shape hybrid_secp256k1_and_ecc --auto-approve spend --leaf 0 --broadcast

`--leaf 0` is the leaf of the PQC leaf version, `--leaf 1` the one of the ECC leaf version.
`spend --txid <txid>` looks for the coins in a transaction instead of asking the explorer for
those of the address. Without `--auto-approve`, approve on the device (or with the buttons that
the emulator serves on its API port).
