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

The descriptor template is `mr({TREE,TREE})`, in a version 2 wallet policy. Each child `TREE`
is a leaf or `{TREE,TREE}`, at most 8 levels deep (a root single-leaf depth-0 tree is rejected
because depth-0 `0xc2`/`0xc4` P2MR outputs are consensus anyone-can-spend); a leaf is one of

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
`PQC_KEY` again. Any other multi-leaf policy must be registered; the device rejects single-leaf (depth-0)
trees as consensus anyone-can-spend, and otherwise registers any policy that has a key it can
sign with.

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
    shrincs_sig = SHRINCS(sighash ‖ secp_sig ‖ p521_sig)           (5777 bytes stateless, 548 to 789 stateful)
    signature   = secp_sig ‖ p521_sig ‖ shrincs_sig ‖ hash_type

`sighash` is the BIP-341 signature message with the BIP-342 extension, with the `key_version` of
the table above. The hash type is the one of `PSBT_IN_SIGHASH_TYPE` (`SIGHASH_DEFAULT` if
missing). For the PQC leaf version it is always appended and it cannot be 0: `SIGHASH_ALL` is
used instead of `SIGHASH_DEFAULT`. For the ECC leaf version it is appended only if it is not
`SIGHASH_DEFAULT`. SHRINCS signatures are stateless, unless the user has enabled stateful
signing for the key: see [Stateful SHRINCS signatures](#stateful-shrincs-signatures-mr_shrincs_state-ins-0x07).

A signature does not fit in a response, so it is yielded in parts:

    <0xfffffffd> <input index> <len> <key as pushed ‖ leaf hash> <signature length>
    <0xfffffffc> <input index> <at most 240 bytes of the signature>       (repeated)

where the tags, the input index and the signature length are varints, and `len` is one byte. The
parts of a signature are consecutive. The Python client returns each signature as an
`MrSignature`, and `MrPolicy.witness()` makes the witness of a spend.

BIP-322 messages are signed like transactions, with the same fields; their SHRINCS signatures
are always stateless.

During the key generation and the signatures of SHRINCS, the device processes its events from
time to time, so that it shows its "Processing..." screen instead of looking frozen.

## Stateful SHRINCS signatures, MR_SHRINCS_STATE (INS 0x07)

A SHRINCS key can sign in two ways, and a verifier accepts both. A *stateless* signature needs
nothing but the key; it is 5777 bytes and takes the device a minute and a half. A *stateful*
signature is made with a one-time key, a leaf of the stateful tree of the SHRINCS key: it is 548
bytes for the first one and 16 or 17 bytes more for each of the next ones, up to 789, and takes
a fraction of the time. The tree of the keys of the device (unbalanced, of depth 16) has 17 leaves, so a key
makes 17 stateful signatures in its life; after that, it signs stateless.

The leaf is chosen by a counter of the stateful signatures that the key has made. **Two
signatures made with the same counter let anyone forge signatures of the key**, and the device
cannot know by itself that a counter was never used: the same seed may be in another device, and
the storage of the app is erased when the app is deleted or updated. So:

- A key signs stateful only after the user has enabled it on the screen of the device, which
  asks to confirm that no other device and no earlier installation of the app has made stateful
  signatures with the key. Do not enable a key again after reinstalling the app, or on a second
  device with the same seed: such a key must sign stateless.
- The counter is kept in the persistent storage of the app. It is recorded as used, and read
  back, before the device signs with it: a signature that is interrupted loses its leaf.
- A key with no record, with a record that fails its check, or with no leaf left signs
  stateless. The host cannot choose the counter, nor ask for a stateful signature.
- Each signature of a transaction by the key takes one leaf: a transaction with three inputs
  takes three. The signature of a message never takes one.
- The app keeps the records of four keys, and never deletes one.

`MR_SHRINCS_STATE` gets the state of a key, and enables it:

| Request | Length | |
|---|---|---|
| `action` | 1 | `0x00` get the state; `0x01` enable stateful signing, then get the state |
| `n` | 1 | number of steps of the path |
| `path` | 4·n | must be `m/360'/coin_type'/account'/0'`, with `account` at most 100 |

| Response | Length | |
|---|---|---|
| `status` | 1 | `0x00` not enabled; `0x01` enabled; `0x02` the record is damaged |
| `counter` | 4 | the stateful signatures that the key has made |
| `capacity` | 4 | the stateful signatures that the key can make in all (17) |

Enabling a key that is enabled changes nothing and asks nothing. The status word is `0x6985` if
the user refuses, and `0xB007` if the key cannot be enabled (a record is damaged, or there is no
room for a new one). In the Python client: `client.mr_shrincs_state(path, enable=False)`.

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
`p2mr_demo.py stateful` shows the state of the stateful signatures of the SHRINCS key of the
account, and `p2mr_demo.py stateful --enable` asks the device to enable them (read the section
above first); the spends through `--leaf 0` are then stateful while the key has leaves left.
`spend --txid <txid>` looks for the coins in a transaction instead of asking the explorer for
those of the address. Without `--auto-approve`, approve on the device (or with the buttons that
the emulator serves on its API port).
