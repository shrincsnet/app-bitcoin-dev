# P2MR prototype: analytics

Measurements of the prototype described in [p2mr.md](p2mr.md), taken on 2026-12-09 on
SHRINCSnet with the "Bitcoin Test" build of the app (version 2.6.0, SDK v27.5.0, API level 27).
Every figure is a measurement unless it is marked as an estimate.

## Headline numbers

- **Time on a Nano S+ (firmware 1.7.0):** 14.8 seconds to generate a SHRINCS public key, and
  84.5 seconds to compute one stateless SHRINCS signature. The keys of P-521 and secp256k1 take
  0.4 and 0.2 seconds.
- **Size on chain:** an input spent through the PQC leaf with all three keys carries a
  signature of 5,974 bytes and weighs 1,582 vB, which is 27.5 times a taproot key-path input and
  12.7 times the same wallet's ECC leaf (124.5 vB).
- **Size of the app:** the prototype adds 14,336 bytes of flash (+15.6%) and 176 bytes of
  static RAM to the Nano S+ build.
- **On chain:** 13 transactions confirmed on SHRINCSnet, covering all five key types, both
  kinds of `multi_mr` leaf and leaves two levels deep. Two of them were signed by a physical
  Nano S+, one through each leaf type.

## Time on the device

Timed from the host, over USB, on one Nano S+ with firmware 1.7.0 and the release build.

| Operation                                                    |     Time | Runs |
| ------------------------------------------------------------ | -------: | ---: |
| `GET_MR_PUBKEY`, secp256k1 key                               |    0.2 s |    1 |
| `GET_MR_PUBKEY`, P-521 key                                   |    0.4 s |    1 |
| `GET_MR_PUBKEY`, SHRINCS key, first time after the app opens |   14.8 s |    2 |
| `GET_MR_PUBKEY`, SHRINCS key, again (kept in RAM)            | < 0.01 s |    1 |
| Stateless SHRINCS signature, from its first part to its last |   84.5 s |    1 |
| Whole spend through the PQC leaf, review on screen included  |    108 s |    1 |

- The signature of 5,974 bytes arrived in 26 parts. The first came 23.0 seconds after the
  request, which includes the review on the screen. The three longest waits between two parts
  were 14.3 seconds each.
- The spend through the ECC leaf was not timed apart from its review: that call took 95
  seconds, nearly all of it the review.
- Each SHRINCS key signs each input once. A transaction with N inputs spent through a PQC leaf
  therefore takes about N × 84.5 seconds, and a `multi_mr` leaf in which the device holds two
  SHRINCS keys twice that (estimates: on the device only one input with one SHRINCS key was
  signed).
- The PIN lock of the device has to be longer than the signing time. A locked device answers
  `0x5515`.

## Work behind those times

The SHRINCS module (`src/shrincs`) only computes SHA-256, with its own code. The counts are of
compressions, from the host build of `unit-tests/shrincs_host`; the instruction counts are from
the same module run under emulation of the device's instruction set, built as the app builds
it (`make -C unit-tests/shrincs_host arm`).

| Operation                               | SHA-256 compressions | ARM instructions |      Nano S+ |   Host |
| --------------------------------------- | -------------------: | ---------------: | -----------: | -----: |
| Key generation, unbalanced, depth 16    |              301,225 |           0.73 G |       14.8 s | 0.05 s |
| Stateless signature                     |           ≈1,709,000 |           4.14 G |       84.5 s | 0.30 s |
| Key generation, balanced, depth 16      |           34,502,143 |                — | ≈28 min est. |  6.3 s |

- The count for a signature varies a little with the message: 1,708,869 to 1,709,034 over
  three messages.
- The device does about 20,300 compressions per second (20,353 during key generation, 20,225
  during the signature), or about 49 million instructions per second.
- A signature is 5.67 times the work of a key generation and took 5.71 times as long, so the
  time is the hashing. The prediction made from the key generation, before the first signature
  on the device, was 14.8 × 5.67 = 84 seconds.
- Across six compiler configurations the instruction counts are 0.69 to 0.74 G for the key and
  3.9 to 4.2 G for the signature, and the module uses 896 to 1,096 bytes of stack.
- The balanced tree is what the app does not use: at the device's rate its key generation
  would take about 28 minutes (estimate).
- While it computes, the app sends a keep-alive to the screen processor every 65,536
  compressions, which is about every 3.2 seconds on the device.

## Size on chain

One input, by leaf. "Witness" is the serialized witness, length prefixes included; "Input" is
the 41 bytes of the input outside the witness plus a quarter of the witness.

| Leaf                           | Signature | Leaf script | Control block | Witness |      Input | Taproot key path |
| ------------------------------ | --------: | ----------: | ------------: | ------: | ---------: | ---------------: |
| ECC, `pk_mr(p521(@P))`         |       132 |          68 |            33 |     237 |  100.25 vB |             1.7× |
| ECC, `pk_mr(p521(@P,@X))`      |       196 |         101 |            33 |     334 |  124.50 vB |             2.2× |
| PQC, `pk_mr(shrincs(@S))`      |     5,778 |          51 |            33 |   5,868 | 1,508.00 vB |           26.2× |
| PQC, `pk_mr(hybrid(@S,@P))`    |     5,910 |         118 |            33 |   6,067 | 1,557.75 vB |           27.1× |
| PQC, `pk_mr(hybrid(@S,@P,@X))` |     5,974 |         150 |            33 |   6,163 | 1,581.75 vB |           27.5× |

- The largest signature is 64 bytes of secp256k1, 132 of P-521, 5,777 of SHRINCS and one byte
  of hash type. The hash type is always there in a PQC leaf, and in an ECC leaf only when it is
  not the default.
- The control block is 33 bytes for a leaf one level deep. Each further level adds 32 bytes,
  which is 8 vB.
- A taproot key-path input is 57.5 vB.
- These sizes give the exact weight of each of the 13 transactions below.

## Transactions

All are confirmed on SHRINCSnet (`https://mempool.shrincsnet.com/tx/<txid>`). Each has one
input. "Emulator" is Speculos with its public test seed. At block 674 the explorer reported the
Tripwire as active and not tripped.

| Signer   | Spent through                                             | Block |   Size | Weight | vsize |   Fee | Transaction |
| -------- | --------------------------------------------------------- | ----: | -----: | -----: | ----: | ----: | ----------- |
| Emulator | ECC leaf, P-521 + secp256k1                               |   626 |    473 |    884 |   221 |   442 | `fb570e5f4ff8ce9953f5519fa97d5e2bf8711ef362c653c651bf96bb1339f827` |
| Emulator | PQC leaf, SHRINCS + P-521 + secp256k1                     |   626 |  6,302 |  6,713 | 1,679 | 3,358 | `02cf2e019205f60c6e7e43869d3ccba976c1e40c78fcb4107b7c1c9847444170` |
| Emulator | PQC leaf, SHRINCS + P-521                                 |   626 |  6,206 |  6,617 | 1,655 | 3,310 | `f14fbee7f32448f6934014cad72bc16e1fe4d898637c689621e1087851b1f9c1` |
| Emulator | PQC leaf, SHRINCS                                         |   626 |  6,007 |  6,418 | 1,605 | 3,210 | `858bb564d8b01f5a628cf05dd2f28cca29ce0637e59179a6134a717153da5463` |
| Emulator | ECC leaf, P-521                                           |   626 |    333 |    615 |   154 |   394 | `03b221a97ccb92d6904d85a6aa01584e2c823e921344707b94366f3adf79baf9` |
| Emulator | PQC leaf of the `shrincs_only` wallet, SHRINCS            |   626 |  5,964 |  6,246 | 1,562 | 3,210 | `72a1064dc8c78819fb8738d931d9eb2744335592f6d36efa7fa16095a4c46b0e` |
| Emulator | ECC leaf, P-521 + secp256k1                               |   629 |    473 |    884 |   221 |   442 | `d157faf69d65f2c3e8abfa59cfae173789e970806562584dd09bf635f4c63fbb` |
| Emulator | ECC `multi_mr`, 2 of 2 (196 and 132 bytes of signature)   |   629 |    676 |  1,087 |   272 |   544 | `0db42fadcddca3f611c449558d501665095b9450e17a01eec3aceebf38b5f008` |
| Emulator | PQC `multi_mr`, 2 of 2, two levels deep (5,778 and 5,910) |   629 | 12,029 | 12,311 | 3,078 | 6,242 | `e7ceaed5817d0c32e4ca27def336f5f796f65e4803b5d47165c74cd1bbd8daa0` |
| Emulator | PQC leaf two levels deep, SHRINCS                         |   629 |  5,996 |  6,278 | 1,570 | 3,226 | `786984af1842d508bed35dca52e1745c3607ae110ab756d61f1dd34158a8b809` |
| Emulator | ECC leaf, P-521 (pays the device's wallet)                |   661 |    376 |    787 |   197 |   197 | `931a6186fb24014c2e88c7095e3f85c9c0b15a50235450054e641960a127b265` |
| Nano S+  | ECC leaf, P-521 + secp256k1                               |   662 |    473 |    884 |   221 |   221 | `3dd89b05452d5998216b4907bdd84d520b733c33632eff2e0970acf23076b2f1` |
| Nano S+  | PQC leaf, SHRINCS + P-521 + secp256k1                     |   663 |  6,259 |  6,541 | 1,636 | 1,679 | `99e7d8454cbeb24384fa879c85fc9c7dad4329b392ff25d01eb1f808dbcdebfb` |

Sizes are in bytes and fees in sats. The three spends of the multisig wallet (the last three
rows of block 629) were made with a one-off script; the others with `dev-tools/p2mr_demo.py`.

## Size of the app

Release builds for the Nano S+ (`COIN=bitcoin_testnet`, without `DEBUG`), both made with the
same builder image.

|                           | `develop` (4a81b95b) | Prototype |       Difference |
| ------------------------- | -------------------: | --------: | ---------------: |
| Flash, code and constants |               91,764 |   106,100 | +14,336 (+15.6%) |
| Static RAM                |                6,380 |     6,556 |             +176 |
| RAM left for the stack    |               34,572 |    34,396 |             −176 |

Sizes are in bytes. Of the 176 bytes of RAM, 168 are the cache of two SHRINCS public keys.

## Tests

| Tests                                                                    | Result |
| ------------------------------------------------------------------------ | ------ |
| C unit tests (`unit-tests`)                                              | 30 of 30 pass |
| `src/shrincs` against the reference implementation, byte for byte        | all checks pass |
| The same under ARM emulation, five cases in six compiler configurations  | all pass |
| P2MR functional tests in Speculos (`tests/test_p2mr.py`)                 | 23 of 23 pass, signatures checked with the reference verifier |
| The app's other functional tests in Speculos                             | 249 pass, 3 skipped |
| A build for mainnet                                                      | refuses `mr()` policies and the export of the keys |

The tests that need `bitcoind` were not run, because the test image does not have it: all of
`test_e2e_*`, and one test of `test_get_wallet_address.py`.

## Not measured

- One device and one run of each long operation: there is no spread to report.
- The time to sign through the ECC leaf on the device, apart from the review.
- What the screen shows during the 84.5 seconds. The keep-alive kept the device answering to
  the end of the signature; the display itself was not recorded.
- The peak stack of the whole app on the device. Only the module was measured, under emulation.
- One `SIGN_PSBT` on the device was answered with `0x5515` (locked), and the app had restarted
  before the retry, which worked. The cause was not established.
- Stateful SHRINCS signatures, which the prototype does not make.
