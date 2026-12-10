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
- **Stateful signatures:** a key that the user has enabled on the device makes its first 17
  SHRINCS signatures stateful: 548 to 789 bytes instead of 5,777, for about 9,200 hashes
  instead of 1.7 million. An input with SHRINCS alone then weighs 200.75 vB instead of 1,508.
  On the Nano S+ the signature took 0.5 seconds instead of 84.5 (two runs). The 14.8 seconds
  of the key, once each time the app opens, are still there.
- **Size of the app:** the prototype adds 16,896 bytes of flash (+18.4%) and 176 bytes of
  static RAM to the Nano S+ build.
- **On chain:** 20 transactions confirmed on SHRINCSnet, covering all five key types, both
  kinds of `multi_mr` leaf, leaves two levels deep and stateful signatures. Five of them were
  signed by a physical Nano S+: one through an ECC leaf; two with stateless signatures, with
  all three keys and with SHRINCS alone; and two with stateful signatures, with SHRINCS alone
  and with SHRINCS and P-521.

## Time on the device

Timed from the host, over USB, on one Nano S+ with firmware 1.7.0 and the release build.

| Operation                                                    |     Time | Runs |
| ------------------------------------------------------------ | -------: | ---: |
| `GET_MR_PUBKEY`, secp256k1 key                               |    0.2 s |    1 |
| `GET_MR_PUBKEY`, P-521 key                                   |    0.4 s |    1 |
| `GET_MR_PUBKEY`, SHRINCS key, first time after the app opens |   14.8 s |    4 |
| `GET_MR_PUBKEY`, SHRINCS key, again (kept in RAM)            | < 0.01 s |    1 |
| Stateless SHRINCS signature, from its first part to its last |   84.5 s |    2 |
| Whole spend through the PQC leaf, review on screen included  |    108 s |    1 |
| Stateful SHRINCS signature, from its first part to its last  |    0.5 s |    2 |
| P-521 signature of a leaf with SHRINCS and P-521             |    1.3 s |    1 |
| Whole stateful spend, review on screen included              |    7.0 s |    1 |

- The runs of an operation gave the same time, to the tenth of a second.
- The signature of 5,974 bytes arrived in 26 parts. The first came 23.0 seconds after the
  request, which includes the review on the screen. The three longest waits between two parts
  were 14.3 seconds each (12.5 to 13.9 seconds for the signature with SHRINCS alone).
- The spend through the ECC leaf was not timed apart from its review: that call took 95
  seconds, nearly all of it the review.
- The two stateful signatures arrived in 3 parts each, the last one 0.50 and 0.49 seconds
  after the first. With SHRINCS alone, the first part came 0.16 seconds after the approval on
  the screen, which covers the hash of the transaction and the write of the counter to the
  flash, and the call ended 0.70 seconds after the approval. The review took 5 seconds.
- With a P-521 key in the leaf, the first part came 1.49 seconds after the approval and the
  call ended 2.14 seconds after it: the device took 1.3 seconds to answer with the first part,
  which is when it derives the P-521 key and signs with it. That is more than the stateful
  SHRINCS signature takes.
- Each SHRINCS key signs each input once. With stateless signatures, a transaction with N
  inputs spent through a PQC leaf therefore takes about N × 84.5 seconds, and a `multi_mr`
  leaf in which the device holds two SHRINCS keys twice that (estimates: the device has only
  signed transactions with one input and one SHRINCS key).
- The PIN lock of the device has to be longer than the signing time. A locked device answers
  `0x5515`.

## Work behind those times

The SHRINCS module (`src/shrincs`) only computes SHA-256, with its own code. The counts are of
compressions, from the host build of `unit-tests/shrincs_host`; the instruction counts are from
the same module run under emulation of the device's instruction set, built as the app builds
it (`make -C unit-tests/shrincs_host arm`).

| Operation                               | SHA-256 compressions | ARM instructions |      Nano S+ |     Host |
| --------------------------------------- | -------------------: | ---------------: | -----------: | -------: |
| Key generation, unbalanced, depth 16    |              301,225 |           0.73 G |       14.8 s |   0.05 s |
| Stateless signature                     |           ≈1,709,000 |           4.14 G |       84.5 s |   0.30 s |
| Stateful signature, unbalanced, depth 16 |               ≈9,220 |          0.022 G |        0.5 s | 0.0016 s |
| Key generation, balanced, depth 16      |           34,502,143 |                — | ≈28 min est. |    6.3 s |

- The count for a signature varies a little with the message: 1,708,869 to 1,709,034 over
  three messages.
- The device does about 20,300 compressions per second (20,353 during key generation, 20,225
  during the signature), or about 49 million instructions per second.
- A signature is 5.67 times the work of a key generation and took 5.71 times as long, so the
  time is the hashing. The prediction made from the key generation, before the first signature
  on the device, was 14.8 × 5.67 = 84 seconds.
- A stateful signature is 9,155 compressions and one more for each try of the search that the
  one-time signature needs: about 64 tries on average, and 5 to 250 for the 17 signatures of
  the key of the unit tests (9,160 to 9,405 compressions). That is 185 times less work than a
  stateless signature. The prediction for the device was 0.45 seconds; the longest pause of
  the stateful signature on the device, which is its computation, was 0.47 and 0.46 seconds.
- Across six compiler configurations the instruction counts are 0.69 to 0.74 G for the key,
  3.9 to 4.2 G for the stateless signature and 0.021 to 0.023 G for the stateful one. For the
  tree of the device's keys the module uses 872 to 944 bytes of stack for the key, 1,056 to
  1,104 for the stateless signature and 1,064 to 1,208 for the stateful one.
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

With stateful signatures, the size depends on how many the key has made:

| Stateful signature of the key | SHRINCS signature | Input, `shrincs(@S)` | Input, `hybrid(@S,@P)` | Input, `hybrid(@S,@P,@X)` |
| ----------------------------- | ----------------: | -------------------: | ---------------------: | ------------------------: |
| 1st                           |               548 |            200.75 vB |              250.50 vB |                 274.50 vB |
| 2nd                           |               564 |            204.75 vB |              254.50 vB |                 278.50 vB |
| 9th                           |               677 |            233.00 vB |              282.75 vB |                 306.75 vB |
| 16th and 17th                 |               789 |            261.00 vB |              310.75 vB |                 334.75 vB |
| None left: stateless          |             5,777 |          1,508.00 vB |            1,557.75 vB |               1,581.75 vB |

- Each signature is 16 bytes (4 vB) more than the one before, the 9th is 17 more, and the
  17th is as long as the 16th.
- The first stateful input with SHRINCS alone is 7.5 times smaller than the stateless one, and
  3.5 times a taproot key-path input. With all three keys it is 4.8 times a taproot input.
- These sizes give the exact weight of each of the 20 transactions below.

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
| Emulator | ECC leaf, P-521 + secp256k1 (pays the device's wallet)    |   704 |    473 |    884 |   221 |   221 | `714709b82eca8d62e881d9246f1454fa0bc88f8b05d275310243dda9fb709738` |
| Nano S+  | PQC leaf of the `shrincs_only` wallet, SHRINCS            |   707 |  5,964 |  6,246 | 1,562 | 1,605 | `85e6d0f9eef431d5784d76f4183d391fba484aece242fd6be7082ad4f5f50747` |
| Emulator | The same leaf, stateful: 1st signature of the key (548)   |   762 |    735 |  1,017 |   255 |   596 | `090662be701a8adb61214de5da74aafb84ea53367704cf9750af5aa6a831cad8` |
| Emulator | PQC leaf, SHRINCS + P-521 + secp256k1, stateful: 2nd (564) |   763 |  1,046 |  1,328 |   332 | 2,625 | `6c38409e854bc53b297bf657693a5c206305b695b8bc3751cefbbe84794feb2d` |
| Nano S+  | PQC leaf of the `shrincs_only` wallet, stateful: 1st (548) |   813 |    735 |  1,017 |   255 | 63,772 | `348a72b79afc910e365cd24ca4ad9b8afa471a4f9984f308723dd3cc27f5c5da` |
| Emulator | ECC leaf, P-521 (pays the device's wallet)                |   816 |    376 |    787 |   197 |   394 | `d0ce9f0d0e42adabf0f97230ee3ff6b9c71b661b509ed3103256a158c125a9be` |
| Nano S+  | PQC leaf, SHRINCS + P-521, stateful: 2nd (564)            |   817 |    950 |  1,232 |   308 |   702 | `496fc11ca1e88d20282aaeca8a3b7e43f3322c354392e3c242bb8d3b268b24b5` |

Sizes are in bytes and fees in sats. The three spends of the multisig wallet (the last three
rows of block 629) were made with a one-off script; the others with `dev-tools/p2mr_demo.py`.
The emulator starts with an empty storage every time, so it has no memory of the stateful
signatures of an earlier run: this is harmless only because its key is public. The fee of the
transaction of block 813 is 214 sat/vB, the explorer's estimate of that moment, which the demo
took as it was; it now takes at most 10 sat/vB unless `--fee-rate` says otherwise.

## Size of the app

Release builds for the Nano S+ (`COIN=bitcoin_testnet`, without `DEBUG`), both made with the
same builder image.

|                           | `develop` (4a81b95b) | Prototype |       Difference |
| ------------------------- | -------------------: | --------: | ---------------: |
| Flash, code and constants |               91,764 |   108,660 | +16,896 (+18.4%) |
| Static RAM                |                6,380 |     6,556 |             +176 |
| RAM left for the stack    |               34,572 |    34,396 |             −176 |

Sizes are in bytes. Of the 176 bytes of RAM, 168 are the cache of two SHRINCS public keys. Of
the flash, 2,560 bytes are the stateful signatures: the build without them was 106,100 bytes.
They include the 256 bytes of storage of the counters of four keys.

## Tests

| Tests                                                                    | Result |
| ------------------------------------------------------------------------ | ------ |
| C unit tests (`unit-tests`)                                              | 30 of 30 pass |
| `src/shrincs` against the reference implementation, byte for byte        | all checks pass |
| The same under ARM emulation, in six compiler configurations             | all pass |
| P2MR functional tests in Speculos (`tests/test_p2mr.py`)                 | 30 of 30 pass, signatures checked with the reference verifier |
| The app's other functional tests in Speculos                             | 249 pass, 3 skipped |
| A build for mainnet                                                      | refuses `mr()` policies and the export of the keys |

The tests that need `bitcoind` were not run, because the test image does not have it: all of
`test_e2e_*`, and one test of `test_get_wallet_address.py`.

## Not measured

- One device, and two or three runs of each long operation.
- The time to sign through the ECC leaf on the device, apart from the review.
- What the screen shows during the 84.5 seconds. The keep-alive kept the device answering to
  the end of the signature; the display itself was not recorded.
- The peak stack of the whole app on the device. Only the module was measured, under emulation.
- One `SIGN_PSBT` on the device was answered with `0x5515` (locked), and the app had restarted
  before the retry, which worked. The cause was not established. About an hour later the
  device had to generate the SHRINCS key again, so the app had not kept it in RAM in between.
- More than two stateful signatures on the device, and more than one P-521 signature timed.
- That the counter of the device is still there after the app is closed, or the device
  unplugged. It was written and read back (2 of 17) within one run of the app.
- What is left of the counter when the device loses power while it writes it. The app reads
  the record back before it signs, and a record that fails its check makes the key sign
  stateless; this was not tested by cutting the power.
