/*
  Host driver of the internals of src/shrincs, for test_shrincs_host.py.

  It includes shrincs.c, to reach its static functions, so that the building blocks can be
  compared one by one with those of the reference implementation: this is what localizes a
  mismatch that the tests of the public API (shrincs_host.c) can only detect.

  It reads one command per line on stdin and answers each with one line of hex:

    sha256 <chunk> <data>                          SHA-256 of data, absorbed chunk bytes at a time
    digest <seed> <pubkey> <msg>                   randomizer R (16 bytes) || H_msg_sl digest (32)
    sf_digest <seed> <pubkey> <height> <index> <msg>            R of PRF_msg_sf || H_msg_sf digest
    wots_tw_pk <seed> <layer> <tree> <keypair>     wots_tw_pubkey_gen
    wots_c_pk <seed> <height> <index> <bal> <dep>  wots_c_pubkey_gen
    wots_c_grind <seed> <height> <index> <digest>  wots_c_grind_to_constant_sum: counter (2 bytes)
                                                   || the hash that gives the chain lengths (16),
                                                   or nothing if no counter does
    xmss_node <seed> <layer> <tree> <index> <height>            xmss_node
    fors_node <seed> <tree> <keypair> <index> <height>          fors_node (layer 0)
    fxmss_root <seed> <balanced> <depth>           fxmss_node of the root
    fxmss_sibling <seed> <balanced> <depth> <leaf_depth> <leaf_index> <level>
                                                   fxmss_node of a node of an authentication path
    sf_leaf <shape> <depth> <state_ctr>            shrincs_stateful_signature_size (4 bytes)
                                                   || 0, 1 or 2: the structure is valid, invalid,
                                                   or valid but not supported
                                                   || shrincs_sf_leaf_select (unless the structure
                                                   is invalid): 1 || height || index (8 bytes),
                                                   or ten zero bytes if there is no leaf

  Byte strings are in hex, an empty one is written "-"; numbers are in decimal.
*/

#include <stdio.h>
#include <stdlib.h>

#include "../../src/shrincs/shrincs.c"

#define MAX_DATA (1 << 16)
#define MAX_ARGS 8

static int hex_nibble(char ch) {
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f') {
        return ch - 'a' + 10;
    }
    return -1;
}

static long hex_decode(const char *hex, uint8_t *out, size_t max) {
    size_t n = strlen(hex);

    if (strcmp(hex, "-") == 0) {
        return 0;
    }
    if (n % 2 != 0 || n / 2 > max) {
        return -1;
    }
    for (size_t i = 0; i < n / 2; i++) {
        const int hi = hex_nibble(hex[2 * i]);
        const int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (uint8_t) (hi * 16 + lo);
    }
    return (long) (n / 2);
}

static void print_hex(const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        printf("%02x", data[i]);
    }
}

static void fail(const char *why) {
    fprintf(stderr, "shrincs_internals: %s\n", why);
    exit(2);
}

static void get_seed(const char *hex, uint8_t seed[SHRINCS_SEED_SIZE]) {
    if (hex_decode(hex, seed, SHRINCS_SEED_SIZE) != SHRINCS_SEED_SIZE) {
        fail("bad seed");
    }
}

// Prints a 16-byte value held as four big-endian words.
static void print_node(const uint32_t *node) {
    uint8_t bytes[SHR_N];

    store_be_words(bytes, node, SHR_NW);
    print_hex(bytes, sizeof(bytes));
}

int main(void) {
    static char line[2 * MAX_DATA + 512];
    static uint8_t data[MAX_DATA];
    uint32_t stack[64 * SHR_NW];

    while (fgets(line, sizeof(line), stdin) != NULL) {
        char *args[MAX_ARGS];
        int nargs = 0;
        uint8_t seed[SHRINCS_SEED_SIZE];
        uint32_t node[SHR_NW];
        shr_ctx_t c;

        for (char *tok = strtok(line, " \n"); tok != NULL && nargs < MAX_ARGS;
             tok = strtok(NULL, " \n")) {
            args[nargs++] = tok;
        }
        if (nargs == 0) {
            continue;
        }

        if (strcmp(args[0], "sha256") == 0 && nargs == 3) {
            sha256_stream_t s;
            uint32_t w[16];
            uint8_t out[32];
            const size_t chunk = (size_t) strtoul(args[1], NULL, 10);
            const long len = hex_decode(args[2], data, sizeof(data));

            if (len < 0 || chunk == 0) {
                fail("bad sha256 arguments");
            }
            stream_init(&s);
            for (size_t off = 0; off < (size_t) len; off += chunk) {
                const size_t n = (size_t) len - off < chunk ? (size_t) len - off : chunk;
                stream_update(&s, w, data + off, n);
            }
            stream_final(&s, w);
            store_be_words(out, s.h, 8);
            print_hex(out, sizeof(out));
        } else if (strcmp(args[0], "digest") == 0 && nargs == 4) {
            uint8_t pubkey[SHRINCS_PUBKEY_SIZE];
            uint8_t randomizer[SHR_N];
            uint8_t digest[32];
            long len;

            get_seed(args[1], seed);
            if (hex_decode(args[2], pubkey, sizeof(pubkey)) != SHRINCS_PUBKEY_SIZE) {
                fail("bad pubkey");
            }
            len = hex_decode(args[3], data, sizeof(data));
            if (len < 0) {
                fail("bad msg");
            }
            ctx_init(&c, seed, NULL, NULL);
            message_digest(&c,
                           seed + SHR_N,
                           pubkey,
                           NULL,
                           len == 0 ? NULL : data,
                           (size_t) len,
                           randomizer,
                           digest);
            print_hex(randomizer, sizeof(randomizer));
            print_hex(digest, sizeof(digest));
        } else if (strcmp(args[0], "sf_digest") == 0 && nargs == 6) {
            uint8_t pubkey[SHRINCS_PUBKEY_SIZE];
            uint8_t randomizer[SHR_N];
            uint8_t digest[32];
            uint8_t leaf[SHR_LEAF_SIZE];
            const uint64_t index = strtoull(args[4], NULL, 10);
            long len;

            get_seed(args[1], seed);
            if (hex_decode(args[2], pubkey, sizeof(pubkey)) != SHRINCS_PUBKEY_SIZE) {
                fail("bad pubkey");
            }
            len = hex_decode(args[5], data, sizeof(data));
            if (len < 0) {
                fail("bad msg");
            }
            leaf[0] = (uint8_t) strtoul(args[3], NULL, 10);
            put_be32(leaf + 1, (uint32_t) (index >> 32));
            put_be32(leaf + 5, (uint32_t) index);
            ctx_init(&c, seed, NULL, NULL);
            message_digest(&c,
                           seed + SHR_N,
                           pubkey,
                           leaf,
                           len == 0 ? NULL : data,
                           (size_t) len,
                           randomizer,
                           digest);
            print_hex(randomizer, sizeof(randomizer));
            print_hex(digest, sizeof(digest));
        } else if (strcmp(args[0], "wots_tw_pk") == 0 && nargs == 5) {
            get_seed(args[1], seed);
            ctx_init(&c, seed, NULL, NULL);
            c.adrs_height = (uint8_t) strtoul(args[2], NULL, 10);
            c.adrs_index = strtoull(args[3], NULL, 10);
            wots_pubkey_gen(&c, false, (uint32_t) strtoul(args[4], NULL, 10), node);
            print_node(node);
        } else if (strcmp(args[0], "wots_c_pk") == 0 && nargs == 6) {
            get_seed(args[1], seed);
            ctx_init(&c, seed, NULL, NULL);
            c.fx_balanced = (uint8_t) strtoul(args[4], NULL, 10);
            c.fx_depth = (uint8_t) strtoul(args[5], NULL, 10);
            tree_leaf(&c,
                      SHR_TREE_FXMSS,
                      (uint32_t) strtoul(args[2], NULL, 10),
                      strtoull(args[3], NULL, 10),
                      node);
            print_node(node);
        } else if (strcmp(args[0], "wots_c_grind") == 0 && nargs == 5) {
            uint8_t digest[32];
            int32_t counter;

            get_seed(args[1], seed);
            if (hex_decode(args[4], digest, sizeof(digest)) != (long) sizeof(digest)) {
                fail("bad digest");
            }
            ctx_init(&c, seed, NULL, NULL);
            c.adrs_height = (uint8_t) strtoul(args[2], NULL, 10);
            c.adrs_index = strtoull(args[3], NULL, 10);
            counter = wots_c_grind(&c, digest, node);
            if (counter >= 0) {
                printf("%04x", (unsigned) counter);
                print_node(node);
            }
        } else if (strcmp(args[0], "xmss_node") == 0 && nargs == 6) {
            const uint32_t height = (uint32_t) strtoul(args[5], NULL, 10);

            get_seed(args[1], seed);
            ctx_init(&c, seed, NULL, NULL);
            c.adrs_height = (uint8_t) strtoul(args[2], NULL, 10);
            c.adrs_index = strtoull(args[3], NULL, 10);
            treehash(&c,
                     SHR_TREE_XMSS,
                     0,
                     height,
                     (uint32_t) strtoul(args[4], NULL, 10) << height,
                     stack,
                     node);
            print_node(node);
        } else if (strcmp(args[0], "fors_node") == 0 && nargs == 6) {
            const uint32_t height = (uint32_t) strtoul(args[5], NULL, 10);

            get_seed(args[1], seed);
            ctx_init(&c, seed, NULL, NULL);
            c.adrs_height = 0;
            c.adrs_index = strtoull(args[2], NULL, 10);
            c.fors_keypair = (uint32_t) strtoul(args[3], NULL, 10);
            treehash(&c,
                     SHR_TREE_FORS,
                     0,
                     height,
                     (uint32_t) strtoul(args[4], NULL, 10) << height,
                     stack,
                     node);
            print_node(node);
        } else if (strcmp(args[0], "fxmss_root") == 0 && nargs == 4) {
            get_seed(args[1], seed);
            ctx_init(&c, seed, NULL, NULL);
            c.fx_balanced = (uint8_t) strtoul(args[2], NULL, 10);
            c.fx_depth = (uint8_t) strtoul(args[3], NULL, 10);
            if (c.fx_balanced != 0) {
                // Any depth: the treehash is not limited, only the stack bxmss_root gives it.
                treehash(&c,
                         SHR_TREE_FXMSS,
                         (uint32_t) SHR_FXMSS_HEIGHT - c.fx_depth,
                         c.fx_depth,
                         0,
                         stack,
                         node);
            } else {
                uxmss_node(&c, 0, node);
            }
            print_node(node);
        } else if (strcmp(args[0], "fxmss_sibling") == 0 && nargs == 7) {
            get_seed(args[1], seed);
            ctx_init(&c, seed, NULL, NULL);
            c.fx_balanced = (uint8_t) strtoul(args[2], NULL, 10);
            c.fx_depth = (uint8_t) strtoul(args[3], NULL, 10);
            fxmss_sibling(&c,
                          (uint32_t) strtoul(args[4], NULL, 10),
                          strtoull(args[5], NULL, 10),
                          (uint32_t) strtoul(args[6], NULL, 10),
                          stack,
                          node);
            print_node(node);
        } else if (strcmp(args[0], "sf_leaf") == 0 && nargs == 4) {
            const uint8_t shape = (uint8_t) strtoul(args[1], NULL, 10);
            const uint8_t depth = (uint8_t) strtoul(args[2], NULL, 10);
            const uint64_t state_ctr = strtoull(args[3], NULL, 10);
            const int status = fxmss_check_structure(shape, depth);
            uint8_t out[4 + 1 + 1 + 1 + 8] = {0};
            uint32_t leaf_depth = 0;
            uint64_t leaf_index = 0;

            put_be32(out, (uint32_t) shrincs_stateful_signature_size(shape, depth, state_ctr));
            out[4] = (uint8_t) -status;
            // The leaf is selected for the structures that this build does not support too:
            // only the public functions refuse them.
            if (status != SHRINCS_ERR_INVALID_STRUCTURE &&
                fxmss_leaf_select(shape, depth, state_ctr, &leaf_depth, &leaf_index)) {
                out[5] = 1;
                out[6] = (uint8_t) (SHR_FXMSS_HEIGHT - leaf_depth);
                put_be32(out + 7, (uint32_t) (leaf_index >> 32));
                put_be32(out + 11, (uint32_t) leaf_index);
            }
            print_hex(out, sizeof(out));
        } else {
            fail("unknown command");
        }
        printf("\n");
    }
    return 0;
}
