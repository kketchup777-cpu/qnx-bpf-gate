# Sealed-SDV / qnx-bpf-gate — host build (macOS arm64 + Linux x86_64/aarch64).
# SPDX-License-Identifier: Apache-2.0
#
# The target build is Makefile.qnx (qcc/clang, aarch64le) — see qnx_build.sh.
# This file is the frozen host build used by eval.sh. It is deliberately plain
# POSIX make with no implicit rules magic, because the same sources are used by
# both builds and we want zero divergence between them.

CC      ?= cc
CSTD    := -std=c99
WARN    := -Wall -Wextra -Werror -Wshadow -Wconversion -Wsign-conversion \
           -Wpointer-arith -Wstrict-prototypes -Wmissing-prototypes \
           -Wcast-qual -Wwrite-strings -Wundef -Wvla
OPT     ?= -O2
SAN     ?=
CFLAGS  := $(CSTD) $(WARN) $(OPT) $(SAN) -I c_gateway/include -D_POSIX_C_SOURCE=200809L
# Header dependency tracking: without -MMD a change to a frozen header silently
# leaves stale objects behind, which is exactly how a fixed verifier can appear
# to still be broken.
CFLAGS  += -MMD -MP
LDFLAGS := $(SAN)

BUILD   := build
SRC     := c_gateway/src
TESTS   := c_gateway/tests

# libsgate carries every platform-neutral object. The POSIX driver is added on
# the host; the QNX driver (sg_gate_qnx.c) is excluded here on purpose and is
# only compiled by Makefile.qnx.
LIB_SRCS := \
	$(SRC)/sg_crc32.c \
	$(SRC)/sg_sha256.c \
	$(SRC)/sg_sha512.c \
	$(SRC)/sg_ed25519.c \
	$(SRC)/sg_sign.c \
	$(SRC)/sg_vm.c \
	$(SRC)/sg_gate.c \
	$(SRC)/sg_io_posix.c

HOST_SRCS := $(LIB_SRCS) $(SRC)/sg_gate_posix.c
LIB_OBJS  := $(LIB_SRCS:$(SRC)/%.c=$(BUILD)/obj/%.o)
HOST_OBJS := $(HOST_SRCS:$(SRC)/%.c=$(BUILD)/obj/%.o)

TEST_BINS := \
	$(BUILD)/test_crypto \
	$(BUILD)/test_vm \
	$(BUILD)/test_gate \
	$(BUILD)/test_frames \
	$(BUILD)/test_conformance \
	$(BUILD)/test_send_parity

.PHONY: all host lib tests sgate selftest clean rust eval golden qnx-static
all: host tests

host: $(BUILD)/sgate $(BUILD)/sgsend

lib: $(BUILD)/libsgate.a

$(BUILD)/obj/%.o: $(SRC)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/libsgate.a: $(LIB_OBJS)
	@mkdir -p $(dir $@)
	ar rcs $@ $(LIB_OBJS)

$(BUILD)/sgate: $(BUILD)/obj/sg_main.o $(HOST_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

# sgsend is portable POSIX C: it only needs posix write/open and the shared
# frame parser, so the host can build the real binary and diff it against the
# reference parser (integration plan C4 acceptance).
#
# sg_main.c owns main(), so it cannot be linked into a second program. We only
# want its sg_parse_frame_line(), so compile it with main() renamed out of the
# way (-Dsg_main=sg_main_unused) and let the linker drop the unreferenced body.
# That keeps ONE parser implementation rather than copying it.
$(BUILD)/obj/sg_main_parser.o: $(SRC)/sg_main.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -DSG_NO_MAIN=1 -Wno-unused-function -c $< -o $@

$(BUILD)/sgsend: $(SRC)/sg_send.c $(BUILD)/obj/sg_main_parser.o $(HOST_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(SRC)/sg_send.c $(BUILD)/obj/sg_main_parser.o $(HOST_OBJS) -o $@

$(BUILD)/test_send_parity: $(TESTS)/test_send_parity.c $(BUILD)/sgsend $(HOST_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(TESTS)/test_send_parity.c $(BUILD)/obj/sg_main_parser.o $(HOST_OBJS) -o $@

$(BUILD)/test_%: $(TESTS)/test_%.c $(HOST_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $< $(HOST_OBJS) -o $@ $(LDFLAGS)

tests: $(TEST_BINS)

selftest: $(BUILD)/sgate $(BUILD)/test_crypto $(BUILD)/test_vm $(BUILD)/test_gate \
          $(BUILD)/test_frames $(BUILD)/test_conformance
	@set -e; for t in test_crypto test_vm test_gate test_frames test_conformance; do \
	  printf '\n== %s ==\n' $$t; ./$(BUILD)/$$t; done
	@printf '\n== sgate selftest ==\n'
	@./$(BUILD)/sgate selftest

# Rust host CLI. Cargo lives in ~/.cargo/bin on a fresh rustup install.
CARGO := $(shell command -v cargo 2>/dev/null || echo $(HOME)/.cargo/bin/cargo)
rust:
	cd rust_cli && $(CARGO) build --release --offline 2>/dev/null || \
	cd rust_cli && $(CARGO) build --release

# Regenerate fixtures/golden_crypto.json from the C implementation. Only run
# deliberately: the golden file is a frozen truth table.
golden: $(BUILD)/gen_golden
	./$(BUILD)/gen_golden > fixtures/golden_crypto.json

$(BUILD)/gen_golden: $(TESTS)/gen_golden.c $(HOST_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $< $(HOST_OBJS) -o $@

# Syntax-check the QNX-only source on the host: proves it is well-formed C99 and
# that every declaration it uses exists, without needing SDP 8.0 present.
qnx-static:
	@# Delegates to Makefile.qnx so there is ONE definition of the QNX syntax
	@# check. Duplicating the command here is how the two drifted apart before
	@# (this copy was missing the stub include path).
	$(MAKE) -f Makefile.qnx check-qnx-static

eval: all rust
	./eval.sh

clean:
	rm -rf $(BUILD)
	cd rust_cli && $(CARGO) clean 2>/dev/null || true

-include $(wildcard $(BUILD)/obj/*.d)
