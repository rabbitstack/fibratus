.DEFAULT_GOAL := build

SHELL := /bin/bash
.SHELLFLAGS := -euo pipefail -c

GOLANGCI_LINT_VERSION := v2.9.0
NFPM_VERSION := v2.43.0

# The committed object is byte-compared in CI, and clang encodes its version
# into BTF, so generating with a different major produces a spurious diff.
CLANG_VERSION := 22

LIBBPF_VERSION := 1.5.0
LIBBPF_SHA256 := 53492aff6dd47e4da04ef5e672d753b9743848bdb38e9d90eafbe190b7983c44
LIBBPF_URL := https://github.com/libbpf/libbpf/archive/refs/tags/v$(LIBBPF_VERSION).tar.gz

# The generated object targets x86-64 and the runtime refuses other
# architectures, so building the binary pins the same one.
TARGET_ARCH ?= amd64

# Specifies a list of build flags
TAGS ?=

BPF_DIR := internal/ebpf
BPF_SOURCE_DIR := $(BPF_DIR)/c
BPF_BUILD_DIR := build/ebpf
PROBE_OBJECT := $(BPF_DIR)/bytecode/probe.o

LIBBPF_INCLUDE := $(BPF_SOURCE_DIR)/include/bpf
LIBBPF_STAMP := $(LIBBPF_INCLUDE)/.libbpf-$(LIBBPF_VERSION)
LIBBPF_HEADERS := bpf_helpers bpf_helper_defs bpf_core_read bpf_tracing bpf_endian

CLANG ?= clang
CLANG_FORMAT ?= clang-format
LLVM_READELF ?= llvm-readelf
LLVM_OBJCOPY ?= llvm-objcopy
BPFTOOL ?= bpftool
GO ?= go
GOFMT ?= gofmt

# The BTF line info records the source paths. Making them relative keeps the
# object independent of the location of the checkout.
BPF_CFLAGS := \
	-fdebug-compilation-dir=. \
	-fdebug-prefix-map=$(CURDIR)/= \
	-I./$(BPF_SOURCE_DIR) \
	-I./$(BPF_SOURCE_DIR)/include \
	-O2 \
	-g \
	-Wall \
	-Werror \
	-Wno-missing-declarations \
	-Wno-default-const-init-var-unsafe \
	-D__TARGET_ARCH_x86

BPF_SOURCES := $(sort $(shell find $(BPF_SOURCE_DIR) -type f -name '*.bpf.c'))
BPF_HEADERS := $(shell find $(BPF_SOURCE_DIR) \
	-path '$(BPF_SOURCE_DIR)/include' -prune -o -type f -name '*.h' -print)
BPF_OBJECTS := $(patsubst $(BPF_SOURCE_DIR)/%.bpf.c,$(BPF_BUILD_DIR)/%.o,$(BPF_SOURCES))
BPF_FORMAT_FILES := $(BPF_SOURCES) $(filter-out %/vmlinux.h,$(BPF_HEADERS))

.PHONY: libbpf-headers
libbpf-headers: $(LIBBPF_STAMP)
$(LIBBPF_STAMP):
	@mkdir -p $(LIBBPF_INCLUDE) $(BPF_BUILD_DIR)
	curl -fsSL $(LIBBPF_URL) -o $(BPF_BUILD_DIR)/libbpf.tar.gz
	echo "$(LIBBPF_SHA256)  $(BPF_BUILD_DIR)/libbpf.tar.gz" | sha256sum -c -
	tar -xzf $(BPF_BUILD_DIR)/libbpf.tar.gz -C $(LIBBPF_INCLUDE) --strip-components=2 \
		$(LIBBPF_HEADERS:%=libbpf-$(LIBBPF_VERSION)/src/%.h)
	touch $@

# Each source is compiled on its own and then linked into a single object, so
# the maps are shared by all programs without any pinning or map rewriting.
.PHONY: ebpf
ebpf: check-clang $(PROBE_OBJECT)

$(BPF_BUILD_DIR)/%.o: $(BPF_SOURCE_DIR)/%.bpf.c $(BPF_HEADERS) $(LIBBPF_STAMP) Makefile
	@mkdir -p $(@D)
	$(CLANG) -target bpf $(BPF_CFLAGS) -DBPF_UNIT=$(basename $(notdir $*)) -c $< -o $@

# The maps are declared weak, because every source includes them. The Go loader
# doesn't understand weak bindings, so they are made global after linking.
$(PROBE_OBJECT): $(BPF_OBJECTS)
	@mkdir -p $(@D)
	$(BPFTOOL) gen object $(BPF_BUILD_DIR)/probe.o $^
	@idx=$$($(LLVM_READELF) -S --wide $(BPF_BUILD_DIR)/probe.o | \
		sed -n 's/^ *\[ *\([0-9][0-9]*\)\] \.maps .*/\1/p'); \
	$(LLVM_READELF) -s --wide $(BPF_BUILD_DIR)/probe.o | \
		awk -v idx="$$idx" '$$5 == "WEAK" && $$7 == idx {print $$8}' \
		> $(BPF_BUILD_DIR)/weak.txt
	$(LLVM_OBJCOPY) --globalize-symbols=$(BPF_BUILD_DIR)/weak.txt $(BPF_BUILD_DIR)/probe.o
	@if $(LLVM_READELF) -s --wide $(BPF_BUILD_DIR)/probe.o | \
		awk '$$5 == "WEAK" {f=1} END {exit !f}'; then \
		echo "error: weak symbols remain in the linked object" >&2; exit 1; \
	fi
	cp $(BPF_BUILD_DIR)/probe.o $@

.PHONY: check-clang
check-clang:
	@for tool in $(CLANG) $(LLVM_READELF) $(LLVM_OBJCOPY) $(BPFTOOL); do \
		command -v $$tool >/dev/null 2>&1 || { \
			echo "$$tool not found. Generating the eBPF object needs clang $(CLANG_VERSION), llvm and bpftool."; \
			echo "Versioned llvm packages ship the tools with a version suffix only."; \
			echo "Point the variables at them, e.g. make ebpf LLVM_OBJCOPY=llvm-objcopy-$(CLANG_VERSION)."; \
			exit 1; \
		}; \
	done
	@have=$$($(CLANG) --version | sed -n 's/.*clang version \([0-9]*\).*/\1/p' | head -1); \
	if [ "$$have" != "$(CLANG_VERSION)" ]; then \
		echo "clang $$have found but the committed object was generated with $(CLANG_VERSION)."; \
		echo "Regenerating with another major rewrites the object and fails ebpf-drift."; \
		echo "Point CLANG at the right binary, e.g. make ebpf CLANG=clang-$(CLANG_VERSION)."; \
		exit 1; \
	fi

# Regenerating must be reproducible: same sources and same clang, same bytes.
.PHONY: ebpf-drift
ebpf-drift:
	$(MAKE) -B ebpf
	git diff --exit-code -- $(PROBE_OBJECT)

# Dumps the types of the running kernel. Only needed to pick up new types, as
# the loader relocates field accesses to the kernel it runs on.
.PHONY: vmlinux
vmlinux:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $(BPF_SOURCE_DIR)/definitions/x86_64/vmlinux.h

ifeq ($(strip $(TAGS)),)
BUILD_TAGS :=
else
BUILD_TAGS := -tags $(TAGS)
endif

# Builds from the committed object alone, so a fresh checkout needs no clang
# and no kernel headers. Naming the target pair keeps this buildable from a
# developer machine that is neither, which is the cheapest way to prove it.
.PHONY: build
build:
	GOOS=linux GOARCH=$(TARGET_ARCH) $(GO) build $(BUILD_TAGS) -o ./cmd/fibratus/fibratus ./cmd/fibratus/

.PHONY: fmt
fmt:
	$(GOFMT) -e -s -l -w pkg cmd internal

# Kept apart from fmt, so formatting Go code doesn't require clang-format.
.PHONY: fmt-ebpf
fmt-ebpf:
	$(CLANG_FORMAT) -i --style=file $(BPF_FORMAT_FILES)

TEST_PKGS := \
	./internal/ebpf \
	./internal/app \
	./pkg/api \
	./pkg/config \
	./pkg/event/... \
	./pkg/filter \
	./pkg/probe \
	./pkg/ps \
	./pkg/rules \
	./pkg/rules/action \
	./pkg/util/signals

.PHONY: test
test:
	$(GO) test $(TEST_PKGS)

.PHONY: test-race
test-race:
	$(GO) test -race $(TEST_PKGS)

# Needs a 5.18+ kernel with runtime BTF, and root to load and attach.
.PHONY: test-integration
test-integration:
	$(GO) test -tags integration -count=1 ./internal/ebpf ./pkg/probe

# Narrower than TEST_PKGS on purpose. Packages outside this set carry helpers
# that only Windows reaches, so `unused` reports them on every Linux run and
# there is nothing to fix without moving Windows code around.
LINT_PKGS := \
	./internal/ebpf/... \
	./internal/app/... \
	./pkg/filter/... \
	./pkg/probe/... \
	./pkg/rules/...

.PHONY: lint
lint:
	golangci-lint run $(LINT_PKGS)

VERSION ?= 0.0.0
PKG_DIR := build/pkg
NFPM ?= go run github.com/goreleaser/nfpm/v2/cmd/nfpm@$(NFPM_VERSION)

.PHONY: pkg
pkg: build
	@mkdir -p $(PKG_DIR)
	VERSION=$(VERSION) $(NFPM) package --config build/linux/nfpm.yaml --packager deb --target $(PKG_DIR)
	VERSION=$(VERSION) $(NFPM) package --config build/linux/nfpm.yaml --packager rpm --target $(PKG_DIR)

.PHONY: clean
clean:
	rm -f cmd/fibratus/fibratus
	rm -rf $(PKG_DIR)
