.DEFAULT_GOAL := build

SHELL := /bin/bash
.SHELLFLAGS := -euo pipefail -c

ARCH=$(shell uname -m)

LIBBPF_VERSION := 1.5.0
LIBBPF_URL := https://github.com/libbpf/libbpf/archive/refs/tags/v$(LIBBPF_VERSION).tar.gz

# Specifies a list of build flags
TAGS ?=

BPF_DIR := internal/ebpf
BPF_OUT := $(BPF_DIR)/bpf
BPF_SOURCE_DIR := $(BPF_DIR)/c
BPF_DEPS := $(shell find $(BPF_SOURCE_DIR) -type f)

LIBBPF_INCLUDE := $(BPF_DIR)/c/include/bpf
LIBBPF_STAMP := $(LIBBPF_INCLUDE)/.libbpf-$(LIBBPF_VERSION)

CLANG ?= clang
CLANG_FORMAT ?= clang-format
GO ?= go
GOFMT ?= gofmt
BPFTOOL ?= bpftool
LLVM_READELF ?= llvm-readelf
LLVM_OBJCOPY ?= llvm-objcopy

BPF_CFLAGS := \
	-I./$(BPF_SOURCE_DIR) \
	-I./$(BPF_SOURCE_DIR)/include \
	-O2 \
	-g \
	-D__TARGET_ARCH_x86

CLANG_FORMAT_FILES := $(shell find $(BPF_SOURCE_DIR) \
	-path '$(BPF_SOURCE_DIR)/include/bpf' -prune -o \
			-name 'vmlinux.h' -prune -o \
			-type f \( -name '*.c' -o -name '*.h' \) -print)

.PHONY: libbpf-headers
libbpf-headers: $(LIBBPF_STAMP)
$(LIBBPF_STAMP):
	@mkdir -p $(LIBBPF_INCLUDE)
	@echo "Fetching libbpf v$(LIBBPF_VERSION) headers..."
	curl -sL $(LIBBPF_URL) -o /tmp/libbpf-$(LIBBPF_VERSION).tar.gz
	tar -xzf /tmp/libbpf-$(LIBBPF_VERSION).tar.gz \
			-C /tmp \
			libbpf-$(LIBBPF_VERSION)/src/bpf_helpers.h \
			libbpf-$(LIBBPF_VERSION)/src/bpf_helper_defs.h \
			libbpf-$(LIBBPF_VERSION)/src/bpf_core_read.h \
			libbpf-$(LIBBPF_VERSION)/src/bpf_tracing.h \
			libbpf-$(LIBBPF_VERSION)/src/bpf_endian.h
	cp /tmp/libbpf-$(LIBBPF_VERSION)/src/bpf_*.h $(LIBBPF_INCLUDE)/
	rm -rf /tmp/libbpf-$(LIBBPF_VERSION)*
	touch $(LIBBPF_STAMP)

# Build all eBPF programs
BPF_SOURCES := $(shell find $(BPF_SOURCE_DIR) -type f -name '*.bpf.c')
BPF_NAMES := $(patsubst $(BPF_SOURCE_DIR)/%.bpf.c,%,$(BPF_SOURCES))
BPF_OBJECTS := $(foreach name,$(BPF_NAMES),$(BPF_OUT)/$(name).o)

PROBE_OBJECT := $(BPF_OUT)/probe.o

.PHONY: ebpf
ebpf: $(PROBE_OBJECT) libbpf-headers

.INTERMEDIATE: $(BPF_OBJECTS)

$(BPF_OUT)/%.o: $(BPF_SOURCE_DIR)/%.bpf.c $(BPF_DEPS)
	@mkdir -p $(dir $@)
	$(CLANG) \
		-target bpf \
		-Wno-missing-declarations \
		$(BPF_CFLAGS) \
		-c $< \
		-o $@

$(PROBE_OBJECT): $(BPF_OBJECTS) Makefile
	$(BPFTOOL) gen object $@ $(filter %.o,$^)
# Because cilium/ebpf loader doesn't understand STB_WEAK bindings
# we need to globalize all map symbols after object generation
		@maps_idx=$$($(LLVM_READELF) -S --wide $@ | \
			sed -n 's/^ *\[ *\([0-9][0-9]*\)\] \.maps .*/\1/p'); \
		syms=$$($(LLVM_READELF) -s --wide $@ | \
			awk -v idx="$$maps_idx" '$$5=="WEAK" && $$7==idx {print $$8}'); \
		echo "globalizing: $$syms"; \
		flags=""; \
		for s in $$syms; do flags="$$flags --globalize-symbol=$$s"; done; \
		if [ -n "$$flags" ]; then $(LLVM_OBJCOPY) $$flags $@; fi; \
		if $(LLVM_READELF) -s --wide $@ | awk '$$5=="WEAK" {f=1} END {exit !f}'; then \
			echo "error: weak symbols remain in $@" >&2; exit 1; \
		fi

ifeq ($(strip $(TAGS)),)
BUILD_TAGS :=
else
BUILD_TAGS := -tags $(TAGS)
endif

.PHONY: vmlinux
vmlinux:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $(BPF_DIR)/c/definitions/$(ARCH)/vmlinux.h

.PHONY: build
build:
	$(GO) build $(BUILD_TAGS) -o ./cmd/fibratus/fibratus ./cmd/fibratus/

.PHONY: fmt
fmt:
	$(GOFMT) -e -s -l -w pkg cmd internal
	$(CLANG_FORMAT) -i --style=file $(CLANG_FORMAT_FILES)

.PHONY: test
test:
	$(GO) test ./internal/ebpf ./internal/bootstrap ./pkg/event ./pkg/ps ./pkg/api ./pkg/util/signals ./pkg/filter ./pkg/rules

.PHONY: clean
clean:
	rm -f cmd/fibratus/fibratus
