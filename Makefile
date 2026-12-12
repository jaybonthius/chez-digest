SCHEME ?= scheme
CAP ?=
TEST_DIR ?= ../chez-test
LEVEL ?= 2
OBJ := build/o$(LEVEL)
DEPENDENCIES := $(TEST_DIR)/build/obj/src
LIBDIRS := src::$(OBJ)/src:tests/lib::$(OBJ)/tests/lib:$(DEPENDENCIES)
TESTS := $(sort $(wildcard tests/*-test.sps))

.PHONY: deps build test bench differential clean $(TESTS:%=run/%)

deps:
	$(MAKE) -C $(TEST_DIR) SCHEME=$(SCHEME) CAP='$(CAP)' build

# Phony so that Chez, which tracks what each object was built against,
# decides what is stale.
build:
	$(CAP) $(SCHEME) -q --libdirs $(DEPENDENCIES) --script build.ss $(LEVEL) $(OBJ)

# chez-test reports a failure on standard error and still exits 0, so a test
# file that writes there fails. OpenSSL reads its configuration when
# libcrypto loads, so a test of a libcrypto that lacks algorithms runs under
# the .cnf file named after it.
test: $(TESTS:%=run/%)

$(TESTS:%=run/%): run/%: build
	@err=$$(mktemp); \
	$(if $(wildcard $(*:.sps=.cnf)),OPENSSL_CONF=$(*:.sps=.cnf)) \
	$(CAP) $(SCHEME) --libdirs '$(LIBDIRS)' --program ./$(OBJ)/$(*:.sps=.so) 2> $$err; \
	status=$$?; cat $$err >&2; \
	if [ $$status -ne 0 ] || [ -s $$err ]; then rm -f $$err; echo "FAIL $*" >&2; exit 1; fi; \
	rm -f $$err

# Each figure comes from processes of its own, at optimize-level 2 and 3;
# level 3 removes Chez's safety checks, so the two show what they cost.
bench:
	$(MAKE) build LEVEL=2
	$(MAKE) build LEVEL=3
	$(CAP) $(SCHEME) -q --script bench/run.ss $(SCHEME)

differential: build
	$(CAP) $(SCHEME) --libdirs '$(LIBDIRS)' --program ./$(OBJ)/tests/differential.so

clean:
	rm -rf build
