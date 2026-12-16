CC = gcc
CFLAGS ?= -O2 -Wall -Wextra -Wpedantic

PIE_FLAGS = -fPIE -pie
STACK_FLAGS = -Wl,-z,noexecstack
RELRO_FLAGS = -Wl,-z,relro,-z,now
CANARY_FLAGS = -fstack-protector-all
POLICY ?= policy.json

PROGRAMS = build/linecount build/no-pie build/execstack build/partial-relro build/no-canary

.PHONY: all gate functional regressions test experiment clean
all: build/linecount

build/no-pie: PIE_FLAGS = -fno-pie -no-pie
build/execstack: STACK_FLAGS = -Wl,-z,execstack
build/partial-relro: RELRO_FLAGS = -Wl,-z,relro,-z,lazy
build/no-canary: CANARY_FLAGS = -fno-stack-protector

$(PROGRAMS): src/linecount.c Makefile | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $(PIE_FLAGS) $(STACK_FLAGS) \
	    $(RELRO_FLAGS) $(CANARY_FLAGS) -o $@ $< $(LDLIBS)

build:
	mkdir -p $@

functional: $(PROGRAMS)
	python3 tests/test_builds.py BuildTests.test_line_count

gate: build/linecount
	python3 check_hardening.py --policy "$(POLICY)" --html build/release.html $<

regressions: $(PROGRAMS)
	python3 tests/test_builds.py PolicyTests

test: functional gate regressions

experiment: | build
	python3 tests/experiment.py

clean:
	$(RM) -r build
