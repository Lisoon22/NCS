CC = gcc
CFLAGS ?= -O2 -Wall -Wextra -Wpedantic

PIE_FLAGS = -fPIE -pie
STACK_FLAGS = -Wl,-z,noexecstack
RELRO_FLAGS = -Wl,-z,relro,-z,now

PROGRAMS = build/linecount build/no-pie build/execstack build/partial-relro

.PHONY: all gate functional regressions test clean
all: build/linecount

build/no-pie: PIE_FLAGS = -fno-pie -no-pie
build/execstack: STACK_FLAGS = -Wl,-z,execstack
build/partial-relro: RELRO_FLAGS = -Wl,-z,relro,-z,lazy

$(PROGRAMS): src/linecount.c Makefile | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $(PIE_FLAGS) $(STACK_FLAGS) $(RELRO_FLAGS) -o $@ $< $(LDLIBS)

build:
	mkdir -p $@

functional: $(PROGRAMS)
	python3 tests/test_builds.py BuildTests.test_line_count

gate: build/linecount
	python3 check_hardening.py $<

regressions: $(PROGRAMS)
	python3 tests/test_builds.py BuildTests.test_policy

test: functional gate regressions

clean:
	$(RM) -r build

build/linecount: RELRO_FLAGS = -Wl,-z,relro,-z,lazy
