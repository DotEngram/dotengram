CC ?= cc
CFLAGS_COMMON = -std=c11 -O3 -Wall -Wextra -Werror
LDFLAGS = -lm -pthread

UNAME_S := $(shell uname -s 2>/dev/null || echo Linux)
ifeq ($(UNAME_S),Darwin)
  LIB_EXT = dylib
  SHARED_FLAGS = -dynamiclib -fPIC
else
  LIB_EXT = so
  SHARED_FLAGS = -shared -fPIC
endif

LIB_TARGET = libengram.$(LIB_EXT)

.PHONY: all portable test asan clean install

all: engram $(LIB_TARGET)

HEADERS = src/engram_os.h src/engram_sec.h src/engram_cli_ops.h src/engram_temporal.h src/engram_norm.h src/engram_import.h src/engram_docbin.h src/engram_capture.h src/engram_ed25519.h src/engram_supersede.h src/engram_audit.h src/engram_fleet.h src/engram_handoff.h src/engram_write_intent.h src/engram_multihop.h src/engram_map.h src/engram_kvec_q8.h src/engram_ivf.h src/engram_contradict.h src/engram_bert_q4.h src/engram_hygiene.h src/engram_doctor.h src/engram_mcp_proto.h include/engram.h

engram: src/engram.c $(HEADERS)
	$(CC) $(CFLAGS_COMMON) -march=native -fopenmp src/engram.c $(LDFLAGS) -o engram

$(LIB_TARGET): src/engram_lib.c $(HEADERS)
	$(CC) $(CFLAGS_COMMON) $(SHARED_FLAGS) -Iinclude src/engram_lib.c $(LDFLAGS) -o $(LIB_TARGET)

portable: src/engram.c src/engram_lib.c $(HEADERS)
	$(CC) $(CFLAGS_COMMON) -DNO_AVX2 -Wpedantic src/engram.c $(LDFLAGS) -o engram
	$(CC) $(CFLAGS_COMMON) $(SHARED_FLAGS) -DNO_AVX2 -Wpedantic -Iinclude src/engram_lib.c $(LDFLAGS) -o $(LIB_TARGET)

test: engram $(LIB_TARGET) tests/test_engram.c $(HEADERS)
	./engram security-selftest
	./engram ed25519-selftest
	./engram audit-selftest
	$(CC) -std=c11 -O2 -Wpedantic -Wall -Wextra -Werror tests/test_engram.c -o test_engram
	./test_engram
	rm -f test_engram
	sh examples/demo_60s.sh ./engram

asan: tests/test_engram.c $(HEADERS)
	$(CC) -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Werror tests/test_engram.c -o test_engram_asan
	./test_engram_asan
	rm -f test_engram_asan

install: engram $(LIB_TARGET)
	install -d "$${PREFIX:-/usr/local}/bin" "$${PREFIX:-/usr/local}/lib" "$${PREFIX:-/usr/local}/include"
	install -m 755 engram "$${PREFIX:-/usr/local}/bin/engram"
	install -m 755 $(LIB_TARGET) "$${PREFIX:-/usr/local}/lib/$(LIB_TARGET)"
	install -m 644 include/engram.h "$${PREFIX:-/usr/local}/include/engram.h"

clean:
	rm -rf engram libengram.so libengram.dylib engram.dll test_engram test_engram_asan sdk/python/__pycache__
