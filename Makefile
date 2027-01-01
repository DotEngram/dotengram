CARGO ?= cargo
PREFIX ?= /usr/local

.PHONY: all release test clippy clean install

all: engram

engram:
	$(CARGO) build --release
	cp target/release/engram ./engram

release: engram

test: engram
	$(CARGO) test --release
	./engram security-selftest
	./engram ed25519-selftest
	./engram audit-selftest
	sh examples/demo_60s.sh ./engram

clippy:
	$(CARGO) clippy --all-targets -- -D warnings

install: engram
	install -d "$(PREFIX)/bin"
	install -m 755 engram "$(PREFIX)/bin/engram"

clean:
	$(CARGO) clean
	rm -f engram
