CARGO ?= cargo
PREFIX ?= /usr/local

.PHONY: all release test clippy clean install

all: dotengram

dotengram: Cargo.toml $(wildcard src/*.rs)
	$(CARGO) build --release
	cp target/release/dotengram ./dotengram

release: dotengram

test: dotengram
	$(CARGO) test --release
	./dotengram security-selftest
	./dotengram ed25519-selftest
	./dotengram audit-selftest
	sh examples/demo_60s.sh ./dotengram

clippy:
	$(CARGO) clippy --all-targets -- -D warnings

install: dotengram
	install -d "$(PREFIX)/bin"
	install -m 755 dotengram "$(PREFIX)/bin/dotengram"

clean:
	$(CARGO) clean
	rm -f dotengram engram
