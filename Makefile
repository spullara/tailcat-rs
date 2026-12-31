.DEFAULT_GOAL := build

CARGO ?= cargo
PYTHON ?= python3
WASM_BINDGEN_VERSION := 0.2.127
ifeq ($(OS),Windows_NT)
EXEEXT := .exe
endif
RUST_BIN := $(CURDIR)/target/debug/tailcat$(EXEEXT)

.PHONY: build release test test-transport test-reordering check interop interop-full interop-web web web-dist web-tools tidy

build: ## Build the native Rust CLI and web tools
	$(CARGO) build --locked --all-features --bins

release: ## Build optimized native Rust binaries
	$(CARGO) build --locked --release --all-features --bins

test: ## Run Rust unit and integration tests
	$(CARGO) test --locked --all-features --all-targets

test-transport: ## Check for stream stalls, flood handling, and a minimum speed (optimized build)
	$(CARGO) test --locked --release --test transport -- --include-ignored --test-threads=1 --nocapture
	TS_DEBUG_ALWAYS_USE_DERP=1 $(CARGO) test --locked --release --test transport streams -- --nocapture

test-reordering: release ## Measure direct streams with reordered and lost packets (Linux)
	$(PYTHON) scripts/check-reordering.py

check: ## Check formatting, compiler warnings, and lints
	$(CARGO) fmt --all -- --check
	$(CARGO) clippy --locked --all-features --all-targets -- -D warnings

interop: build ## Compare Rust with a pinned, externally fetched Go implementation
	$(PYTHON) scripts/check-interop.py --binary "$(RUST_BIN)"

interop-full: build ## Run the external implementation's complete CLI compatibility suite
	$(PYTHON) scripts/check-interop.py --binary "$(RUST_BIN)" --full-cli

interop-web: build web-dist ## Also verify the Rust browser against the external implementation
	$(PYTHON) scripts/check-interop.py --binary "$(RUST_BIN)" --web-dist "$(CURDIR)/dist"

web-tools: ## Install the Rust browser build prerequisites
	rustup target add wasm32-unknown-unknown
	$(CARGO) install wasm-bindgen-cli --version $(WASM_BINDGEN_VERSION) --locked

web: ## Build and run the native Rust web demo server
	$(CARGO) run --locked --features web-tools --bin tailcat-web

web-dist: ## Build the Rust/Wasm browser demo into dist/
	$(CARGO) run --locked --features web-tools --bin tailcat-webdist -- -o dist

tidy: ## Resolve native Rust dependency lockfiles
	$(CARGO) generate-lockfile
	$(CARGO) generate-lockfile --manifest-path wasm/Cargo.toml
