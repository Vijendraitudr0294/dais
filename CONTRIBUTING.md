# Contributing to DAIS

Thank you for contributing to **DAIS**!

## License & CLA
DAIS is licensed under **Apache-2.0** (`LICENSE`). All contributions must be compatible with Apache-2.0 (allowed dependency licences: MIT, Apache-2.0, BSD-2/3, ISC, Zlib, MPL-2.0, Unicode-DFS). `cargo-deny` enforces dependency licences in CI.

## Development Workflow
1. Read `AGENTS.md`, `PRD.md`, and `ARCHITECTURE.md` before making changes.
2. Keep changes small and focused; reference task and feature IDs in commits (e.g., `T-030 F-16: ...`).
3. Ensure all checks pass before opening a PR:
   ```bash
   cargo fmt --all --check
   cargo clippy --workspace -- -D warnings
   cargo test --workspace
   ```
4. Never commit secrets, real keys, or direct production database URLs. Use environment variables and obviously fake values in tests.
5. Never weaken safety defaults (`shadow` -> `enforce` rules, read-only agent defaults, MCP tool restrictions) to make a test pass.

## Good First Areas
- Additional SQL AST summary templates in `crates/dais-classify/src/summary.rs`
- Additional incident-replay scenarios in `bench/scenarios/`
- Fuzz targets in `crates/dais-classify/fuzz/`
- Provider backup health checks in `crates/dais-scan/src/lib.rs`
