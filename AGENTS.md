# Airlock — Agent Entry Point (`AGENTS.md`)

- **Project charter, use cases & Floor:** `.fractal/PROJECT.md`, `.fractal/USE-CASES.md`, `.fractal/FLOOR.md`
- **Executable contracts:** `contracts/README.md`
- **Architecture & audit docs:** `docs/airlock-architecture.md`, `docs/airlock-adversarial-audit.md`
- **Primary `$0` verify commands:**
  ```sh
  cargo test --workspace
  cargo clippy --workspace --all-targets -- -D warnings
  cargo build --release -p airlock-cli
  ./target/release/airlock test-walls examples/mothership.trust.toml
  ```
