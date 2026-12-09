## Summary
<!-- Describe what this PR changes and why. Reference task/issue IDs if applicable. -->

## Verification
- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace -- -D warnings`
- [ ] `cargo test --workspace`

## Security Checklist
- [ ] No real secrets, keys, or credentials in code, tests, or docs
- [ ] No `unwrap()` / `expect()` added in non-test code without justification
- [ ] Any new dependencies are Apache-2.0 / MIT compatible
