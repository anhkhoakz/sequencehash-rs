# Repository Guidelines

## Project Overview

`sequencehash` is a Rust 2024 cryptographic library implementing SequenceHash and SequenceMAC according to the [C2SP SequenceHash v1.0.0 specification](https://c2sp.org/sequencehash).

The library is generic over RustCrypto digest implementations. Its core must remain independent of any particular hash algorithm.

Primary engineering priorities, in order:

1. Cryptographic correctness and security.
2. Simplicity and maintainability.
3. Performance and resource efficiency.
4. API stability and usability.
5. Idiomatic Rust and ecosystem compatibility.

Prefer straightforward, well-tested implementations over clever abstractions or premature optimization.

## Project Structure

```text
.
├── .github/
│   └── workflows/        # CI workflows
├── examples/             # Runnable usage examples
├── src/
│   ├── lib.rs             # Public API and crate documentation
│   ├── common.rs          # Encoding, padding, and key derivation
│   └── sequencefunc.rs    # Shared SequenceHash/SequenceMAC construction
├── tests/
│   └── vectors/           # Official C2SP test vectors
├── benches/               # Performance benchmarks, when present
├── Cargo.toml
├── Cargo.lock
├── LICENSE
└── README.md
```

Respect existing module boundaries. Avoid introducing new modules, traits, or abstractions unless they provide a clear architectural benefit.

## Build, Test, and Development

Use the following commands for local verification.

### Build and tests

```bash
cargo check --all-targets --all-features

cargo test --all-features
```

### Formatting and linting

```bash
cargo fmt --all -- --check

cargo clippy --all-targets --all-features -- -D warnings
```

### Documentation

```bash
RUSTDOCFLAGS="-D warnings" cargo doc --all-features --no-deps
```

### Packaging

```bash
cargo package --locked
```

All relevant checks must pass before considering a change complete.

Do not suppress warnings, skip tests, or weaken lint configuration merely to obtain a successful CI run.

## Rust Toolchain and Compatibility

- Edition: Rust 2024.
- Minimum Supported Rust Version (MSRV): Rust 1.88.
- CI must verify both Rust 1.88 and stable.
- Do not use language features or standard library APIs newer than the declared MSRV.
- Check dependency MSRV requirements before upgrading dependencies.
- Preserve `Cargo.lock` consistency and use `--locked` in CI.
- Do not change the declared MSRV without a concrete technical justification.

Prefer stable Rust functionality and standard library APIs over additional dependencies.

## Architecture and Dependencies

The core implementation must depend on digest abstractions rather than a specific hash implementation.

- Use `digest` for `Digest` and `BlockSizeUser` traits.
- Keep concrete hash implementations such as `sha2` in development dependencies when they are only required for tests and examples.
- Keep `zeroize` responsible for wiping sensitive intermediate buffers.
- Avoid unnecessary dependencies and duplicate functionality already available in the standard library or existing crates.

Do not introduce algorithm-specific assumptions into the generic implementation.

Any new digest implementation must satisfy the required trait bounds and preserve the construction's encoding, block-size, and output-size semantics.

## Coding Style

Follow standard Rust conventions and `rustfmt`.

### Naming

- Modules, functions, methods, and variables: `snake_case`.
- Types, traits, and enum variants: `UpperCamelCase`.
- Constants and statics: `SCREAMING_SNAKE_CASE`.

### Implementation principles

- Prefer clear ownership and borrowing.
- Avoid unnecessary allocations, clones, copies, and intermediate buffers.
- Prefer simple control flow and guard clauses where appropriate.
- Avoid deeply nested conditionals.
- Keep functions focused on one responsibility.
- Avoid unnecessary generic parameters and trait bounds.
- Prefer standard library functionality over custom implementations.
- Use iterators when they improve clarity, not merely to replace loops.
- Avoid `unsafe` unless strictly necessary and supported by a demonstrable requirement.
- Avoid unnecessary `Box`, `Arc`, `Mutex`, and heap allocations.
- Use `Result` and existing error types for recoverable failures.
- Avoid `unwrap()`, `expect()`, and `panic!()` in production library code.
- Use `as` for safe widening conversions when appropriate; prefer `TryFrom` for potentially lossy conversions.
- Do not introduce helper functions or abstractions that merely relocate complexity.

Keep comments useful. Explain non-obvious algorithms, invariants, security assumptions, and specification requirements rather than restating the code.

## Cryptographic Correctness

Cryptographic correctness takes precedence over code size, complexity metrics, and benchmark results.

The C2SP SequenceHash specification is the authoritative source for algorithm behavior.

Before modifying cryptographic code:

1. Identify the relevant specification requirement.
2. Understand the existing implementation and its invariants.
3. Determine which test vectors and intermediate values are affected.
4. Preserve compatibility unless an intentional behavior change is required.
5. Verify the implementation against official vectors.

Pay particular attention to:

- `EncodeMSBF` and `EncodeLSBF`.
- Header construction and padding.
- Key and customizer derivation.
- Inner and outer hash processing.
- Item boundaries and length encoding.
- Item counting and overflow behavior.
- Reset and finalization semantics.
- Empty sequences and empty items.
- Different underlying hash block and output sizes.

Never:

- Change the algorithm to improve benchmark results.
- Remove validation to reduce complexity.
- Change byte ordering or length encoding without specification-level justification.
- Introduce secret-dependent behavior without security analysis.
- Claim constant-time behavior without evidence.
- Replace cryptographic primitives without a compelling technical justification.

Any optimization affecting cryptographic processing must preserve all applicable official test vectors.

## Memory Safety and Zeroization

Treat key-derived data and intermediate cryptographic state as sensitive.

Follow these rules:

- Store derived key blocks in `zeroize::Zeroizing` buffers.
- Keep sensitive temporary buffers alive only as long as necessary.
- Explicitly wipe sensitive temporary digest copies when required.
- Preserve zeroization behavior when changing ownership or buffer management.
- Avoid unnecessary copies of keys and derived key material.
- Never log secret keys, intermediate key material, or authentication secrets.

The generic `digest::Digest` trait does not guarantee state zeroization.

Underlying digest implementations must independently support zeroization, and their corresponding features must be enabled by the downstream application.

For example, applications using SHA-2 should explicitly enable the `sha2/zeroize` feature.

Do not document stronger memory-erasure guarantees than the implementation actually provides.

## Error Handling

Use the existing `SequenceError` contract for recoverable errors.

- Preserve error semantics and public error variants.
- Ensure failed operations leave internal state unchanged when required.
- Check counter overflow before mutating hash state.
- Do not silently discard errors.
- Do not introduce panics as substitutes for recoverable errors.

Test boundary conditions, especially maximum item counts and invalid key lengths.

## Performance Optimisation

Do not optimize based on intuition alone.

Use benchmarks and profiling to identify actual bottlenecks before modifying performance-sensitive code.

Prioritize:

1. Avoiding redundant hashing.
2. Reducing unnecessary heap allocations.
3. Reusing existing buffers when ownership permits.
4. Avoiding unnecessary data copies.
5. Improving memory locality when measurable.
6. Reducing redundant initialization and computation.

When modifying performance-sensitive code:

- Establish a reproducible baseline.
- Use release-mode benchmarks.
- Compare before and after under equivalent conditions.
- Test small, medium, and large inputs.
- Measure allocation behavior when relevant.
- Reject changes that add substantial complexity for negligible performance gains.

Never claim a performance improvement without measurement.

Preserve public API behavior and zeroization guarantees when optimizing memory operations.

## Complexity and Maintainability

Prefer genuinely simpler code, not artificially lower complexity metrics.

When reducing complexity:

- Remove redundant conditions and duplicated logic.
- Simplify state transitions.
- Reduce unnecessary nesting.
- Prefer straightforward control flow.
- Preserve meaningful validation and error handling.

Do not:

- Split functions into meaningless helpers.
- Move complexity into macros or hidden abstractions.
- Replace readable logic with obscure iterator chains.
- Remove necessary branches to satisfy a complexity target.
- Sacrifice test coverage or cryptographic guarantees.

When `scc` is used to track complexity, inspect per-file results and identify the actual source of complexity before refactoring.

A lower complexity score is useful only when the implementation also becomes easier to understand and maintain.

## Testing Guidelines

Every behavior change must include appropriate tests.

### Required coverage

- Official C2SP SHA-256 and SHA-512 hash vectors.
- Official C2SP SHA-256 and SHA-512 MAC vectors.
- Intermediate values where relevant.
- Empty sequences and empty items.
- Item boundary preservation.
- Customization string behavior.
- Minimum and oversized MAC keys.
- Reset behavior.
- Counter overflow and state preservation.
- Different digest block sizes and output sizes.

When modifying encoding, padding, key derivation, or finalization, test boundary values explicitly.

Do not replace official test vectors with locally generated expected values.

Use independent reference implementations or official vectors when validating cryptographic changes.

Do not remove existing tests merely because a new implementation passes a narrower test suite.

## Documentation

- Keep crate-level documentation accurate and consistent with the implementation.
- Document all public APIs with rustdoc.
- Provide useful examples for user-facing functionality.
- Document security assumptions and limitations explicitly.
- Update examples when public API behavior changes.
- Keep README, Cargo metadata, and rustdoc consistent.
- Avoid promises about constant-time behavior, zeroization, or performance that cannot be substantiated.

All documentation examples must compile as doctests.

## CI and Release Readiness

CI must validate:

- Rust 1.88 MSRV.
- Latest stable Rust.
- Formatting.
- Compilation across all targets and features.
- Full test suite.
- Clippy with warnings denied.
- Documentation without warnings.
- Package creation with `--locked`.

Before preparing a release:

1. Review the complete Git diff.
2. Verify `Cargo.toml` package metadata and version.
3. Verify `Cargo.lock` consistency.
4. Run the full test and documentation suite.
5. Run `cargo package --locked`.
6. Confirm no unintended files are included in the package.
7. Review breaking changes and dependency changes.
8. Update release notes when appropriate.

Never publish or create release tags unless explicitly requested.

## Commits and Pull Requests

Use Conventional Commits with concise, descriptive subjects.

Examples:

```text
feat: add customizable hash output
fix: preserve state on counter overflow
perf: reduce allocations in key derivation
refactor: simplify header construction
test: expand official vector coverage
docs: clarify digest zeroization requirements
ci: verify MSRV and stable toolchains
chore(release): bump version to 0.2.0
```

Guidelines:

- Keep commits focused on one logical change.
- Describe important behavioral or architectural changes.
- Use `!` and a `BREAKING CHANGE` footer when appropriate.
- Do not mix unrelated formatting, refactoring, and feature work.
- Never commit secrets, temporary benchmark output, or generated build artifacts.

Pull requests should include:

- Summary of the change.
- Technical motivation and relevant trade-offs.
- Compatibility and security implications.
- Tests and verification commands executed.
- Benchmark results when claiming performance improvements.

## Security and Configuration

- Never commit real keys, credentials, tokens, or secrets.
- Use demonstration keys only in examples and tests.
- Production MAC keys must come from a cryptographically secure random number generator.
- Never log authentication secrets or derived key material.
- Review dependency changes for security, licensing, and MSRV implications.
- Do not weaken CI, validation, or zeroization requirements to make changes easier to merge.

## Agent Execution Rules

When asked to modify the repository:

1. Inspect the relevant source code and existing Git state first.
2. Understand existing conventions before proposing architectural changes.
3. Identify the root cause before modifying code.
4. Prefer the smallest change that correctly addresses the problem.
5. Implement the change instead of stopping at recommendations when implementation is requested.
6. Add or update tests for behavior changes.
7. Run the relevant verification commands.
8. Inspect the final diff for regressions and unrelated modifications.
9. Report exactly what changed and which checks passed or failed.

Do not:

- Rewrite working code without a clear justification.
- Invent repository files, benchmark results, or test outcomes.
- Discard existing uncommitted changes.
- Silently change public APIs or security guarantees.
- Claim verification that was not performed.
- Commit, tag, or publish without explicit authorization.

When requirements are ambiguous, inspect the surrounding implementation and use the simplest solution consistent with the existing architecture. Ask for clarification only when an essential decision cannot be established from the repository.
