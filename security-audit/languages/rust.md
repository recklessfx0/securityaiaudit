# Rust

Memory safety ≠ app security. Audit `unsafe`, logic, deps, and panics.
## Sink grep
`unsafe\b|transmute|from_raw_parts|get_unchecked|MaybeUninit|ptr::|extern "C"|#\[no_mangle\]|\.unwrap\(\)|\.expect\(|panic!|unreachable!|as u(8|16|32|64|size)|Command::new|sh -c|format!\(.*(SELECT|INSERT)|sqlx::query\(&|reqwest.*danger_accept_invalid|rand::(thread_rng|random)|md5::|sha1::|serde.*(untagged|flatten)|std::fs|Path::new\(|join\(`
## Patterns
`unsafe` blocks soundness (every one needs a justification/SAFETY comment; check FFI boundaries, lifetime/aliasing assumptions); **panics as DoS** (`unwrap` on attacker input, slice indexing, integer overflow wraps in release, division by zero, unbounded allocation `Vec::with_capacity(n)` from input); path traversal with `Path::join` (absolute path replaces base); SQL built with `format!`; `danger_accept_invalid_certs`; `rand` non-crypto vs `OsRng`/`getrandom`; async cancellation-safety & lock poisoning; deserialisation with `serde` `deny_unknown_fields` + size limits; supply chain (`build.rs`, proc-macros run arbitrary code at build).
## Tools
`cargo audit` · `cargo deny check` · `cargo clippy -- -D warnings -W clippy::pedantic` · `cargo geiger` (unsafe count) · `cargo miri test` (UB) · `cargo fuzz` / `proptest` · `cargo vet`/`cargo crev` · `semgrep --config p/rust`.
