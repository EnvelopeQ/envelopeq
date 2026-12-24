# ffi

UniFFI facade over `core/`. A small, stable surface: bytes and simple types in and out,
callback interfaces for `KeyProvider` and `ReplayGuard`.

No business logic here; it belongs in `core/`.

**Status: crate skeleton.** Nothing is exported yet; T3.1
([#23](https://github.com/envelopeq/envelopeq/issues/23)) defines the surface. The
`uniffi-bindgen` binary generates the bindings from a built library. It is behind the
`bindgen` feature, so that `uniffi_bindgen` and the crates that only it needs (such as
`askama`, `clap` and `cargo_metadata`) stay out of the library. The crates it shares with
`uniffi` stay in, among them `anyhow` and `uniffi_pipeline`, which brings in `tempfile`. To see
whether a crate is in: `cargo tree --locked -p envelopeq-ffi -e normal --target all -i <crate>`.
