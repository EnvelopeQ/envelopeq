# ffi

UniFFI facade over `core/`. A small, stable surface: bytes and simple types in and out,
callback interfaces for `KeyProvider` and `ReplayGuard`.

No business logic here; it belongs in `core/`.

**Status: crate skeleton.** Nothing is exported yet; T3.1
([#23](https://github.com/envelopeq/envelopeq/issues/23)) defines the surface. The
`uniffi-bindgen` binary generates the bindings from a built library. It is behind the
`bindgen` feature, so that `uniffi_bindgen` and the crates that only the generator needs (such
as `askama`, `clap` and `cargo_metadata`) stay out of the library. The crates that `uniffi`
needs without `bindgen` stay in, among them `anyhow` and `uniffi_pipeline`, which brings in
`tempfile`. To see whether a crate is in the library or in its build:

```sh
cargo tree --locked -p envelopeq-ffi -e normal,build --target all -i <crate>
```

An "ambiguous" error does not mean that the crate is absent: there is more than one version.
Check each one as `<crate>@<version>`.
