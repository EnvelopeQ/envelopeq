# EnvelopeQ for Android (Kotlin)

The Kotlin binding: the Rust core behind [UniFFI](https://mozilla.github.io/uniffi-rs),
packaged as Android libraries.

**Status: build side only.** The library builds for every ABI below and loads on a device,
but there is no API yet. `EnvelopeClient`, `EnvelopeException` and the conformance run come
in a follow-up of [T3.2](https://github.com/envelopeq/envelopeq/issues/24). Nothing is
published to Maven.

## Modules

- `envelopeq` - the hand-written Kotlin API, with `explicitApi()`. Empty for now, except for
  the smoke test.
- `envelopeq-uniffi` - `libenvelopeq_ffi.so` for `arm64-v8a`, `armeabi-v7a`, `x86` and
  `x86_64`, and the Kotlin code that UniFFI generates for it. A module of its own because the
  generated code does not compile with `explicitApi()`. Do not use it directly. The generated
  code is not committed.

## Build and test

You need JDK 17, the Android SDK 35 with NDK 27.1.12297006, and
[rustup](https://rustup.rs); the Rust version comes from `rust-toolchain.toml` in the
repository root. Once, in this directory:

```sh
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
cargo install --locked cargo-ndk --version 4.1.2
```

```sh
./gradlew assembleRelease verifyAar         # builds the AARs, checks the ABIs and classes
./gradlew test lint ktlintCheck detekt
./gradlew api35DebugAndroidTest             # loads the library on an emulator that Gradle manages
./gradlew connectedDebugAndroidTest         # the same test on a running emulator or a device
```

`api35DebugAndroidTest` is what CI runs. The first run downloads the emulator and an Android 15
image. If it stops on a licence, accept it with
`"$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" --licenses`; the image for Apple silicon has
one of its own.

`-PrustAbis=arm64-v8a` (a comma-separated list) builds only the ABI of your emulator, which
is faster. `verifyAar` always needs all four.

## Dependency checksums

Gradle refuses a dependency or plugin whose SHA-256 is not in
`gradle/verification-metadata.xml`. Only `*-sources.jar` and `*-javadoc.jar` are accepted without
one: an IDE downloads them, and no build uses them.

After a version change, update the file in a clean checkout, with an empty Gradle home, because a
used one hides entries:

```sh
GRADLE_USER_HOME="$(mktemp -d)" ./gradlew --no-daemon -PrustAbis=arm64-v8a \
  --write-verification-metadata sha256 \
  test lint ktlintCheck detekt assembleDebugAndroidTest assembleRelease
```

Then, by hand:

- Remove the entries of the old version. Gradle only adds entries, and an old one stays accepted.
- If the version of `aapt2` changed, add the jars of the other two systems. Gradle records only that
  of the machine it runs on. Take them from
  `https://dl.google.com/dl/android/maven2/com/android/tools/build/aapt2/`,
  compare each with the `.sha1` published next to it, and say in `origin` where the hash comes from.
- Read the diff of the file. Only the changed dependency and what it brings may differ.

Do not turn the check off, with `org.gradle.dependency.verification` or with
`disableDependencyVerification()`.
