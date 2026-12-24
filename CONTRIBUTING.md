# Contributing to EnvelopeQ

Thanks for helping. EnvelopeQ is security software, so the process is strict.

1. **Open or pick an issue** first, so we can agree on the approach before code.
2. **Branch** from `main`: `feat/<issue>-short-description` (or `fix/`, `chore/`, `docs/`, `spec/`).
3. **Test first.** New behaviour needs a test that would fail without it. Changes to the
   core, FFI or a binding must pass the conformance vectors. Before you push, run
   `scripts/affected --run`: it runs the CI jobs your change touches (needs bash 4.4+, git and
   [yq](https://github.com/mikefarah/yq) v4; the `rust` job also needs Node 24+ with npm, for
   `scripts/conformance rust`; the `repo` job, selected by any change to `scripts/`,
   `impact-map.yml` or the workflows, needs Node 24+ with npm and shellcheck; the `gocheck`
   job, selected by the same changes and by `tools/gocheck/` and `test-vectors/`, needs
   Go 1.27+ and Node 24+ with npm; the `kotlin` job, selected by any change to
   `core/` or `ffi/`, needs JDK 17, the Android SDK and NDK, and cargo-ndk, see
   [bindings/kotlin](bindings/kotlin/README.md); the `node-http` job needs Node 24 and Docker).
4. **Commit** with [Conventional Commits](https://www.conventionalcommits.org/) and a scope,
   e.g. `fix(node): reject oversized body`. Sign your commits.
5. **Open a pull request** using the template. Keep it small (about 400 changed lines).
6. **Review.** Every PR needs an approving review from a code owner and green CI.
   We squash-merge; the PR title becomes the commit message.

The specification (`spec/`) and test vectors (`test-vectors/`) are the source of truth.
Changes there, in `core/src/crypto*` or in the release workflow break every language at
once and need approval from both maintainers. GitHub enforces one code-owner approval;
the second one is agreed between the maintainers, not enforced by a rule.

Full rules: [docs/conventions.md](docs/conventions.md).

## Releases

[release-please](https://github.com/googleapis/release-please) keeps one open pull request,
`chore(release): <version>`, with the next version and the changelog, built from the commit
messages on `main`. Merging it creates the tag `v<version>` and the GitHub release. Only the
maintainers merge it.

All packages have the same version. Do not edit a version or `CHANGELOG.md` by hand. A new
package starts at the version in `.release-please-manifest.json` and is listed under
`extra-files` in `release-please-config.json`. `scripts/test/versions.test.mjs` checks both for
Cargo and npm packages; a PR that adds another kind of package extends that test.

## Security issues

Do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).

## License

By contributing you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE).
