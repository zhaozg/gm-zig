# Release Checklist

Releases of `gm-zig` are cut from `main` and tagged `v<major>.<minor>.<patch>`.
The version number lives in two places that must agree:

- `build.zig.zon` — `.version`
- `src/version.zig` — `current`

`scripts/check_version.sh` (also run in CI) fails if they disagree.

## Before tagging

1. **Working tree is clean and up to date**

   ```sh
   git switch main
   git pull --ff-only
   git status --short        # must be empty
   ```

2. **Version is set** in `build.zig.zon` and `src/version.zig` (for a
   pre-release use e.g. `0.2.0-rc1`, with `pre_release = "rc1"` in the struct).

3. **CHANGELOG.md is updated**: move the entries from `[Unreleased]` under a new
   `## [<version>] - <YYYY-MM-DD>` heading and refresh the compare links.

4. **Roadmap is updated**: tick the items that landed and note anything that
   slipped.

5. **Everything passes locally**:

   ```sh
   zig build
   zig build test --summary all
   zig fmt --check build.zig src
   bash scripts/check_version.sh
   bash scripts/ct_lint.sh
   bash scripts/security_lint.sh
   ```

6. **CI on `main` is green** (all matrix legs: Linux, macOS, Windows, WASM).

## Tagging

```sh
git add -A
git commit -m "chore(release): v<version>"
git tag -a v<version> -m "gm-zig v<version>"
git push origin main --tags
```

Pushing the tag triggers `.github/workflows/release.yml`, which

- re-runs the test suite on the tagged commit, and
- creates the GitHub Release for the tag with auto-generated notes
  (`gh release create --generate-notes`), prepending the matching
  `CHANGELOG.md` section.

If the workflow cannot run (e.g. no network), publish the release manually:

```sh
gh release create v<version> --verify-tag --generate-notes --title "v<version>"
```

## After the release

1. Bump `build.zig.zon` and `src/version.zig` to the next development version
   (e.g. `0.2.0` with `pre_release = null`, or `0.2.0-dev` while in progress)
   and open a fresh `## [Unreleased]` section in `CHANGELOG.md`.
2. Verify the release page renders the notes and the compare link works.
3. Announce the release (README badge, if present).

## Release history

| Tag | Date | Notes |
|-----|------|-------|
| `v0.1.0` | 2026-12-18 | First tagged release; Phase 1 security hardening complete |
| `v0.2.0` | 2026-12-18 | Phase 2 release readiness: versioning, docs, property/fuzz tests, coverage and valgrind jobs, CI matrix, benchmark regression detection |
| `v0.3.0` | 2026-12-18 | Phase 3 standard compliance: SM3 CMAC/HKDF/PBKDF2/XOF, SM4 CFB/OFB/CCM/KW/CMAC, SM2 PKCS#8/SPKI/X.509/CRL/CSR, SM9 batch verify + GmSSL interop |
| `v0.4.0` | 2026-12-18 | Phase 4 performance: Jacobian/sparse SM9 Miller loop (pairing 4.9x), SM2 inversion-free window tables, 8-bit GHASH table, multi-buffer SM3, reference-implementation benchmarks |
