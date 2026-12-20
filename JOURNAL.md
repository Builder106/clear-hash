# JOURNAL: ClearHash

> random notes on decisions, pivots, bugs, and whatever else is worth remembering later.
> newest stuff at the top.

## 2026-11-15: fixed missing phi correction in Newcombe paired intervals #incident #research

preprint review caught that our paired intervals left out Newcombe's `n/2` correction to phi, and my R cross-check had implemented the same formula so it repeated the bug :/

switched to `statsmodels`' `confint_proportions_paired` (verified against `ratesci` and `PropCIs`). two intervals shifted by 0.1 pt (npm N-I to 1.7-4.6, PyPI N-I to 0.6-2.8); primary npm interval stayed identical. lesson learned: check stats against an independent implementation, not a second copy of your own math.

## 2026-11-14: plugged four normalization rules that hid package tampering #decision #security

Q3 fixtures exposed four rules letting modified installs pass: sorted `package.json` keys (breaks npm conditional `exports` order!), ignored root `PKG-INFO` (used by `setuptools-scm`), ignored `*.egg-info/` (contains `SOURCES.txt`), and skipped symlinks (sdist links turn into real files).

fixed all four and dropped `*.dist-info/` since contains-patterns matched inside package dirs too (arm N PyPI match count moves by <=8 of 427). keeping fixture code out until coordinated disclosure wraps.

## 2026-11-13: finished the 3,600-record main run and reruns #milestone #research

main run logged all 3,600 records (1,200 releases x 3 arms) in ~14 hours on `hv-freeze`. reruns recovered the 2 infra errors (Docker 500/503), zero of 73 source-stage failures (not transient), 1 of 2 Yarn-pin releases, and all 9 Git LFS blocks on `hv-freeze-2`.

two rebuilds hit the 30-min timeout (one failed everywhere, one only in arm N of `dbward`). gotta scrub raw build-host paths from ledger error text before any public release.

## 2026-11-13: kept study analysis in stdlib Python 3.12 #decision #research

Wilson, exact McNemar, Holm, Newcombe method 10, and the repo cluster bootstrap all fit in ~250 lines of stdlib Python under `study/analysis/`, verified against R (and `statsmodels` once we caught the Newcombe bug).

## 2026-11-13: drew main sample and tagged hv-freeze #decision #research

final pilot (`e72f1b9`) showed no new tooling bugs: PyPI arms N/I agreed on all 10, arm H failed lock stage on all 10 since nobody commits `pylock.toml`, and 6/10 npm pilots failed manifest lookup because publish workflows stamp placeholder/stale versions (kept strict lookup so package selection stays sound).

drew 600 npm and 600 PyPI releases from `clearhash-hv-2026-11` (27 lacked sdists, 2 missing), adding a repo-clustered check since 15 npm releases share one monorepo. btw the `hv-freeze` tag marks the frozen tool.

## 2026-11-13: fixed PyPI monorepo lookups and arm I inferred locks #decision #research

60-record pilot turned up two PyPI bugs: `agentgraph-connector-slack` sits under `packages/` in a 5-package monorepo while we built root, and in 3 releases arm N matched while arm I differed because arm I packed its inferred `pylock.toml` into the sdist. shared a PEP 503 package lookup and deleted inferred locks after host fetch.

## 2026-11-13: shallow-cloned only the attested commit to stop filling the disk #decision #research

rerun pilot blew up disk space on `@fontsource/bungee-inline` because a full clone of `fontsource/font-files` is 19 GB of history + a 5 GB tree (and fontsource is ~12 of 600 in the main draw!). switched to depth-1 fetches of the attested commit (4.4 GB pack) with hard-linked arm trees, falling back to full clone only if a remote refuses.

## 2026-11-12: shared incremental npm lock checks across CI and pre-commit #milestone #decision

added `clearhash-ci`, a composite GitHub Action, a GitLab job template, and a pre-commit hook sharing our strict v2/v3 npm lock parser. only added/changed tuples run `clearhash verify --expected-integrity` (CI checks against trusted Git base, pre-commit diffs index blobs against HEAD), failing closed on missing refs, deleted locks, symlinks, or conflicts.

## 2026-11-12: added offline pnpm and Yarn rebuilds after lockfile census #decision #research

census of the first 100 npm roots showed 47.9% (46/96) needed `pnpm-lock.yaml` or `yarn.lock` (only 29 used `package-lock.json`; 13% had no lockfile and 8% used `bun.lock`). couldn't leave half the sample failing, so ClearHash learned pnpm 9, Yarn 1, and Yarn 2+ locks with a loopback registry / offline mirror.

couple quirks: pnpm 12 ships a native binary uncovered by `packageManager` hashes so we check it against the registry too, and pnpm 11+ age/trust checks compare against today's date (disabled via `pnpm_config_*` env vars since pnpm ignores `--config.*` flags during install). also switched the study driver to clone once per release instead of 3x.

## 2026-11-11: pivoted study scope to network-off rebuilds #decision #research

Solarin et al. and Dietrich et al. published general npm/PyPI/Cargo rebuild rates in Jul-Aug 2026, without testing network-off builds or adversarial normalization. shifted `docs/specs/hermetic-verifiability.md` to measure network-off verifiability, the gap vs networked rebuilds, and normalization holes (dropping Cargo since ClearHash doesn't read Cargo attestations, and screening PyPI sdists via PyPI's Integrity API since deps.dev mostly indexes wheels).

## 2026-11-11: stripped AI-template tells and stale demo claims from the site #decision

ripped out the leftover traffic-light dots, "ready" status dot, middle-dot separators, colored left rails, and May dossier labels ("case CLH-26", "specimen rejected") from `templates.rs`, turning the steps into `[1/3]` CLI-style lines.

fixed factual bugs too: the demo now explicitly says it's a recording of an older online rebuild (since `sigstore@2.3.1` fails offline checks now!), fixed `cd ClearHash` -> `cd clear-hash`, and fixed `og.png` showing `clearhash inspect` instead of a `verify MATCH` that fails today.

## 2026-11-11: shipped clearhash-npm lock-bound install wrapper #milestone #decision

added `clearhash-npm` alongside `clearhash`: resolves dependencies in a temp dir with scripts off, verifies every unique tuple via `--expected-integrity`, checks for concurrent lock edits, and runs `npm ci --ignore-scripts` on npm 11+ (leaving out workspaces, Git/local deps, and custom native flags for now).

## 2026-11-11: prefetched hash-verified archives for offline npm/PyPI rebuilds #milestone #decision

moved lock parsing into the adapters so the sandbox only downloads and verifies HTTPS archive descriptors into a read-only cache before running Docker with `--network none` (seeding npm's `cacache` and a Python wheelhouse from `pylock.toml`).

bumped the JS image to `node:24.11.0-bookworm-slim` because npm 10 still runs `prepare` during `pack --ignore-scripts`! `sigstore@2.3.1` lacks dependency hashes and now fails closed as expected.

## 2026-11-11: added native Linux npm tarball rebuilds #milestone #decision

added `--platform linux/amd64|arm64` using `node:24.11.0-bookworm` (glibc + headers + npm 11). installs keep `--ignore-scripts`, while native builds run bundled `node-gyp` explicitly for `binding.gyp` and check executable bits unchanged (macOS `fsevents`, Windows, and musl remain unsupported).

## 2026-11-09: added manual Cargo git/commit source pins #milestone #decision

added `--source <git-url> --commit <40-hex-sha>` with `--allow-unattested` for Cargo crates (never pulled from registry metadata, labeled `manual` in JSON) on `rust:1.88.0-slim-bookworm`. smoke test on `ripgrep@14.1.1` showed Cargo still reorders manifests and bumps workspace path deps even under `--locked`, left visible as diffs instead of hiding them. :)

## 2026-11-08: added PyPI verification via PEP 740 and sdist resolution #milestone #ecosystem

wired two-phase PyPI lookup via `pypi.org/pypi/<pkg>/<ver>/json` and `pypi.org/integrity/.../provenance`, checking PEP 740 DSSE bundles against Rekor, SCTs, and Fulcio extensions before rebuilding sdists in `python:3.12-slim-bookworm`.

## 2026-11-07: verified Signed Certificate Timestamps offline #milestone #security

added RFC 6962 SCT checks against pinned Sigstore CT log keys (`ctfe.sigstore.dev/2022` and `test`) and Fulcio CA SPKI hashes so forged `O=sigstore.dev` certs without CT inclusion get rejected.

## 2026-11-06: verified Cosign DSSE signatures and Rekor inclusion proofs offline #milestone #security

wired full Cosign DSSE PAE signature checks via `sigstore` + `aws-lc-rs` (DER and P1363) plus offline Rekor Merkle inclusion proofs against a pinned Rekor v1 root key (using SETs when shard-local and global indexes differ, and trimming `sigstore` features to `rustls-tls` + `rekor` to drop an unused RSA timing advisory).

## 2026-10-26: live site moved from clear-hash.vercel.app to clearhash.vercel.app #incident

`clear-hash.vercel.app` started returning `DEPLOYMENT_NOT_FOUND` and the site now lives at `clearhash.vercel.app` (reversing the hyphenated URL note below). updated README badges and `curl` snippets to match.

## 2026-08-07: documented the five-stage verification spec #milestone

wrote `docs/VERIFICATION_SPECIFICATION.md` covering the 5-stage pipeline, SLSA/Rekor checks, Docker sandbox bounds, and tree-diff taxonomy across all 7 crates.

## 2026-06-13: closed CLI and registry test gaps with wiremock #milestone

added clap parsing tests for `--simulate-tamper` in `clearhash-cli` and `wiremock` tests with a tiny `FakeAdapter` in `clearhash-registry`.

## 2026-05-27: pivoted the web frontend from forensic dossier to hacker terminal #pivot #decision

six hours after shipping the bone-white "forensic dossier" design (Newsreader, examiner stamp, cinnabar/sage cards), the user sent a screenshot of their macOS terminal mid `brew upgrade` saying "Make the ClearHash site more like a hacker terminal" lol.

ripped out all the serifs and stamps and rewrote `templates.rs` as one dark terminal session (`#0a0e0a`, JetBrains Mono, Homebrew `==>` headers, `[ OK ]`/`[WARN]`/`[FAIL]` tags, blinking caret prompt). tightest squeeze was keeping the 75-char ASCII banner from wrapping on iPhone viewports via `clamp(...)` :)

## 2026-05-26: added --simulate-tamper and renamed web binary #decision

added `--simulate-tamper` (`injected-payload`, `content-swap`, `mode-flip`, `deletion`, `all`) to `clearhash-cli` with a loud `TAMPER SIMULATION` banner for demos, and renamed `clearhash-web` to `clearhash-handler` so Vercel's function routing wouldn't collide with the workspace crate name.

## 2026-05-21: launched ClearHash (7 crates, Axum + maud, auto-latest web lookup) #milestone #decision

shipped the initial 7-crate Rust workspace (end-to-end verified on `npm:sigstore@2.3.1`), using Axum + `maud` HTML templates with zero JS framework and a global 30 req/min `governor` rate limit on `/inspect`. added bare `<eco>:<name>` latest-version resolution on the web path only (`clearhash-cli` stays strict), and wired Vercel Analytics/Speed Insights.

note from initial deploy: Vercel originally auto-hyphenated `ClearHash` to `clear-hash.vercel.app` (which later moved back to `clearhash.vercel.app` on 2026-10-26).
