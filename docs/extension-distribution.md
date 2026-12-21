# Extension distribution

## Offline preparation

From the repository root, with Python 3 installed (standard library only):

```sh
python3 -m unittest discover -s browser/tools -p 'test_*.py' -v
python3 browser/tools/distribution.py validate
sh browser/build.sh
python3 browser/tools/distribution.py sign-firefox
```

The last command is a **dry run**. None of these commands contacts a store,
requires credentials, modifies native-host registrations, or changes browser,
proxy, DNS, or firewall settings. Do not add `--execute` during development.

Outputs under ignored `browser/dist/`:

- `chromium/` and `firefox/`: unpacked extensions for development.
- `fuck-ads-chromium.zip`: unsigned Chromium store-upload package, not a CRX.
- `fuck-ads-firefox.zip`: unsigned Firefox package, not permanently installable
  on ordinary release Firefox until Mozilla signs it.

Validation checks both Manifest V3 versions against `Cargo.toml`, compatibility
floors (Chromium 120, Firefox 128), referenced scripts, popup assets, icon PNG
headers/dimensions, web-accessible resource patterns and every built-in redirect
resource. It checks the background native-host name, Firefox ID and the ID derived
from the Chromium public manifest key against the Rust native-host constants.
The embedded public key is not a signing credential. Validation does not register
the host or contact a running service. Symlink and hidden inputs are rejected.
Only explicitly allowlisted common assets are read and packaged. New extension
assets require a reviewed allowlist update in `browser/tools/distribution.py`,
preventing accidental inclusion of unrelated local files.
A failure occurs before any package outputs are replaced. Existing outputs can be
stale after a failed build, so never submit them after validation fails.

ZIP entries are root-relative and sorted, with fixed 1980 timestamps, Unix file
mode 0644 and uncompressed ZIP_STORED payloads. Identical input bytes produce
identical archive bytes independent of source mtime and local zlib version.
Reproducibility does not cover signed XPI output, store transformations, different
source bytes, or future changes to Python's ZIP writer. Unpacked-directory
metadata is not reproducible. Builds replace only the two owned unpacked targets
and unsigned ZIPs, preserving separately reviewed signing output.

## Manual Firefox unlisted signing, separately approved

Official Mozilla references, consulted December 20, 2026:

- `https://extensionworkshop.com/documentation/develop/web-ext-command-reference/`
- `https://extensionworkshop.com/documentation/develop/getting-started-with-web-ext/`
- `https://www.extensionworkshop.com/documentation/publish/signing-and-distribution-overview/`

The current reference documents web-ext 10 (Node.js 22+), `sign`, required channel
selection, `WEB_EXT_API_KEY` (JWT issuer), `WEB_EXT_API_SECRET` (JWT secret), and
`--no-config-discovery`. The unlisted channel submits to Mozilla for signing and
self-distribution, not public AMO listing. It is still a network upload and must
not be executed without maintainer approval.

A maintainer must first install and review a trusted, pinned web-ext release and
its Node runtime separately. This repository never installs web-ext or fetches
it through npx. Confirm the account owns the manifest add-on ID and the version
has not already been submitted. Obtain API access credentials yourself through
Mozilla's developer workflow. Inject the documented environment variables through
your approved secret manager into the signing process only. Do not paste secrets
into commands, commit them, put them into local web-ext config files, enable shell
tracing, or share environment dumps. No credential discovery is provided here.

Only after those checks and explicit release approval:

```sh
# WEB_EXT_API_KEY and WEB_EXT_API_SECRET must already be securely injected.
python3 browser/tools/distribution.py sign-firefox --execute
```

The wrapper validates fresh inputs, uses an isolated snapshot and temporary
working directory, disables config discovery and interactive input, forces
`--channel=unlisted`, and discards other `WEB_EXT_*` option overrides. Credentials
are passed only in the child environment, never command arguments. It uses an
argument vector, not a shell. Child stdout/stderr are suppressed because third
party tooling might print secrets. Failures expose only a sanitized status.
A failed or timed-out upload may still have reached Mozilla, so check the developer
portal manually before retrying. Do not turn on verbose output with real secrets.

Successful signing output is under `browser/dist/firefox-signed/`. Inspect the
signed artifact's ID/version and test install/update behavior in a disposable
Firefox profile before deciding to distribute it. Never commit signed artifacts.
Signing does not arrange hosting, publish a public listing, or grant release
approval. No live signing or publication was performed for this implementation.

## Chromium maintainer submission checklist

- [ ] Re-run offline tests and build from the exact reviewed release commit.
- [ ] Inspect the ZIP: `manifest.json` at root, expected assets only, no credentials,
      source-control files, unrelated build products, or signed Firefox output.
- [ ] Build twice and compare SHA-256 digests of each unsigned ZIP.
- [ ] Test load-unpacked in disposable Chromium 120+ and Firefox 128+ profiles.
- [ ] Test the native companion connection, permissions, cosmetic and network
      filtering, disabled-site behavior, and service-unavailable UI.
- [ ] Confirm that the intended store extension ID matches the Rust native-host
      allowlist and public manifest key. Do not silently change identity for release.
- [ ] Prepare and review description, screenshots, permission justifications,
      privacy disclosures, license notices and support information.
- [ ] Obtain release approval and use the authorized developer account manually.
      Account setup, any required payment, upload, store review and publication are
      external steps. This repository performs none of them.
- [ ] Upload `browser/dist/fuck-ads-chromium.zip` to the intended store manually,
      verify assigned identity, inspect review feedback, and approve publication
      only through the maintainer's normal release process.

“Store-upload package” means validated ZIP structure, not store approval or proof
of all current store-policy requirements. This validator is intentionally not a
replacement for browser loading tests, Mozilla linting, or store review.

## Safari

Safari remains a content-blocker JSON exporter only. There is no loadable Safari
extension, signed containing app, Apple account provisioning, or App Store package
in this workflow. Those require a separately scoped Apple-platform project.
