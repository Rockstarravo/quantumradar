## Downloads

The eight plain Linux binaries ship with `collector-install.sh`, `LICENSE` and `THIRD_PARTY_NOTICES.txt`. Keep both legal files with redistributed binaries. For a rehearsal, pass `@TAG@` to setup with `-release` and to the installer with `--version`. The console install command accepts stable versions only.

## Images

- `ghcr.io/rockstarravo/quantumradar-server:@TAG@`: server, worker, collector and the `quantumradar` admin tool, with the console
- `ghcr.io/rockstarravo/quantumradar-scanner:@TAG@`: the offline source scanner

Both are multi-architecture (linux/amd64 and linux/arm64) and signed with Sigstore.

## Verify

The release workflow signs `SHA256SUMS` with Sigstore. It covers the binaries, installer and both legal files. The signature bundle and the separate CycloneDX SBOM are outside that list. With all eleven files downloaded, verify them together.

```sh
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/Rockstarravo/quantumradar/.github/workflows/release.yml@refs/tags/@TAG@" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check SHA256SUMS
```

Every binary and image has attested build provenance and a CycloneDX SBOM:

```sh
gh attestation verify collector-linux-amd64 --repo Rockstarravo/quantumradar
gh attestation verify oci://ghcr.io/rockstarravo/quantumradar-server:@TAG@ --repo Rockstarravo/quantumradar
cosign verify ghcr.io/rockstarravo/quantumradar-server:@TAG@ \
  --certificate-identity "https://github.com/Rockstarravo/quantumradar/.github/workflows/release.yml@refs/tags/@TAG@" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

To reproduce the tagged binaries from a clean checkout of `@TAG@`, build the pinned tool with `make "$PWD/.bin/goreleaser"` and run `GORELEASER_CURRENT_TAG=@TAG@ .bin/goreleaser release --clean --skip=publish,sign`. Compare `dist/SHA256SUMS` with the verified download. Local snapshots can embed a different version.
