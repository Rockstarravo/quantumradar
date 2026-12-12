## Images

- `ghcr.io/rockstarravo/quantumradar-server:@TAG@`: server, worker, collector and the `quantumradar` admin tool, with the console
- `ghcr.io/rockstarravo/quantumradar-scanner:@TAG@`: the offline source scanner

Both are multi-architecture (linux/amd64 and linux/arm64) and signed with Sigstore.

## Verify

Every file here is listed in `SHA256SUMS`, which this repository's release workflow signs with Sigstore:

```sh
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/Rockstarravo/quantumradar/.github/workflows/release.yml@refs/tags/@TAG@" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check --ignore-missing SHA256SUMS
```

Every binary and image has attested build provenance and a CycloneDX SBOM:

```sh
gh attestation verify collector-linux-amd64 --repo Rockstarravo/quantumradar
gh attestation verify oci://ghcr.io/rockstarravo/quantumradar-server:@TAG@ --repo Rockstarravo/quantumradar
cosign verify ghcr.io/rockstarravo/quantumradar-server:@TAG@ \
  --certificate-identity "https://github.com/Rockstarravo/quantumradar/.github/workflows/release.yml@refs/tags/@TAG@" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The binaries are reproducible: `make release-snapshot` at the tagged commit builds the same bytes.
