# Local commands for the CI checks. `make ci` runs most of them; CONTRIBUTING.md
# says what it leaves out.
#
# Tests that need PostgreSQL run when QR_TEST_DATABASE_URL names a server
# whose role may create databases, and skip otherwise.

BIN := $(CURDIR)/.bin
GO_TOOLS := $(BIN)/staticcheck $(BIN)/govulncheck $(BIN)/go-licenses $(BIN)/actionlint $(BIN)/gremlins
LINT_TOOLS := $(BIN)/golangci-lint $(BIN)/gitleaks

.PHONY: help tools notices lint web-lint test cover mutation fuzz security sbom build release-snapshot reproducible web ci e2e load-smoke clean

help:
	@echo "make lint      gofmt, module tidiness, go vet, staticcheck, golangci-lint, gitleaks,"
	@echo "               actionlint, zizmor, shellcheck, hadolint (needs Docker), web-lint"
	@echo "make web-lint  console: oxlint, Stylelint, generated files and Prettier; Prettier on the browser tests"
	@echo "make test      Go tests with the race detector, shuffled"
	@echo "make cover     coverage rules: shipped code, each package, changed lines (tools/covergate)"
	@echo "make mutation  mutation testing (Gremlins), at least 80% of mutants killed"
	@echo "make fuzz      every fuzz target for FUZZ_SECONDS each (default 20)"
	@echo "make notices   regenerate THIRD_PARTY_NOTICES.txt after a dependency change"
	@echo "make security  govulncheck, OSV-Scanner with the license allowlist, go-licenses,"
	@echo "               Semgrep with the project rules"
	@echo "make sbom      CycloneDX SBOM into .bin/sbom.cdx.json (needs Docker, or TRIVY=path)"
	@echo "make build     release binaries and SHA256SUMS for linux amd64 and arm64"
	@echo "               into dist/ with GoReleaser (alias: make release-snapshot), then checks"
	@echo "               dist/release holds exactly what a release publishes"
	@echo "make reproducible  builds the committed HEAD twice and compares every checksum"
	@echo "make web       console: install from the lockfile, typecheck, tests, build, CSP check"
	@echo "make ci        all of the above"
	@echo
	@echo "make e2e        browser tests against a running quickstart (see e2e/README.md)"
	@echo "make load-smoke one-minute load smoke; needs QR_DATABASE_URL to an empty database"

tools: $(GO_TOOLS) $(LINT_TOOLS)

$(GO_TOOLS): tools/go.mod tools/go.sum
	cd tools && GOBIN=$(BIN) go install tool

$(BIN)/golangci-lint: tools/lint/go.mod tools/lint/go.sum
	cd tools/lint && GOBIN=$(BIN) go install tool

$(BIN)/gitleaks: tools/gitleaks/go.mod tools/gitleaks/go.sum
	cd tools/gitleaks && GOBIN=$(BIN) go install tool

$(BIN)/osv-scanner: tools/osv/go.mod tools/osv/go.sum
	cd tools/osv && GOTOOLCHAIN=auto GOBIN=$(BIN) go install tool

$(BIN)/goreleaser: tools/goreleaser/go.mod tools/goreleaser/go.sum
	cd tools/goreleaser && GOTOOLCHAIN=auto GOBIN=$(BIN) go install tool

lint: tools web-lint
	@unformatted="$$(gofmt -l .)"; if [ -n "$$unformatted" ]; then echo "gofmt needed on: $$unformatted"; exit 1; fi
	go mod tidy -diff
	go mod verify
	for dir in tools tools/lint tools/gitleaks; do (cd $$dir && go mod tidy -diff) || exit 1; done
	for dir in tools/osv tools/goreleaser; do (cd $$dir && GOTOOLCHAIN=auto go mod tidy -diff) || exit 1; done
	go vet ./...
	go vet -C tools ./covergate
	$(BIN)/staticcheck -checks all ./...
	cd tools && $(BIN)/staticcheck -checks all ./covergate
	$(BIN)/golangci-lint run ./...
	cd tools && $(BIN)/golangci-lint run --config ../.golangci.yml ./covergate
	$(BIN)/gitleaks git --redact --no-banner --exit-code 1 .
	$(BIN)/actionlint
	scripts/ci/zizmor.sh $(BIN)
	find scripts deploy -name '*.sh' -print0 | xargs -0 shellcheck
	scripts/ci/release-test.sh
	scripts/ci/osv-tools-test.sh
	scripts/ci/install-test.sh
	scripts/ci/hadolint.sh

web-lint:
	cd web && npm ci --ignore-scripts && npm run lint && npm run format:check
	cd tools/ui-lint && npm ci --ignore-scripts && npm run lint
	cd e2e && npm ci --ignore-scripts && npm run format:check

test:
	go test -race -shuffle=on ./...

cover:
	@mkdir -p $(BIN)
	go test -C tools -count=1 ./covergate
	go test -count=1 -covermode=atomic -coverpkg=./... -coverprofile=$(BIN)/cover.out ./...
	git diff -U0 "$$(git merge-base origin/main HEAD 2>/dev/null || echo HEAD)" -- '*.go' > $(BIN)/change.diff
	scripts/ci/coverage-gate.sh $(BIN)/cover.out $(BIN)/change.diff

# Weekly in CI (mutation.yml); needs QR_TEST_DATABASE_URL.
mutation: tools
	scripts/ci/mutation.sh $(BIN)

FUZZ_SECONDS ?= 20
fuzz:
	scripts/ci/fuzz.sh $(FUZZ_SECONDS)

e2e:
	cd e2e && npm ci --ignore-scripts && npx playwright test

load-smoke:
	rm -rf $(BIN)/load-smoke
	scripts/ci/load-smoke.sh $(BIN)/load-smoke

security: tools $(BIN)/osv-scanner
	$(BIN)/govulncheck ./...
	scripts/ci/osv.sh $(BIN)
	scripts/ci/licenses.sh $(BIN)
	cd web && npm ci --ignore-scripts
	scripts/ci/notices.sh --check $(BIN)
	scripts/ci/semgrep.sh $(BIN)

# Needed after any change to a shipped dependency, font, icon or base image.
notices: $(BIN)/go-licenses
	cd web && npm ci --ignore-scripts
	scripts/ci/notices.sh $(BIN)

sbom:
	@mkdir -p $(BIN)
	scripts/ci/sbom.sh $(BIN)/sbom.cdx.json

release-snapshot: build

build: $(BIN)/goreleaser
	$(BIN)/goreleaser release --snapshot --clean --skip=publish,sign
	scripts/ci/release-files.sh

reproducible: $(BIN)/goreleaser
	scripts/ci/reproducible.sh

web:
	cd web && npm ci --ignore-scripts && npm run typecheck && npm test && npm run build
	scripts/ci/console-csp.sh web/dist

ci: lint test cover fuzz security build reproducible web

clean:
	rm -rf .bin dist
