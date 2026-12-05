# Discovery support matrix

Proposed targets. Every row requires fixture evidence before it is advertised as supported. Report detector/version, mode, eligible units, visited, skipped, inaccessible, unsupported and budget-exhausted counts. Report disjoint terminal outcomes per unit per detector and distinguish unknown eligible totals.

| Milestone and target | Evidence and confidence | Deliberate limits |
| --- | --- | --- |
| M1 Linux x86-64 and arm64, first CI candidates Ubuntu 24.04 and Debian 12 | Authorized roots; X.509 certificates in PEM/DER emit algorithm, purpose if available, public key size/curve and validity metadata | Certificate evidence does not show active use. Skip non-regular files, symlinks, cross-mount traversal by default and secret containers. |
| M1 OpenSSH public keys and public PEM | Structured public headers and bounded public parsing establish metadata presence | Skip private formats and mixed/ambiguous containers without extracting their values. |
| M1 dpkg package DB and on-disk ELF metadata | Installed package or linked library identifiers and known version if available | No package commands, package installation, custom loaders, execution, or installed-to-used inference. RPM and other package ecosystems unverified. |
| M1 OpenSSL, OpenSSH and nginx configuration subset | Approved algorithm directive values establish configured intent | Parse known grammar without includes outside authorized scope, variable expansion, values of arbitrary directives or embedded objects. |
| M1 accessible Linux process maps | Sanitized module identity establishes observed loaded library | No environment, command line, process memory reads or library call inference. Permission failures count toward coverage. |
| M2 Go | AST resolved local imports and known standard-library call forms, `go.mod` dependencies | Dependencies and imports indicate presence; call sites remain static. No builds or module downloads. |
| M2 Java | AST call sites for bounded JCA/JCE patterns, Maven POM and supported Gradle declarative text | Skip dynamic providers and unresolved overloads; never run Gradle/Maven, expand external XML entities or fetch imports. |
| M2 Python | AST call sites for bounded hashlib/ssl/cryptography patterns, requirements and pyproject manifests | Unresolved aliases/dynamic dispatch yield unknown; never import modules or resolve/install dependencies. |
| M2 Git source configs and provenance | Static recognized config directives; server-assigned repository ID, immutable commit, sanitized path handle and line | Separate test paths, comments, imports, manifests and calls. Exclude blobs above budget, LFS pointers, submodules and uncommitted working-tree changes. |
| M6 GitHub, GitLab and Bitbucket | Read-only scoped adapter pins provider repository ID and commit; runs the same generic scanner | Enterprise/self-hosted variants need independent tests; no webhooks needed for V1. |
| Deferred or outside V1 | Windows/macOS, additional languages, runtime crypto tracing, and broad network discovery | Unknown coverage. No remote execution or remediation. |

A source path handle is an authorized sanitized repo-relative representation or a per-asset keyed opaque identifier. Line positions use 1-based numbering. Sensitive names and raw source snippets are excluded. Unsupported algorithms, purpose, key sizes and versions remain explicit unknowns. Confidence characterizes the detector match and never turns presence into use.
