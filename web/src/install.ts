// The collector install command the console offers. Every value placed in
// it is checked against the forms install.sh accepts, so nothing typed or
// served can add shell syntax. The enrollment authorization is never part
// of it: the installer asks for it at the terminal.

export interface InstallSettings {
  server: string;
  ca: string;
  release: string;
}

const repo = "https://github.com/Rockstarravo/quantumradar";

// The same forms as install.sh's --server and --version checks: a release
// is vX.Y.Z, or vX.Y.Z-rc.N for a trial release, each number at most 4 digits.
export const serverPattern = /^[A-Za-z0-9.-]{1,253}$|^\[[0-9A-Fa-f:]{2,39}\]$/;
export const releasePattern = /^v[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(-rc\.[0-9]{1,4})?$/;
// One or more PEM certificates, as the server re-encodes them: base64 in
// whole 4-character groups, at most 64 to a line.
const caPattern = /^(-----BEGIN CERTIFICATE-----\n(?:(?:[A-Za-z0-9+/=]{4}){1,16}\n)+-----END CERTIFICATE-----\n)+$/;
// The here-document's end marker holds "_", which base64 never does, so no
// certificate line can end it early.
const caEnd = "QUANTUMRADAR_CA_END";
// --selector handle=root pairs as hostScope's selectorFlags writes them.
const selectorsPattern = /^(--selector [A-Za-z0-9_.:-]{1,96}=\/[A-Za-z0-9_./-]*)( --selector [A-Za-z0-9_.:-]{1,96}=\/[A-Za-z0-9_./-]*)*$/;

export const caFile = "quantumradar-ca.pem";

// usableCA is the served CA when it has the expected form, else "".
export function usableCA(ca: string): string {
  return caPattern.test(ca) ? ca : "";
}

// installCommand is the text to paste on the host, or "" while the server
// or release is not in an accepted form.
export function installCommand(server: string, release: string, ca: string, selectors: string): string {
  if (!serverPattern.test(server) || !releasePattern.test(release)) return "";
  // Without folders the installer reads its own list, so folders it would
  // refuse must not be left out silently.
  if (selectors && !selectorsPattern.test(selectors)) return "";
  const base = `${repo}/releases/download/${release}`;
  const lines: string[] = [];
  const pem = usableCA(ca);
  if (pem) lines.push(`cat > ${caFile} <<'${caEnd}'`, ...pem.trimEnd().split("\n"), caEnd);
  const flags = [`--server ${server}`, `--ca ${pem ? caFile : "ca.pem"}`, "--ask-authorization", `--version ${release}`];
  if (selectors) flags.push(selectors);
  lines.push(
    `curl -fsSLO ${base}/collector-install.sh &&`,
    `curl -fsSLO ${base}/SHA256SUMS &&`,
    "sha256sum --ignore-missing -c SHA256SUMS &&",
    `sudo sh collector-install.sh ${flags.join(" ")}`,
  );
  return lines.join("\n");
}

// remaining is "m:ss" until expiresAt, or "" once it has passed.
export function remaining(expiresAt: string, now: number): string {
  const s = Math.floor((Date.parse(expiresAt) - now) / 1000);
  if (!(s > 0)) return "";
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}
