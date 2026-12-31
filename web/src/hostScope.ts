// What a host scope can ask for, in the words the console shows, and the
// local policy a host needs to allow it. The server never learns folder
// paths: a scope names selector handles, and each host's policy.json maps
// those handles to folders it permits.

export interface DetectorInfo {
  id: string;
  label: string;
  description: string;
  // A folder this detector needs that /etc does not hold.
  needs?: { handle: string; root: string; why: string };
}

// The detectors a host collector runs, as scopes name them.
export const hostDetectors: DetectorInfo[] = [
  {
    id: "x509-certificate",
    label: "Certificates",
    description: "X.509 certificates in PEM or DER files: their signature algorithm and key size.",
  },
  {
    id: "public-key",
    label: "Public keys",
    description: "OpenSSH and PEM public key files: their algorithm and key size. Private keys are never read.",
  },
  {
    id: "crypto-config",
    label: "Crypto settings",
    description: "Protocol and cipher choices in OpenSSL, OpenSSH and nginx configuration.",
  },
  {
    id: "dpkg-installed",
    label: "Installed crypto packages",
    description: "Crypto libraries installed with dpkg, such as OpenSSL and libgcrypt.",
    needs: { handle: "dpkg", root: "/var/lib/dpkg", why: "the package database" },
  },
  {
    id: "elf-needed",
    label: "Programs using crypto libraries",
    description: "Programs and libraries that link to a known crypto library.",
    needs: { handle: "programs", root: "/usr/bin", why: "installed programs" },
  },
];

export function detectorLabel(id: string): string {
  return hostDetectors.find((d) => d.id === id)?.label ?? id;
}

export interface Folder {
  handle: string;
  root: string;
}

// The usual places for crypto on a Linux host: what a new host starts with.
// deploy/collector/install.sh holds the same list for an install without
// --selector, and a test fails when the two differ.
export const usualFolders: Folder[] = [
  // Settings and certificates
  { handle: "etc", root: "/etc" },
  { handle: "local-etc", root: "/usr/local/etc" },
  { handle: "local-nginx", root: "/usr/local/nginx/conf" },
  { handle: "local-certificates", root: "/usr/local/share/ca-certificates" },
  // Applications that bring their own
  { handle: "opt", root: "/opt" },
  { handle: "srv", root: "/srv" },
  // Installed packages, programs and libraries
  { handle: "dpkg", root: "/var/lib/dpkg" },
  { handle: "programs", root: "/usr/bin" },
  { handle: "system-programs", root: "/usr/sbin" },
  { handle: "local-programs", root: "/usr/local/bin" },
  { handle: "libraries-amd64", root: "/usr/lib/x86_64-linux-gnu" },
  { handle: "libraries-arm64", root: "/usr/lib/aarch64-linux-gnu" },
];

const handlePattern = /^[A-Za-z0-9_.:-]{1,96}$/;
// The install script accepts only these characters in a root.
const rootPattern = /^\/[A-Za-z0-9_./-]+$/;

export function folderProblem(f: Folder): string {
  if (!handlePattern.test(f.handle)) return "A name uses letters, digits and _ . : - only.";
  if (!rootPattern.test(f.root)) return "A folder is an absolute path such as /etc.";
  const parts = f.root.split("/").slice(1);
  // The pattern already refuses / itself.
  if (parts.some((p) => p === "" || p === "." || p === "..")) {
    return "Write the folder plainly: no trailing slash, no . or .. and not / itself.";
  }
  return "";
}

// overlapping reports two folders where one is, or holds, the other: the
// collector refuses such a scope, since files would be counted twice.
export function overlapping(folders: Folder[]): [Folder, Folder] | null {
  for (let i = 0; i < folders.length; i++) {
    for (let j = i + 1; j < folders.length; j++) {
      const a = folders[i]!.root;
      const b = folders[j]!.root;
      if (a === b || a.startsWith(`${b}/`) || b.startsWith(`${a}/`)) return [folders[i]!, folders[j]!];
    }
  }
  return null;
}

// policyJSON is the host's policy.json for these folders, exactly as the
// install script writes it: from --selector flags, or from its own list
// when the folders are the usual ones. Those a host may lack.
export function policyJSON(folders: Folder[], usual = false): string {
  // One line for each folder, so that the usual ones fit on a screen.
  const lines = folders.map((f) => {
    const selector = usual ? { root: f.root, exclude: [], default: true } : { root: f.root, exclude: [] };
    return `    ${JSON.stringify(f.handle)}: ${JSON.stringify(selector)}`;
  });
  return `{\n  "selectors": {\n${lines.join(",\n")}\n  }\n}`;
}

export function selectorFlags(folders: Folder[]): string {
  return folders.map((f) => `--selector ${f.handle}=${f.root}`).join(" ");
}
