// What a host scope can ask for, in the words the console shows, and the
// local policy a host needs to allow it. The server never learns folder
// paths: a scope names selector handles, and each host's policy.json maps
// those handles to folders it permits.

export interface DetectorInfo {
  id: string;
  label: string;
  description: string;
  // Ticked for a new host.
  byDefault: boolean;
  // A folder this detector needs that /etc does not hold.
  needs?: { handle: string; root: string; why: string };
}

// The detectors a host collector runs, as scopes name them.
export const hostDetectors: DetectorInfo[] = [
  {
    id: "x509-certificate",
    label: "Certificates",
    description: "X.509 certificates in PEM or DER files: their signature algorithm and key size.",
    byDefault: true,
  },
  {
    id: "public-key",
    label: "Public keys",
    description: "OpenSSH and PEM public key files: their algorithm and key size. Private keys are never read.",
    byDefault: true,
  },
  {
    id: "crypto-config",
    label: "Crypto settings",
    description: "Protocol and cipher choices in OpenSSL, OpenSSH and nginx configuration.",
    byDefault: true,
  },
  {
    id: "dpkg-installed",
    label: "Installed crypto packages",
    description: "Crypto libraries installed with dpkg, such as OpenSSL and libgcrypt.",
    byDefault: false,
    needs: { handle: "dpkg", root: "/var/lib/dpkg", why: "the package database" },
  },
  {
    id: "elf-needed",
    label: "Programs using crypto libraries",
    description: "Programs and libraries that link to a known crypto library.",
    byDefault: false,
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
// install script writes it from --selector flags.
export function policyJSON(folders: Folder[]): string {
  const selectors: Record<string, { root: string; exclude: string[] }> = {};
  for (const f of folders) selectors[f.handle] = { root: f.root, exclude: [] };
  return JSON.stringify({ selectors }, null, 2);
}

export function selectorFlags(folders: Folder[]): string {
  return folders.map((f) => `--selector ${f.handle}=${f.root}`).join(" ");
}
