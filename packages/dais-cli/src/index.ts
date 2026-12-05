import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export type SupportedTarget =
  | "aarch64-apple-darwin"
  | "x86_64-apple-darwin"
  | "x86_64-unknown-linux-gnu";

export function resolveTarget(
  platform: string = process.platform,
  arch: string = process.arch,
): SupportedTarget {
  if (platform === "darwin" && arch === "arm64") {
    return "aarch64-apple-darwin";
  }
  if (platform === "darwin" && arch === "x64") {
    return "x86_64-apple-darwin";
  }
  if (platform === "linux" && arch === "x64") {
    return "x86_64-unknown-linux-gnu";
  }
  throw new Error(
    `Unsupported platform ${platform}/${arch}. DAIS v0.1 binaries support macOS (arm64, x64) and Linux (x64). Build from source with: cargo install --path crates/dais-cli`,
  );
}

export function buildDownloadUrl(
  version: string,
  target: SupportedTarget,
  baseUrl: string = "https://github.com/Vijendraitudr0294/dais/releases/download",
): string {
  const cleanVersion = version.startsWith("v") ? version : `v${version}`;
  return `${baseUrl}/${cleanVersion}/dais-${cleanVersion}-${target}.tar.gz`;
}

export function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

export function verifyChecksum(bytes: Uint8Array, expectedSha256: string): void {
  const actual = sha256Hex(bytes);
  if (actual.toLowerCase() !== expectedSha256.trim().toLowerCase()) {
    throw new Error(
      `DAIS binary checksum mismatch: expected ${expectedSha256}, got ${actual}`,
    );
  }
}

export async function ensureBinary(options: {
  cacheDir: string;
  version: string;
  target?: SupportedTarget;
  downloadUrl?: string;
  expectedSha256?: string;
  fetchFn?: typeof fetch;
}): Promise<string> {
  const target = options.target ?? resolveTarget();
  const binDir = join(options.cacheDir, options.version, target);
  const binPath = join(binDir, "dais");
  if (existsSync(binPath)) {
    return binPath;
  }

  const url = options.downloadUrl ?? buildDownloadUrl(options.version, target);
  const fetchImpl = options.fetchFn ?? fetch;
  const resp = await fetchImpl(url);
  if (!resp.ok) {
    throw new Error(`Failed to download DAIS binary from ${url}: HTTP ${resp.status}`);
  }
  const buf = new Uint8Array(await resp.arrayBuffer());
  if (options.expectedSha256) {
    verifyChecksum(buf, options.expectedSha256);
  }

  mkdirSync(binDir, { recursive: true });
  writeFileSync(binPath, buf);
  chmodSync(binPath, 0o755);
  return binPath;
}

export function readPackageVersion(packageJsonPath: string): string {
  const raw = JSON.parse(readFileSync(packageJsonPath, "utf8")) as { version: string };
  return raw.version;
}
