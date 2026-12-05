#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ensureBinary, readPackageVersion } from "./index.js";

async function main(): Promise<void> {
  const overrideBin = process.env.DAIS_BIN;
  const binPath = overrideBin
    ? overrideBin
    : await ensureBinary({
        cacheDir: join(homedir(), ".dais", "bin"),
        version: readPackageVersion(
          join(dirname(fileURLToPath(import.meta.url)), "..", "package.json"),
        ),
      });

  const res = spawnSync(binPath, process.argv.slice(2), { stdio: "inherit" });
  process.exit(res.status ?? 1);
}

main().catch((err: unknown) => {
  const msg = err instanceof Error ? err.message : String(err);
  console.error(`dais: ${msg}`);
  process.exit(1);
});
