import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  buildDownloadUrl,
  ensureBinary,
  resolveTarget,
  sha256Hex,
  verifyChecksum,
} from "./index.js";

test("resolveTarget maps macOS arm64/x64 and Linux x64", () => {
  assert.equal(resolveTarget("darwin", "arm64"), "aarch64-apple-darwin");
  assert.equal(resolveTarget("darwin", "x64"), "x86_64-apple-darwin");
  assert.equal(resolveTarget("linux", "x64"), "x86_64-unknown-linux-gnu");
  assert.throws(() => resolveTarget("win32", "x64"), /Unsupported platform/);
});

test("buildDownloadUrl constructs versioned release URL", () => {
  assert.equal(
    buildDownloadUrl("0.1.0", "aarch64-apple-darwin"),
    "https://github.com/Vijendraitudr0294/dais/releases/download/v0.1.0/dais-v0.1.0-aarch64-apple-darwin.tar.gz",
  );
});

test("ensureBinary downloads, verifies sha256, and caches binary", async () => {
  const cacheDir = mkdtempSync(join(tmpdir(), "dais-npm-test-"));
  try {
    const fakeBin = new TextEncoder().encode("#!/bin/sh\necho dais-ok\n");
    const expected = sha256Hex(fakeBin);
    let calls = 0;

    const fakeFetch: typeof fetch = async () => {
      calls += 1;
      return new Response(fakeBin, { status: 200 });
    };

    const binPath = await ensureBinary({
      cacheDir,
      version: "0.1.0",
      target: "x86_64-unknown-linux-gnu",
      expectedSha256: expected,
      fetchFn: fakeFetch,
    });
    assert.ok(binPath.endsWith("dais"));
    assert.equal(calls, 1);

    // Second call uses cached binary without fetching.
    await ensureBinary({
      cacheDir,
      version: "0.1.0",
      target: "x86_64-unknown-linux-gnu",
      fetchFn: fakeFetch,
    });
    assert.equal(calls, 1);

    assert.throws(() => verifyChecksum(fakeBin, "0".repeat(64)), /checksum mismatch/);
  } finally {
    rmSync(cacheDir, { recursive: true, force: true });
  }
});
