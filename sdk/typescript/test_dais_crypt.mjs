import assert from "node:assert/strict";
import http from "node:http";
import { afterEach, beforeEach, describe, it } from "node:test";
import { DaisCryptClient, DaisCryptError } from "./index.mjs";

describe("DaisCryptClient", () => {
  let server;
  let baseUrl;
  let state;

  beforeEach(async () => {
    state = {
      ready: true,
      version: 1,
      encryptCount: 0,
      lastBody: null,
    };

    server = http.createServer(async (req, res) => {
      const sendJson = (status, payload) => {
        const body = JSON.stringify(payload);
        res.writeHead(status, {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(body),
        });
        res.end(body);
      };

      if (req.method === "GET" && req.url === "/healthz") {
        return sendJson(200, { status: "ok", service: "dais-crypt", version: "0.1.0" });
      }
      if (req.method === "GET" && req.url === "/readyz") {
        return state.ready
          ? sendJson(200, { status: "ready", provider: "local" })
          : sendJson(503, { error: "not_ready", message: "provider unavailable" });
      }

      if (req.headers.authorization !== "Bearer test-token-only") {
        return sendJson(401, { error: "unauthorized", message: "missing or invalid token" });
      }

      if (req.method === "GET" && req.url === "/v1/keys/app-key") {
        return sendJson(200, {
          key_name: "app-key",
          current_version: state.version,
          provider: "local",
          versions: [
            {
              version: state.version,
              algorithm: "AES-256-GCM",
              encrypt_count: state.encryptCount,
              max_encryptions: 1000,
              active: true,
            },
          ],
        });
      }

      const chunks = [];
      for await (const chunk of req) {
        chunks.push(chunk);
      }
      const rawBody = Buffer.concat(chunks).toString("utf8");
      state.lastBody = rawBody ? JSON.parse(rawBody) : {};
      const wantReceipt = req.headers["x-dais-receipt"] === "true";

      if (req.method === "POST" && req.url === "/v1/keys/app-key/encrypt") {
        state.encryptCount += 1;
        const payload = {
          key_name: "app-key",
          key_version: state.version,
          algorithm: "AES-256-GCM",
          nonce: Buffer.from("0123456789ab").toString("base64"),
          ciphertext: state.lastBody.plaintext,
        };
        if (wantReceipt) {
          payload.receipt = { id: "rcpt-1", op: "encrypt" };
        }
        return sendJson(200, payload);
      }

      if (req.method === "POST" && req.url === "/v1/keys/app-key/decrypt") {
        const payload = {
          key_name: "app-key",
          key_version: state.lastBody.key_version ?? state.version,
          plaintext: state.lastBody.ciphertext,
        };
        if (wantReceipt) {
          payload.receipt = { id: "rcpt-2", op: "decrypt" };
        }
        return sendJson(200, payload);
      }

      if (req.method === "POST" && req.url === "/v1/keys/app-key/rotate") {
        const prev = state.version;
        state.version += 1;
        const payload = {
          key_name: "app-key",
          key_version: state.version,
          previous_version: prev,
          algorithm: "AES-256-GCM",
        };
        if (wantReceipt) {
          payload.receipt = { id: "rcpt-3", op: "rotate" };
        }
        return sendJson(200, payload);
      }

      return sendJson(404, { error: "not_found", message: "unknown path" });
    });

    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterEach(async () => {
    await new Promise((resolve) => server.close(resolve));
  });

  it("checks healthz and readyz", async () => {
    const client = new DaisCryptClient({ baseUrl, authToken: "test-token-only" });
    assert.equal((await client.healthz()).status, "ok");
    assert.equal((await client.readyz()).status, "ready");

    state.ready = false;
    await assert.rejects(
      () => client.readyz(),
      (err) => err instanceof DaisCryptError && err.statusCode === 503 && err.code === "not_ready",
    );
  });

  it("encrypts, decrypts, rotates, and fetches metadata", async () => {
    const client = new DaisCryptClient({ baseUrl, authToken: "test-token-only" });
    const enc = await client.encrypt("app-key", "hello dais", { aad: "ctx:1", receipt: true });
    assert.equal(enc.key_name, "app-key");
    assert.equal(enc.key_version, 1);
    assert.deepEqual(enc.receipt, { id: "rcpt-1", op: "encrypt" });
    assert.equal(state.lastBody.aad, Buffer.from("ctx:1").toString("base64"));

    const dec = await client.decrypt("app-key", {
      ciphertext: enc.ciphertext,
      nonce: enc.nonce,
      keyVersion: enc.key_version,
      aad: "ctx:1",
      receipt: true,
    });
    assert.equal(dec.plaintext.toString("utf8"), "hello dais");
    assert.deepEqual(dec.receipt, { id: "rcpt-2", op: "decrypt" });

    const rot = await client.rotate("app-key", { receipt: true });
    assert.equal(rot.previous_version, 1);
    assert.equal(rot.key_version, 2);
    assert.deepEqual(rot.receipt, { id: "rcpt-3", op: "rotate" });

    const meta = await client.keyMetadata("app-key");
    assert.equal(meta.current_version, 2);
    assert.equal(meta.provider, "local");
    assert.equal(meta.versions[0].encrypt_count, 1);
  });

  it("raises DaisCryptError on unauthorized request", async () => {
    const unauth = new DaisCryptClient({ baseUrl });
    await assert.rejects(
      () => unauth.keyMetadata("app-key"),
      (err) => err instanceof DaisCryptError && err.statusCode === 401 && err.code === "unauthorized",
    );
  });
});
