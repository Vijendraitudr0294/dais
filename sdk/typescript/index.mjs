/**
 * Zero-dependency ESM client for the dais-crypt EaaS HTTP API.
 */

export class DaisCryptError extends Error {
  /**
   * @param {number} statusCode
   * @param {string} code
   * @param {string} message
   */
  constructor(statusCode, code, message) {
    super(`${code} (HTTP ${statusCode}): ${message}`);
    this.name = "DaisCryptError";
    this.statusCode = statusCode;
    this.code = code;
    this.serverMessage = message;
  }
}

/**
 * @param {Uint8Array | Buffer | string} input
 * @returns {string}
 */
function toBase64(input) {
  if (typeof input === "string") {
    return Buffer.from(input, "utf8").toString("base64");
  }
  return Buffer.from(input).toString("base64");
}

/**
 * @param {string} keyName
 * @returns {string}
 */
function encodeKeyName(keyName) {
  if (!keyName || typeof keyName !== "string") {
    throw new TypeError("keyName must be a non-empty string");
  }
  return encodeURIComponent(keyName);
}

export class DaisCryptClient {
  /**
   * @param {object} [options]
   * @param {string} [options.baseUrl]
   * @param {string} [options.authToken]
   * @param {number} [options.timeoutMs]
   */
  constructor({ baseUrl = "http://127.0.0.1:8443", authToken = undefined, timeoutMs = 10000 } = {}) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.authToken = authToken;
    this.timeoutMs = timeoutMs;
  }

  /**
   * @param {string} method
   * @param {string} path
   * @param {object | undefined} body
   * @param {object} [opts]
   * @param {boolean} [opts.authenticated]
   * @param {boolean} [opts.receipt]
   * @returns {Promise<any>}
   */
  async _request(method, path, body, { authenticated = true, receipt = false } = {}) {
    const headers = { Accept: "application/json" };
    let serialized;

    if (body !== undefined) {
      serialized = JSON.stringify(body);
      headers["Content-Type"] = "application/json";
    }
    if (authenticated && this.authToken) {
      headers.Authorization = `Bearer ${this.authToken}`;
    }
    if (receipt) {
      headers["X-Dais-Receipt"] = "true";
    }

    let response;
    try {
      response = await fetch(`${this.baseUrl}${path}`, {
        method,
        headers,
        body: serialized,
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new DaisCryptError(0, "transport_error", msg);
    }

    const raw = await response.text();
    let parsed = {};
    if (raw) {
      try {
        parsed = JSON.parse(raw);
      } catch {
        parsed = { message: raw };
      }
    }

    if (!response.ok) {
      const code = typeof parsed?.error === "string" ? parsed.error : "http_error";
      const message =
        typeof parsed?.message === "string" ? parsed.message : response.statusText || "request failed";
      throw new DaisCryptError(response.status, code, message);
    }

    return parsed;
  }

  /**
   * @param {string} keyName
   * @param {Uint8Array | Buffer | string} plaintext
   * @param {{ aad?: Uint8Array | Buffer | string; receipt?: boolean }} [options]
   */
  async encrypt(keyName, plaintext, { aad = undefined, receipt = false } = {}) {
    const payload = { plaintext: toBase64(plaintext) };
    if (aad !== undefined) {
      payload.aad = toBase64(aad);
    }
    return this._request("POST", `/v1/keys/${encodeKeyName(keyName)}/encrypt`, payload, { receipt });
  }

  /**
   * @param {string} keyName
   * @param {{ ciphertext: string; nonce: string; keyVersion?: number; aad?: Uint8Array | Buffer | string; receipt?: boolean }} params
   */
  async decrypt(keyName, { ciphertext, nonce, keyVersion = undefined, aad = undefined, receipt = false }) {
    const payload = { ciphertext, nonce };
    if (keyVersion !== undefined) {
      payload.key_version = keyVersion;
    }
    if (aad !== undefined) {
      payload.aad = toBase64(aad);
    }
    const result = await this._request("POST", `/v1/keys/${encodeKeyName(keyName)}/decrypt`, payload, {
      receipt,
    });
    return {
      ...result,
      plaintext: Buffer.from(result.plaintext, "base64"),
    };
  }

  /**
   * @param {string} keyName
   * @param {{ receipt?: boolean }} [options]
   */
  async rotate(keyName, { receipt = false } = {}) {
    return this._request("POST", `/v1/keys/${encodeKeyName(keyName)}/rotate`, {}, { receipt });
  }

  /**
   * @param {string} keyName
   */
  async keyMetadata(keyName) {
    return this._request("GET", `/v1/keys/${encodeKeyName(keyName)}`);
  }

  async healthz() {
    return this._request("GET", "/healthz", undefined, { authenticated: false });
  }

  async readyz() {
    return this._request("GET", "/readyz", undefined, { authenticated: false });
  }
}
