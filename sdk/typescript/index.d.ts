export class DaisCryptError extends Error {
  readonly statusCode: number;
  readonly code: string;
  readonly serverMessage: string;
  constructor(statusCode: number, code: string, message: string);
}

export interface DaisCryptClientOptions {
  baseUrl?: string;
  authToken?: string;
  timeoutMs?: number;
}

export interface EncryptOptions {
  aad?: Uint8Array | Buffer | string;
  receipt?: boolean;
}

export interface EncryptResponse {
  key_name: string;
  key_version: number;
  algorithm: string;
  nonce: string;
  ciphertext: string;
  receipt?: Record<string, unknown>;
}

export interface DecryptParams {
  ciphertext: string;
  nonce: string;
  keyVersion?: number;
  aad?: Uint8Array | Buffer | string;
  receipt?: boolean;
}

export interface DecryptResponse {
  key_name: string;
  key_version: number;
  plaintext: Buffer;
  receipt?: Record<string, unknown>;
}

export interface RotateResponse {
  key_name: string;
  key_version: number;
  previous_version: number;
  algorithm: string;
  receipt?: Record<string, unknown>;
}

export interface KeyVersionMetadata {
  version: number;
  algorithm: string;
  encrypt_count: number;
  max_encryptions: number;
  active: boolean;
}

export interface KeyMetadataResponse {
  key_name: string;
  current_version: number;
  provider: string;
  versions: KeyVersionMetadata[];
}

export class DaisCryptClient {
  constructor(options?: DaisCryptClientOptions);
  encrypt(keyName: string, plaintext: Uint8Array | Buffer | string, options?: EncryptOptions): Promise<EncryptResponse>;
  decrypt(keyName: string, params: DecryptParams): Promise<DecryptResponse>;
  rotate(keyName: string, options?: { receipt?: boolean }): Promise<RotateResponse>;
  keyMetadata(keyName: string): Promise<KeyMetadataResponse>;
  healthz(): Promise<{ status: string; service: string; version: string }>;
  readyz(): Promise<{ status: string; provider: string }>;
}
