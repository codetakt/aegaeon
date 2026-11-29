// Shared host ABI and result types for the Node and Web reference runtimes.
export type ArtifactManifest = Record<string, unknown> & {
  sha256?: string;
  sha512?: string;
  sri?: string;
  size_bytes?: number;
  artifact?: string;
  signature?: {
    file?: string;
    algorithm?: string;
    format?: string;
    public_key_fingerprint?: string;
    signed_at?: string;
  } | null;
};

export type JsonObject = Record<string, unknown>;

export type HandleEntry = { ptr: number; len: number };

export type MemorySlice = { ptr: number; len: number };

export type JwkLike = JsonObject & {
  kty?: unknown;
  crv?: unknown;
  x?: unknown;
  y?: unknown;
  n?: unknown;
  e?: unknown;
};

export type NormalizeIntegerSecondsResult = { present: boolean; seconds: bigint };

export type JwtParsedComponents = {
  signingInputHandle: number;
  signatureBytesHandle: number;
  issHandle: number;
  audHandle: number;
  expSeconds: bigint;
  nbfSeconds: bigint;
  iatSeconds: bigint;
  hasExp: number;
  hasNbf: number;
  hasIat: number;
  kidHandle: number;
  statusCode: number;
};

export type DpopParsedComponents = {
  signingInputHandle: number;
  signatureBytesHandle: number;
  publicKeyHandle: number;
  publicKeyFormat: number;
  htmHandle: number;
  htuHandle: number;
  jtiHandle: number;
  athHandle: number;
  iatSeconds: bigint;
  statusCode: number;
};

export type JwtClaimsInputFields = {
  signingInputHandle?: number;
  signatureBytesHandle?: number;
  publicKeyBytesHandle?: number;
  publicKeyFormat?: number;
  claimsIssuerHandle?: number;
  claimsAudienceHandle?: number;
  allowedAlgorithmsBitmask?: number;
  flags?: number;
  expectedIssuerHandle?: number;
  expectedAudienceHandle?: number;
  expSeconds?: bigint;
  nbfSeconds?: bigint;
  iatSeconds?: bigint;
  nowUnixTimeSeconds?: bigint;
};

export type DpopClaimsInputFields = {
  httpMethodBytesHandle?: number;
  httpUriBytesHandle?: number;
  signingInputHandle?: number;
  signatureBytesHandle?: number;
  publicKeyBytesHandle?: number;
  publicKeyFormat?: number;
  replayNamespaceHandle?: number;
  accessTokenHashHandle?: number;
  jtiBytesHandle?: number;
  allowedAlgorithmsBitmask?: number;
  flags?: number;
  reserved0?: number;
  iatSeconds?: bigint;
  nowUnixTimeSeconds?: bigint;
  maxAgeSeconds?: number;
  maxFutureSkewSeconds?: number;
};

export type JwtVerificationInputFields = {
  jwtCompactJwsHandle?: number;
  expectedIssuerHandle?: number;
  expectedAudienceHandle?: number;
  publicKeyBytesHandle?: number;
  nowUnixTimeSeconds?: bigint;
  allowedAlgorithmsBitmask?: number;
  publicKeyFormat?: number;
  flags?: number;
  reserved0?: number;
};

export type DpopVerificationInputFields = {
  httpMethodBytesHandle?: number;
  httpUriBytesHandle?: number;
  dpopCompactJwsHandle?: number;
  accessTokenHandle?: number;
  replayNamespaceHandle?: number;
  padding0?: number;
  nowUnixTimeSeconds?: bigint;
  maxAgeSeconds?: number;
  maxFutureSkewSeconds?: number;
  flags?: number;
  allowedAlgorithmsBitmask?: number;
  reserved0?: number;
  reserved1?: number;
};

export type JwtVerificationOutput<Bytes extends Uint8Array> = {
  payloadHash: Bytes;
  kidHash: Bytes;
  flags: number;
  statusCode: number;
  ok: boolean;
};

export type DpopVerificationOutput<Bytes extends Uint8Array> = {
  jktHash: Bytes;
  replayKeyHash: Bytes;
  jtiHash: Bytes;
  proofIatSeconds: bigint;
  flags: number;
  statusCode: number;
  ok: boolean;
};

export type PkceGenerateOutput = { statusCode: number; ok: boolean; challenge: string | null };

export type PkceVerifyOutput = { statusCode: number; ok: boolean };

export type WasmHostFunction = (...args: number[]) => number | void;

export type WasmHostImports = {
  VerifiedCore_Api_Claims_Runtime_host_replay_store_check_and_store: (
    nsPtr: number,
    nsLen: number,
    keyHashPtr: number,
    ttlMs: number
  ) => 0 | 1 | 2;
  vc_host_register_bytes: (ptr: number, len: number) => number;
  vc_host_release_handle: (handle: number) => void;
  Host_handle_data_ptr: (handle: number) => number;
  Host_handle_data_len: (handle: number) => number;
  Host_parse_jwt_compact: (handle: number, resultPtr: number) => 0 | 1;
  Host_parse_dpop_compact: (handle: number, resultPtr: number) => 0 | 1;
};
