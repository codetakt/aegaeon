#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import type { CreateClientRequest, UpdateClientRequest } from "../index.js";

type ManagementClientModule = typeof import("../index.js");
type MockResponse = {
  ok: boolean;
  status: number;
  headers: Headers & { getSetCookie(): string[] };
  json(): Promise<unknown>;
  text(): Promise<string>;
};
type MockResponseOptions = {
  status?: number;
  jsonBody?: unknown;
  textBody?: string | null;
  setCookies?: string[];
  headers?: Record<string, string>;
};
type FetchCall = {
  url: string;
  method: string;
  headers: Headers;
  body: BodyInit | null;
  credentials: RequestCredentials | null;
};
type FetchHandler = (call: FetchCall) => MockResponse | Promise<MockResponse>;

function parseJsonBody(call: FetchCall): unknown {
  if (call.body == null) {
    return undefined;
  }
  return JSON.parse(String(call.body));
}

const MANAGEMENT_CLIENT_MODULE_PATH = fs.existsSync(
  new URL("./management_client_reference.ts", import.meta.url),
)
  ? "./management_client_reference.ts"
  : "../dist/index.js";

const {
  MANAGEMENT_CLIENT_DEFAULTS,
  MANAGEMENT_OPENAPI_METADATA,
  ManagementApiError,
  createInMemoryCookieJar,
  createInMemoryManagementSessionStore,
  createManagementClient,
  readCookieValue,
} = (await import(MANAGEMENT_CLIENT_MODULE_PATH)) as ManagementClientModule;

let passed = 0;

function pass(message: string): void {
  passed += 1;
  console.log(`  [ok] ${message}`);
}

function mockResponse({
  status = 200,
  jsonBody = undefined,
  textBody = null,
  setCookies = [],
  headers: extraHeaders = {},
}: MockResponseOptions = {}): MockResponse {
  const headers = new Headers() as Headers & { getSetCookie(): string[] };
  if (jsonBody !== undefined) {
    headers.set("content-type", "application/json");
  } else {
    headers.set("content-type", "text/plain");
  }
  for (const [name, value] of Object.entries(extraHeaders)) {
    headers.set(name, value);
  }
  headers.getSetCookie = () => [...setCookies];
  if (setCookies.length > 0) {
    headers.set("set-cookie", setCookies.join(", "));
  }
  return {
    ok: status >= 200 && status < 300,
    status,
    headers,
    async json() {
      return jsonBody;
    },
    async text() {
      return textBody ?? (jsonBody === undefined ? "" : JSON.stringify(jsonBody));
    },
  };
}

function createFetchQueue(
  handlers: FetchHandler[],
): { fetchImpl: typeof fetch; calls: FetchCall[] } {
  const queue = [...handlers];
  const calls: FetchCall[] = [];
  const fetchImpl: typeof fetch = async (input, init = {}) => {
    if (queue.length === 0) {
      throw new Error("fetch queue exhausted");
    }
    const url = typeof input === "string" ? input : input.toString();
    const method = (init.method ?? "GET").toUpperCase();
    const headers = new Headers(init.headers ?? {});
    const call = {
      url,
      method,
      headers,
      body: init.body ?? null,
      credentials: init.credentials ?? null,
    };
    calls.push(call);
    const nextHandler = queue.shift();
    if (!nextHandler) {
      throw new Error("fetch queue exhausted");
    }
    return (await nextHandler(call)) as Response;
  };
  return { fetchImpl, calls };
}

async function testTrustEtags(): Promise<void> {
  const queue = createFetchQueue(["status", "anchors", "recovery", null].map(value => (call: FetchCall) => {
    assert.equal(call.method, "GET");
    return mockResponse({ headers: value ? { ETag: '"' + value + '"' } : {}, jsonBody: { revision: 1 } });
  }));
  const client = createManagementClient({
    baseUrl: "https://admin.example.test", fetchImpl: queue.fetchImpl,
    sessionStore: createInMemoryManagementSessionStore({ origin: "https://admin.example.test", csrfToken: "csrf" }),
  });
  const scope = { teamId: "team", environmentId: "env" };
  assert.equal((await client.getLocalAuthTrustStatus(scope)).etag, '"status"');
  assert.equal((await client.listLocalAuthTrustAnchors(scope)).etag, '"anchors"');
  assert.equal((await client.getRecoveryRequestByExactId({ ...scope, requestId: "req" })).etag, '"recovery"');
  assert.equal((await client.getLocalAuthTrustStatus(scope)).etag, null);
  pass("Trust and recovery reads expose exact ETags for conditional mutations");
}

async function testTrustRetirement(): Promise<void> {
  const queue = createFetchQueue([false, true].map(expected => (call: FetchCall) => {
    assert.equal(call.method, "POST");
    assert.ok(call.url.endsWith("/localAuthTrustAnchors/root/retire"));
    assert.equal(call.headers.get("if-match"), '"revision"');
    assert.equal(call.headers.get("x-aegaeon-management-step-up"), "proof");
    assert.deepEqual(parseJsonBody(call), { reason: "rotate", retireDependentCrls: expected });
    return mockResponse({ jsonBody: { id: "root" } });
  }));
  const client = createManagementClient({
    baseUrl: "https://admin.example.test", fetchImpl: queue.fetchImpl,
    sessionStore: createInMemoryManagementSessionStore({ origin: "https://admin.example.test", csrfToken: "csrf" }),
  });
  const input = { teamId: "team", environmentId: "env", anchorId: "root",
    ifMatch: '"revision"', stepUpToken: "proof", reason: "rotate" };
  await client.retireLocalAuthTrustAnchor(input);
  await client.retireLocalAuthTrustAnchor({ ...input, retireDependentCrls: true });
  assert.equal(queue.calls.length, 2);
  pass("Trust retirement requires explicit consent to supersede dependent CRLs");
}

async function testLtiRegistrationOperations(): Promise<void> {
  const pathParams = { teamId: "team/one", environmentId: "env/one" };
  const clientId = "tool/é?one";
  const configuration = { schemaVersion: 1, status: "disabled", deployments: [] };
  const body = { clientId, baseRevision: 0, configuration };
  const queue = createFetchQueue([
    (call) => {
      const url = new URL(call.url);
      assert.equal(call.method, "GET");
      assert.equal(url.pathname, "/api/v1/teams/team%2Fone/environments/env%2Fone/lti/registrations");
      assert.equal(url.searchParams.get("clientId"), clientId);
      return mockResponse({ jsonBody: { registration: { revision: 1 } } });
    },
    (call) => {
      assert.equal(call.method, "PUT");
      assert.equal(call.headers.get("origin"), "https://admin.example.test");
      assert.equal(call.headers.get("x-csrf-token"), "csrf-lti");
      assert.equal(call.credentials, "include");
      assert.deepEqual(parseJsonBody(call), body);
      return mockResponse({ jsonBody: { revision: 1 } });
    },
    (call) => {
      assert.equal(call.method, "POST");
      assert.ok(call.url.endsWith("/lti/registrations/activate"));
      assert.equal(call.headers.get("x-csrf-token"), "csrf-lti");
      assert.deepEqual(parseJsonBody(call), { clientId, revision: 1 });
      return mockResponse({ status: 409, jsonBody: { errorCode: "base_revision_mismatch", message: "Stale revision" } });
    },
  ]);
  const client = createManagementClient({
    baseUrl: "https://admin.example.test", fetchImpl: queue.fetchImpl,
    sessionStore: createInMemoryManagementSessionStore({ origin: "https://admin.example.test", csrfToken: "csrf-lti" }),
  });
  assert.deepEqual(await client.requestOperation("getLtiRegistration", { pathParams, query: { clientId } }), { registration: { revision: 1 } });
  assert.deepEqual(await client.requestOperation("replaceLtiRegistration", { pathParams, body }), { revision: 1 });
  await assert.rejects(() => client.requestOperation("activateLtiRegistration", { pathParams, body: { clientId, revision: 1 } }),
    (error) => error instanceof ManagementApiError && error.status === 409);
  assert.equal(queue.calls.length, 3);
  pass("LTI registration operations preserve scope, query, CSRF and conflict responses without retries");
}

async function testUploadBrandAsset(): Promise<void> {
  const selected = { teamId: "team/one", environmentId: "env/one" };
  const png = "iVBORw0KGgo=";
  const staged = { digest: "a".repeat(64), bytes: 80 };
  const queue = createFetchQueue([201, 200].map((status) => (call: FetchCall) => {
    assert.equal(call.method, "POST");
    assert.equal(new URL(call.url).pathname, "/api/v1/teams/team%2Fone/environments/env%2Fone/brandAssets");
    assert.equal(call.credentials, "include");
    assert.equal(call.headers.get("origin"), "https://admin.example.test");
    assert.equal(call.headers.get("x-csrf-token"), "csrf-asset");
    assert.deepEqual(parseJsonBody(call), { png });
    return mockResponse({ status, jsonBody: staged });
  }));
  const client = createManagementClient({
    baseUrl: "https://admin.example.test", fetchImpl: queue.fetchImpl,
    sessionStore: createInMemoryManagementSessionStore({ origin: "https://admin.example.test", csrfToken: "csrf-asset" }),
  });
  for (let attempt = 0; attempt < 2; attempt += 1) {
    assert.deepEqual(await client.uploadBrandAsset({ ...selected, png }), staged);
  }
  pass("brand asset staging uses the authenticated Environment route for new and existing images");
}

async function testPaletteAcknowledgment(): Promise<void> {
  const target = { teamId: "team-1", environmentId: "env-1", configurationVersionId: "draft-1" };
  const path = "/api/v1/teams/team-1/environments/env-1/configurationVersions";
  const etag = '"draft-preview"';
  const reason = "Reviewed the contrast of the primary action in both themes";
  const warning = {
    scheme: "light", foreground: "onPrimary", background: "primary", measuredRatio: 3, requiredRatio: 4.5,
  };
  const review = {
    fingerprint: "reviewed-colors",
    diagnostics: {
      field: "presentation.colors",
      pairs: [warning],
      pickerOptions: {
        light: {
          normal: { background: "#ffffff", foreground: "#132b30", identifierForeground: "#364b4f", border: "#132b30" },
          hover: { background: "#ecf1f0", foreground: "#132b30", identifierForeground: "#364b4f", border: "#132b30" },
          focus: "#132b30",
        },
        dark: {
          normal: { background: "#94d1dc", foreground: "#102428", border: "#94d1dc" },
          hover: { background: "#a4dae2", foreground: "#102428", border: "#a4dae2" },
          focus: "#a4dae2",
        },
      },
    },
  };
  const queue = createFetchQueue([
    (call) => {
      assert.equal(new URL(call.url).pathname, path);
      assert.deepEqual(JSON.parse(String(call.body)), {
        baseConfigurationVersionId: "active-1", configurationDocument: {}, previewPaletteWarnings: true,
      });
      return mockResponse({ status: 201, jsonBody: { id: target.configurationVersionId } });
    },
    (call) => {
      assert.equal(call.method, "GET");
      assert.equal(new URL(call.url).pathname, path + "/draft-1");
      return mockResponse({ headers: { ETag: etag }, jsonBody: { paletteReview: review } });
    },
    (call) => {
      assert.equal(call.method, "POST");
      assert.equal(new URL(call.url).pathname, path + "/draft-1/activate");
      assert.equal(call.headers.get("if-match"), etag);
      assert.equal(call.headers.get("x-csrf-token"), "test-csrf");
      assert.deepEqual(JSON.parse(String(call.body)), { paletteAcknowledgmentReason: reason });
      return mockResponse({ jsonBody: {} });
    },
    () => mockResponse({ headers: { ETag: '"active-version"' }, jsonBody: {
      paletteAcknowledgment: { ...review, reason, actorId: "admin-1", environmentId: target.environmentId,
        configurationVersionId: target.configurationVersionId, acceptedAt: "2026-12-01T00:00:00Z" },
    } }),
    () => mockResponse({ status: 412, jsonBody: { errorCode: "precondition_failed", message: "Preview changed" } }),
    (call) => {
      assert.equal(call.headers.has("if-match"), false);
      assert.deepEqual(JSON.parse(String(call.body)), {});
      return mockResponse({ jsonBody: {} });
    },
    () => mockResponse({ jsonBody: { id: "older-server" } }),
  ]);
  const client = createManagementClient({ baseUrl: "https://admin.example.test", fetchImpl: queue.fetchImpl,
    sessionStore: createInMemoryManagementSessionStore({ origin: "https://admin.example.test", csrfToken: "test-csrf" }),
  });
  await client.createConfigurationVersion({ teamId: target.teamId, environmentId: target.environmentId,
    baseConfigurationVersionId: "active-1", configurationDocument: {}, previewPaletteWarnings: true });
  const draft = await client.getConfigurationVersion(target);
  assert.equal(draft.etag, etag);
  assert.deepEqual(draft.paletteReview?.diagnostics.pairs[0], warning);
  const acknowledgment = { ...target, ifMatch: draft.etag, paletteAcknowledgmentReason: reason };
  await client.activateConfigurationVersion(acknowledgment);
  const active = await client.getConfigurationVersion(target);
  assert.equal(active.paletteAcknowledgment?.fingerprint, draft.paletteReview?.fingerprint);
  assert.equal(active.paletteAcknowledgment?.reason, reason);
  await assert.rejects(() => client.activateConfigurationVersion(acknowledgment),
    (error) => error instanceof ManagementApiError && error.status === 412);
  await client.activateConfigurationVersion(target);
  assert.equal((await client.getConfigurationVersion(target)).etag, null);
  assert.equal(queue.calls.length, 7);
  pass("version preview and acknowledgment preserve the ETag, CSRF, decision receipt and stale-preview error");
}

async function testLocalAttributes(): Promise<void> {
  const source = { namespace: "local", revision: 1, values: { department: "Engineering", contact: null },
    provenance: { kind: "local", authority: "management:admin", source_revision: "1", observed_at: 1, expires_at: null } };
  const sessionStore = createInMemoryManagementSessionStore({
    origin: "https://admin.example.test", teamId: "team/one", csrfToken: "csrf-attributes",
  });
  const queue = createFetchQueue([
    (call) => {
      assert.equal(call.method, "GET");
      assert.equal(call.url, "https://admin.example.test/api/v1/teams/team%2Fone/environments/env%2Fone/users/user%2Fone/attributes");
      return mockResponse({ jsonBody: { userId: "user/one", sources: [source] }, headers: { etag: '"current"' } });
    },
    (call) => {
      assert.equal(call.method, "PUT");
      assert.equal(call.headers.get("origin"), "https://admin.example.test");
      assert.equal(call.headers.get("x-csrf-token"), "csrf-attributes");
      assert.equal(call.headers.get("if-match"), '"current"');
      assert.equal(call.credentials, "include");
      assert.deepEqual(parseJsonBody(call), { baseRevision: 0, values: source.values });
      return mockResponse({ jsonBody: { userId: "user/one", source } });
    },
    (call) => {
      assert.equal(call.headers.get("if-match"), null);
      return mockResponse({ status: 409, jsonBody: { errorCode: "base_version_mismatch", message: "Stale revision" } });
    },
    () => mockResponse({ status: 412, jsonBody: { errorCode: "precondition_failed", message: "Stale ETag" } }),
  ]);
  const client = createManagementClient({ baseUrl: "https://admin.example.test", fetchImpl: queue.fetchImpl, sessionStore });
  const target = { environmentId: "env/one", userId: "user/one" };
  const read = await client.getUserAttributes(target);
  assert.deepEqual(read, { userId: "user/one", sources: [source], etag: '"current"' });
  assert.deepEqual(await client.replaceLocalAttributes({ ...target, baseRevision: 0, values: source.values, ifMatch: read.etag }), { userId: "user/one", source });
  for (const status of [409, 412]) {
    await assert.rejects(() => client.replaceLocalAttributes({ ...target, baseRevision: 0, values: {} }),
      (error) => error instanceof ManagementApiError && error.status === status);
  }
  for (const baseRevision of [-1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
    assert.throws(() => client.replaceLocalAttributes({ ...target, baseRevision, values: {} }), TypeError);
  }
  const cyclic: Record<string, unknown> = {}; cyclic.self = cyclic;
  const accessor = Object.defineProperty({}, "value", { enumerable: true, get: () => { throw new Error("getter must not execute"); } });
  for (const values of [
    { department: undefined }, { score: NaN }, { score: Infinity }, { score: -Infinity },
    { nested: [undefined] }, { nested: [() => 1] }, { nested: [Symbol("bad")] },
    { nested: [1n] }, { nested: new Date() }, { nested: new Map() },
    { nested: new Array(1) }, { nested: cyclic }, { nested: accessor },
    { nested: Object.defineProperty({}, "hidden", { value: 1 }) },
    { nested: { [Symbol("hidden")]: 1 } },
  ]) {
    assert.throws(() => client.replaceLocalAttributes({ ...target, baseRevision: 0, values }), TypeError);
  }
  assert.equal(queue.calls.length, 4);
  pass("local attribute replacements reject lossy non-JSON data before transport");
  pass("local attributes preserve scope, values, revision, write guards and conditional errors");
}

async function testAttributeSnapshotDuringCsrfPriming(): Promise<void> {
  const values = JSON.parse('{"nested":{"__proto__":"ordinary data"},"items":[1,null,"x"]}') as Record<string, unknown>;
  const initial = JSON.parse(JSON.stringify(values));
  const queue = createFetchQueue([
    () => {
      values.nested = undefined;
      values.items = [NaN];
      return mockResponse({ jsonBody: { status: "ok" }, setCookies: ["csrf_token=fresh; Path=/"] });
    },
    (call) => {
      assert.equal(call.headers.get("x-csrf-token"), "fresh");
      assert.deepEqual(parseJsonBody(call), { baseRevision: 0, values: initial });
      return mockResponse({ jsonBody: { source: { values: initial } } });
    },
    () => mockResponse({ jsonBody: { userId: "user", sources: [] } }),
  ]);
  const client = createManagementClient({ baseUrl: "https://admin.example.test", fetchImpl: queue.fetchImpl,
    sessionStore: createInMemoryManagementSessionStore({ origin: "https://admin.example.test", teamId: "team" }) });
  const target = { environmentId: "env", userId: "user" };
  await client.replaceLocalAttributes({ ...target, baseRevision: 0, values });
  assert.equal((await client.getUserAttributes(target)).etag, null);
  for (const invalid of [{ large: "x".repeat(262_144) }, { items: new Array(1025).fill(null) }]) {
    assert.throws(() => client.replaceLocalAttributes({ ...target, baseRevision: 0, values: invalid }), TypeError);
  }
  assert.equal(queue.calls.length, 3);
  pass("local attribute writes snapshot JSON before asynchronous CSRF priming and enforce limits");
}

async function testApplicationAuthorization(): Promise<void> {
  const body: import("../index.js").ApplicationAuthorizationUpdate = {
    clientId: "application-client",
    subject: "user-1",
    baseRevision: 0,
    authority: "membership-service",
    sourceRevision: 1,
    audiences: ["https://api.example.test"],
    claims: {
      roles: ["USER"],
      organization_roles: [{ organization_id: "organization-1", roles: ["ORGANIZATION_STAFF"] }],
    },
    enabled: true,
    reason: "Apply membership revision 1",
  };
  const sessionStore = createInMemoryManagementSessionStore({
    teamId: "team/default",
    origin: "https://admin.example.test",
    csrfToken: "csrf-projection",
  });
  const queue = createFetchQueue([
    (call) => {
      assert.equal(call.method, "POST");
      assert.equal(call.url,
        "https://admin.example.test/api/v1/teams/team%2Fdefault/environments/env%2F1/application-authorizations");
      assert.equal(call.headers.get("origin"), "https://admin.example.test");
      assert.equal(call.headers.get("x-csrf-token"), "csrf-projection");
      assert.equal(call.headers.get("content-type"), "application/json");
      assert.equal(call.credentials, "include");
      assert.deepEqual(parseJsonBody(call), body);
      return mockResponse({ jsonBody: { revision: 1 } });
    },
    (call) => {
      assert.deepEqual(parseJsonBody(call), { ...body, enabled: false });
      return mockResponse({ status: 409, jsonBody: {
        errorCode: "base_revision_mismatch", message: "Stale revision", requestId: "projection-409",
      } });
    },
  ]);
  const client = createManagementClient({
    baseUrl: "https://admin.example.test", fetchImpl: queue.fetchImpl, sessionStore,
  });
  const input = { environmentId: "env/1", ...body };
  const result = await client.updateApplicationAuthorization(input);
  assert.deepEqual(result, { revision: 1 });
  assert.equal(Object.isFrozen(result), true);
  pass("application authorization sends the audited projection with Origin, CSRF and credentials");
  await assert.rejects(
    () => client.updateApplicationAuthorization({ ...input, enabled: false }),
    (error) => {
      assert.ok(error instanceof ManagementApiError);
      assert.equal(error.status, 409);
      assert.equal(error.operationId, "update_application_authorization");
      assert.equal(error.errorCode, "base_revision_mismatch");
      assert.equal(error.requestId, "projection-409");
      return true;
    },
  );
  assert.equal(queue.calls.length, 2);
  pass("application authorization preserves revision conflicts without retrying or changing authority");

  for (const revision of [-1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER + 1]) {
    assert.throws(() => client.updateApplicationAuthorization({ ...input, baseRevision: revision }), TypeError);
  }
  for (const revision of [0, -1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
    assert.throws(() => client.updateApplicationAuthorization({ ...input, sourceRevision: revision }), TypeError);
  }
  assert.equal(queue.calls.length, 2);
  pass("unsafe or invalid projection revisions fail before transport");

  for (const revision of [undefined, 0, -1, 0.5, "1", Number.MAX_SAFE_INTEGER + 1]) {
    const invalidQueue = createFetchQueue([() => mockResponse({ jsonBody: { revision } })]);
    const invalidClient = createManagementClient({
      baseUrl: "https://admin.example.test", fetchImpl: invalidQueue.fetchImpl, sessionStore,
    });
    await assert.rejects(() => invalidClient.updateApplicationAuthorization(input), TypeError);
    assert.equal(invalidQueue.calls.length, 1);
  }
  const boundaryQueue = createFetchQueue([(call) => {
    assert.deepEqual(parseJsonBody(call), {
      ...body, baseRevision: Number.MAX_SAFE_INTEGER - 1, sourceRevision: Number.MAX_SAFE_INTEGER,
    });
    return mockResponse({ jsonBody: { revision: Number.MAX_SAFE_INTEGER } });
  }]);
  const boundaryClient = createManagementClient({
    baseUrl: "https://admin.example.test", fetchImpl: boundaryQueue.fetchImpl, sessionStore,
  });
  assert.equal((await boundaryClient.updateApplicationAuthorization({
    ...input, baseRevision: Number.MAX_SAFE_INTEGER - 1, sourceRevision: Number.MAX_SAFE_INTEGER,
  })).revision, Number.MAX_SAFE_INTEGER);
  pass("projection responses reject missing or rounded revisions and accept the safe integer boundary");

  const noOriginQueue = createFetchQueue([]);
  const noOriginClient = createManagementClient({
    baseUrl: "https://admin.example.test", fetchImpl: noOriginQueue.fetchImpl,
    sessionStore: createInMemoryManagementSessionStore({ teamId: "team-1", csrfToken: "csrf-projection" }),
  });
  await assert.rejects(() => noOriginClient.updateApplicationAuthorization(input), /origin is required/);
  assert.equal(noOriginQueue.calls.length, 0);
  const noCsrfQueue = createFetchQueue([(call) => {
    assert.equal(call.method, "GET");
    assert.match(call.url, /\/system\/health$/);
    return mockResponse({ jsonBody: { status: "ok" } });
  }]);
  const noCsrfClient = createManagementClient({
    baseUrl: "https://admin.example.test", fetchImpl: noCsrfQueue.fetchImpl,
    sessionStore: createInMemoryManagementSessionStore({ teamId: "team-1", origin: "https://admin.example.test" }),
  });
  await assert.rejects(() => noCsrfClient.updateApplicationAuthorization(input), /CSRF token was not available/);
  assert.equal(noCsrfQueue.calls.length, 1);
  pass("projection writes require Origin and successful CSRF priming");
}

function testClientDpopRequestTypes(): void {
  const create: CreateClientRequest = {
    baseConfigurationVersionId: "cfg-1", name: "Client", clientType: "confidential",
    redirectUris: ["https://client.example/callback"], dpopBoundAccessTokens: true,
  };
  const update: UpdateClientRequest = {
    baseConfigurationVersionId: "cfg-1", dpopBoundAccessTokens: false,
  };
  // @ts-expect-error Explicit null is rejected by the create API contract.
  const nullCreate: CreateClientRequest = { ...create, dpopBoundAccessTokens: null };
  // @ts-expect-error Omission is allowed, but explicit null is not a PATCH value.
  const nullUpdate: UpdateClientRequest = { ...update, dpopBoundAccessTokens: null };
  // @ts-expect-error Truthy strings must not satisfy the public boolean type.
  const stringUpdate: UpdateClientRequest = { ...update, dpopBoundAccessTokens: "true" };
  void [create, update, nullCreate, nullUpdate, stringUpdate];
  pass("typed client DPoP requests accept booleans and reject null or strings");
}

async function testClientDpopMetadata(): Promise<void> {
  const storedClient = {
    id: "client-1", environmentId: "env-1", clientIdentifier: "dpop-client",
    name: "DPoP client", clientType: "confidential",
    redirectUris: ["https://client.example/callback"], allowedGrantTypes: ["authorization_code"],
    allowedResponseTypes: ["code"], allowedScopes: ["openid"],
    tokenEndpointAuthenticationMethod: "client_secret_basic", requirePkce: true,
    createdAt: "2026-10-02T00:00:00Z", updatedAt: "2026-10-02T00:00:00Z",
  };
  const environment = {
    id: "env-1", teamId: "team-1", tenantId: "tenant-1", name: "Test", slug: "test",
    issuerHost: "issuer.example", issuerUrl: "https://issuer.example",
    activeConfigurationVersionId: "cfg-1",
    createdAt: "2026-10-02T00:00:00Z", updatedAt: "2026-10-02T00:00:00Z",
  };
  const sessionStore = createInMemoryManagementSessionStore({
    teamId: "team-1", origin: "https://admin.example", csrfToken: "fixture-csrf",
  });
  for (const required of [true, false]) {
    const logoutUris = ["https://client.example/signed-out"];
    const response = { ...storedClient, postLogoutRedirectUris: logoutUris, dpopBoundAccessTokens: required };
    const queue = createFetchQueue([
      () => mockResponse({ jsonBody: { clients: [response], pageInfo: null } }),
      () => mockResponse({ jsonBody: response }),
      (call) => {
        assert.equal(call.method, "POST");
        assert.deepEqual((parseJsonBody(call) as Record<string, unknown>).postLogoutRedirectUris, logoutUris);
        assert.equal((parseJsonBody(call) as Record<string, unknown>).dpopBoundAccessTokens, required);
        return mockResponse({ jsonBody: { client: response, environment } });
      },
      (call) => {
        assert.equal(call.method, "PATCH");
        assert.equal((parseJsonBody(call) as Record<string, unknown>).dpopBoundAccessTokens, required);
        return mockResponse({ jsonBody: { client: response, environment } });
      },
      (call) => {
        assert.equal(call.method, "PATCH");
        assert.equal(Object.hasOwn(parseJsonBody(call) as object, "dpopBoundAccessTokens"), false);
        return mockResponse({ jsonBody: { client: response, environment } });
      },
    ]);
    const client = createManagementClient({
      baseUrl: "https://issuer.example", sessionStore, fetchImpl: queue.fetchImpl,
    });
    assert.equal((await client.listClients({ environmentId: "env-1" })).clients[0]?.dpopBoundAccessTokens, required);
    assert.equal((await client.getClient({ environmentId: "env-1", clientId: "client-1" })).dpopBoundAccessTokens, required);
    const created = await client.createClient({
      environmentId: "env-1", baseConfigurationVersionId: "cfg-1", name: "DPoP client",
      clientType: "confidential", redirectUris: ["https://client.example/callback"],
      dpopBoundAccessTokens: required, postLogoutRedirectUris: logoutUris,
    });
    assert.deepEqual(created.client.postLogoutRedirectUris, logoutUris);
    assert.equal(created.client.dpopBoundAccessTokens, required);
    const updated = await client.updateClient({
      environmentId: "env-1", clientId: "client-1", baseConfigurationVersionId: "cfg-1",
      dpopBoundAccessTokens: required,
    });
    assert.equal(updated.client.dpopBoundAccessTokens, required);
    const unchanged = await client.updateClient({
      environmentId: "env-1", clientId: "client-1", baseConfigurationVersionId: "cfg-1",
    });
    assert.equal(unchanged.client.dpopBoundAccessTokens, required);
    assert.equal(queue.calls.length, 5);
    pass(`client list/get/create/update preserve DPoP requirement ${required}`);
  }
  for (const value of [undefined, null, "false", 0, {}]) {
    const queue = createFetchQueue([
      () => mockResponse({ jsonBody: { ...storedClient, dpopBoundAccessTokens: value } }),
    ]);
    const client = createManagementClient({
      baseUrl: "https://issuer.example", sessionStore, fetchImpl: queue.fetchImpl,
    });
    await assert.rejects(
      () => client.getClient({ environmentId: "env-1", clientId: "client-1" }),
      /client\.dpopBoundAccessTokens must be a boolean/,
    );
  }
  pass("client responses reject missing, null and nonboolean DPoP requirements");
}

async function testOrganizationOperations(): Promise<void> {
  const pathParams = {
    team: "f6652d2b-0a2f-4436-b886-04fc45c190cc",
    environment: "510a3daf-e15f-4b29-a30b-39de589cf049",
    domain: "340ee98a-190b-44fa-ab57-ebf8f0ab20a9",
  };
  const etag = '"org-version:opaque"';
  const body = { identifier: "学級/É/e\u0301", reason: "Create requested organization" };
  let cancelled = false;
  const stream = new ReadableStream<Uint8Array>({
    start(controller) { controller.enqueue(new TextEncoder().encode('{"record":"header"}\n')); },
    cancel() { cancelled = true; },
  });
  const queue = createFetchQueue([
    (call) => {
      assert.equal(call.method, "POST");
      assert.equal(call.url, `https://admin.example/api/v1/teams/${pathParams.team}/environments/${pathParams.environment}/organization-domains/${pathParams.domain}/organizations`);
      assert.equal(call.headers.get("x-csrf-token"), "fixture-csrf");
      assert.equal(call.headers.get("origin"), "https://admin.example");
      assert.equal(call.headers.get("if-match"), etag);
      assert.equal(call.headers.get("idempotency-key"), "org-create-fixture");
      assert.deepEqual(parseJsonBody(call), body);
      return mockResponse({ jsonBody: body, headers: { ETag: etag } });
    },
    (call) => {
      assert.equal(call.method, "HEAD");
      return mockResponse({ headers: { ETag: etag } });
    },
    (call) => {
      assert.equal(call.method, "GET");
      return { ...mockResponse(), body: stream,
        json: async () => { throw new Error("stream must not buffer as JSON"); },
        text: async () => { throw new Error("stream must not buffer as text"); },
      };
    },
    () => mockResponse({ status: 412, jsonBody: {
      errorCode: "precondition_failed", message: "Current version required",
    } }),
  ]);
  const client = createManagementClient({ baseUrl: "https://admin.example", fetchImpl: queue.fetchImpl,
    sessionStore: createInMemoryManagementSessionStore({ origin: "https://admin.example", csrfToken: "fixture-csrf" }),
  });
  const created = await client.requestOperationWithMetadata("organizationDomainPostByDomainOrganizations", {
    pathParams, body, headers: { "If-Match": etag, "Idempotency-Key": "org-create-fixture" },
  });
  assert.deepEqual(created.data, body);
  assert.equal(created.headers.get("etag"), etag);
  assert.equal(created.status, 200);
  assert.equal(await client.requestOperation("organizationDomainHeadByDomainSnapshot", { pathParams }), null);
  const received = await client.requestOperation<ReadableStream<Uint8Array>>("organizationDomainGetByDomainSnapshot", { pathParams });
  assert.equal(received, stream);
  await received.cancel();
  assert.equal(cancelled, true);
  await assert.rejects(client.requestOperation("organizationDomainPostByDomainOrganizations", { pathParams, body }),
    (error: unknown) => error instanceof ManagementApiError && error.status === 412);
  assert.equal(queue.calls.length, 4, "no retry after stale precondition");
  pass("Organizations preserve scoped paths, exact identifiers, write guards, ETags and stream cancellation");
}

async function testInvitationDisplayMetadata(): Promise<void> {
  const pathParams = { team: "team", environment: "env", domain: "domain" };
  const currentTag = '"display-2"';
  const queue = createFetchQueue([
    (call) => {
      assert.equal(call.method, "HEAD");
      assert.equal(new URL(call.url).pathname, "/api/v1/teams/team/environments/env/organization-domains/domain/role-policy/display");
      return mockResponse({ headers: { ETag: currentTag } });
    },
    (call) => {
      assert.equal(call.method, "PATCH");
      assert.equal(new URL(call.url).pathname, "/api/v1/teams/team/environments/env/organization-domains/domain/role-policy/display");
      assert.equal(call.headers.get("if-match"), currentTag);
      assert.equal(call.headers.get("idempotency-key"), "role-display-fixture");
      assert.equal(call.headers.get("x-csrf-token"), "fixture-csrf");
      return mockResponse({ jsonBody: { labels: { member: "Member" } } });
    },
  ]);
  const client = createManagementClient({
    baseUrl: "https://admin.example", fetchImpl: queue.fetchImpl,
    sessionStore: createInMemoryManagementSessionStore({ origin: "https://admin.example", csrfToken: "fixture-csrf" }),
  });
  const rolePolicy = await client.requestOperationWithMetadata("headRoleDisplay", { pathParams });
  assert.equal(rolePolicy.data, null);
  assert.equal(rolePolicy.headers.get("etag"), currentTag);
  await client.requestOperation("patchRoleDisplay", {
    pathParams, headers: { "If-Match": currentTag, "Idempotency-Key": "role-display-fixture" },
    body: { labels: { member: "Member" }, reason: "Name the offered role" },
  });
  pass("hosted invitation display operations preserve paths, ETags and CSRF");
}

async function main() {
  console.log("=== @aegaeon/management-client Tests ===");
  testClientDpopRequestTypes();
  await testClientDpopMetadata();
  await testInvitationDisplayMetadata();
  await testUploadBrandAsset();
  await testPaletteAcknowledgment();

  assert.equal(MANAGEMENT_OPENAPI_METADATA.title, "Aegaeon Management API");
  assert.equal(MANAGEMENT_OPENAPI_METADATA.version, "v1");
  assert.equal(MANAGEMENT_OPENAPI_METADATA.sourceArtifact, "generated/openapi/aegaeon-management-api.v1.json");
  assert.equal(MANAGEMENT_CLIENT_DEFAULTS.csrfCookieName, "csrf_token");
  assert.equal(MANAGEMENT_CLIENT_DEFAULTS.sessionCookieName, "aegaeon_admin_session");
  pass("exports OpenAPI metadata and default cookie names");

  const cookieJar = createInMemoryCookieJar({
    initialCookies: {
      session: "seed",
    },
  });
  cookieJar.applySetCookieHeaders({
    getSetCookie() {
      return [
        "csrf_token=csrf-123; Path=/; SameSite=Lax",
        "aegaeon_admin_session=sid-123; Path=/api/v1; HttpOnly; SameSite=Lax; Max-Age=28800",
      ];
    },
  });
  assert.equal(cookieJar.get("csrf_token"), "csrf-123");
  assert.equal(cookieJar.get("aegaeon_admin_session"), "sid-123");
  assert.match(cookieJar.toHeader() ?? "", /csrf_token=csrf-123/);
  pass("cookie jar captures Set-Cookie headers and renders a Cookie header");

  assert.equal(readCookieValue("a=1; csrf_token=tok-123; b=2", "csrf_token"), "tok-123");
  pass("readCookieValue extracts the requested cookie");

  const dcrSessionStore = createInMemoryManagementSessionStore({
    origin: "https://admin.example.com",
    teamId: "team-default",
    csrfToken: "csrf-dcr",
    cookieJar: createInMemoryCookieJar({
      initialCookies: {
        csrf_token: "csrf-dcr",
        aegaeon_admin_session: "sid-dcr",
      },
    }),
  });
  const dcrQueue = createFetchQueue([
    (call) => {
      assert.equal(call.method, "GET");
      assert.match(
        call.url,
        /\/api\/v1\/teams\/team-default\/environments\/env-1\/dcrBearerToken$/,
      );
      return mockResponse({
        status: 200,
        jsonBody: {
          environmentId: "env-1",
          configured: false,
        },
      });
    },
    async (call) => {
      assert.equal(call.method, "PUT");
      assert.equal(call.headers.get("origin"), "https://admin.example.com");
      assert.equal(call.headers.get("x-csrf-token"), "csrf-dcr");
      assert.deepEqual(JSON.parse(String(call.body)), {
        token: "0123456789abcdef0123456789abcdef",
      });
      return mockResponse({
        status: 200,
        jsonBody: {
          environmentId: "env-1",
          configured: true,
          hashAlgorithm: "sha256",
          updatedAt: "2026-06-07T00:00:00.000Z",
        },
      });
    },
    (call) => {
      assert.equal(call.method, "DELETE");
      assert.equal(call.headers.get("x-csrf-token"), "csrf-dcr");
      assert.match(
        call.url,
        /\/api\/v1\/teams\/team-default\/environments\/env-1\/dcrBearerToken$/,
      );
      return mockResponse({ status: 204 });
    },
  ]);
  const dcrClient = createManagementClient({
    baseUrl: "https://issuer.example.com",
    fetchImpl: dcrQueue.fetchImpl,
    sessionStore: dcrSessionStore,
    defaultTeamId: "team-default",
  });
  const dcrStatus = await dcrClient.getDcrBearerTokenStatus({ environmentId: "env-1" });
  assert.equal(dcrStatus.configured, false);
  const configuredDcrStatus = await dcrClient.putDcrBearerToken({
    environmentId: "env-1",
    token: "0123456789abcdef0123456789abcdef",
  });
  assert.equal(configuredDcrStatus.hashAlgorithm, "sha256");
  assert.equal(await dcrClient.deleteDcrBearerToken({ environmentId: "env-1" }), null);
  pass("DCR bearer token operations use the environment control-plane path");

  const browserCookieReader = () => "csrf_token=browser-csrf; other=value";
  const browserSessionStore = createInMemoryManagementSessionStore({
    origin: "https://admin.example.com",
    teamId: "team-default",
    cookieReader: browserCookieReader,
  });
  assert.equal(browserSessionStore.syncCsrfToken(), "browser-csrf");
  assert.equal(browserSessionStore.getState().csrfToken, "browser-csrf");
  pass("session store can derive the CSRF token from a browser cookie reader");

  const { fetchImpl, calls } = createFetchQueue([
    () => mockResponse({
      status: 200,
      textBody: "ok",
      setCookies: ["csrf_token=csrf-123; Path=/; SameSite=Lax"],
    }),
    (call) => {
      assert.equal(call.headers.get("origin"), "https://admin.example.com");
      assert.equal(call.headers.get("x-csrf-token"), "csrf-123");
      assert.match(call.headers.get("cookie") ?? "", /csrf_token=csrf-123/);
      return mockResponse({
        status: 204,
        setCookies: [
          "aegaeon_admin_session=sid-123; Path=/api/v1; HttpOnly; SameSite=Lax; Max-Age=28800",
        ],
      });
    },
    (call) => {
      assert.match(call.url, /\/api\/v1\/teams\?pageSize=25$/);
      assert.match(call.headers.get("cookie") ?? "", /aegaeon_admin_session=sid-123/);
      return mockResponse({
        status: 200,
        jsonBody: {
          teams: [
            {
              id: "team-1",
              name: "Platform",
              slug: "platform",
              createdAt: "2026-03-11T00:00:00Z",
              updatedAt: "2026-03-11T00:00:00Z",
            },
          ],
          pageInfo: null,
        },
      });
    },
    (call) => {
      assert.match(call.url, /\/api\/v1\/teams\/team-default\/tenants$/);
      return mockResponse({
        status: 200,
        jsonBody: {
          tenants: [
            {
              id: "tenant-1",
              teamId: "team-default",
              slug: "primary",
              name: "Primary",
              region: "ap-northeast-1",
              createdAt: "2026-03-11T00:00:00Z",
              updatedAt: "2026-03-11T00:00:00Z",
            },
          ],
          pageInfo: null,
        },
      });
    },
    (call) => {
      assert.match(call.url, /\/api\/v1\/teams\/team-default\/environments\/env-1\/policies$/);
      assert.equal(call.headers.get("x-csrf-token"), "csrf-123");
      return mockResponse({
        status: 200,
        jsonBody: {
          environment: {
            id: "env-1",
            teamId: "team-default",
            tenantId: "tenant-1",
            name: "Prod",
            slug: "prod",
            issuerHost: "issuer.example.com",
            issuerUrl: "https://issuer.example.com",
            activeConfigurationVersionId: "cfg-1",
            createdAt: "2026-03-11T00:00:00Z",
            updatedAt: "2026-03-11T00:00:00Z",
          },
          policy: {
            pkceRequired: true,
            dcrEnabled: true,
            requireStateParameter: true,
            strictAuthorizeRedirect: true,
            requireClientAuthToken: true,
            requireClientAuthPar: true,
            requireClientAuthIntrospection: true,
            requireClientAuthRevocation: true,
            dpopStrict: true,
            dpopIatWindowSeconds: 300,
            dpopRequireNonce: true,
            dpopNonceTtlSeconds: 300,
            parExpiresInSeconds: 90,
            privateKeyJwtEnabled: true,
            clientJwtAllowedAlgs: ["PS256"],
            clientJwtRequireKid: true,
            jwtLeewaySeconds: 60,
            pkjwtJtiWindowSeconds: 300,
            jwtBearerAllowClientSubject: false,
            jwtBearerJtiWindowSeconds: 300,
            requestObjectJtiTtlSeconds: 300,
            jwtAccessTokensEnabled: false,
            jwtIntrospectionEnabled: false,
            jwtIntrospectionExpSeconds: 60,
            authorizationDetailsTypesSupported: ["payment_initiation"],
            acrValuesSupported: ["urn:pwd", "urn:mfa"],
            defaultAcr: "urn:mfa",
            localPasswordAcr: "urn:pwd",
            dcrRequirePkceForPublic: true,
            dcrRequirePkceForConfidential: true,
            dcrRequireSenderConstrained: true,
            dcrAllowedSenderMethods: ["dpop"],
            ssaLeewaySeconds: 60,
            oidcEnabled: true,
            oidcEnableDiscovery: true,
            oidcEnableUserinfo: true,
            oidcEnableLogout: true,
            oidcEnableBackchannelLogout: true,
            oidcLogoutSessionTtlSeconds: 300,
            oidcBackchannelLogoutTimeoutSeconds: 10,
            oidcRequireNonce: true,
            mtlsEnabled: false,
            mtlsAliasParEnabled: false,
            allowedSigningAlgorithms: ["RS256"],
            allowedGrantTypes: ["authorization_code", "refresh_token"],
            allowedResponseTypes: ["code"],
            accessTokenTimeToLiveSeconds: 3600,
            idTokenTimeToLiveSeconds: 600,
            refreshTokenTimeToLiveSeconds: 86400,
            authorizationCodeTimeToLiveSeconds: 600,
            authSessionTtlSeconds: 28800,
            authMaxSessions: 10000,
            stepupChallengeTtlSeconds: 300,
            upstreamAuthTtlSeconds: 300,
            upstreamLogoutRelayTtlSeconds: 300,
          },
        },
      });
    },
    (call) => {
      assert.match(
        call.url,
        new RegExp(
          [
            "/api/v1/teams/team-default/environments/env-1/oauthProfiles",
            "\\?configurationVersionId=cfg-1&pageSize=20$",
          ].join(""),
        ),
      );
      return mockResponse({
        status: 200,
        jsonBody: {
          oauthProfiles: [
            {
              id: "profile-1",
              environmentId: "env-1",
              configurationVersionId: "cfg-1",
              name: "Upstream Profile",
              description: "Initial upstream profile",
              profileType: "UPSTREAM",
              oauthVersion: "OAUTH2_1",
              isDefault: true,
              requirePkce: true,
              requireStateParameter: true,
              requireIssParameter: false,
              allowImplicit: false,
              allowRopc: false,
              senderConstrained: "DPOP",
              enforceRefreshSenderBinding: false,
              allowedGrantTypes: ["authorization_code", "refresh_token"],
              allowedResponseTypes: ["code"],
              tokenEndpointAuthMethodsAllowed: ["client_secret_basic"],
              expiresAt: null,
              status: "ACTIVE",
              createdAt: "2026-03-11T00:00:00Z",
              updatedAt: "2026-03-11T00:00:00Z",
            },
          ],
          pageInfo: null,
        },
      });
    },
    (call) => {
      assert.match(
        call.url,
        new RegExp(
          [
            "/api/v1/teams/team-default/environments/env-1/oauthProfiles",
            "\\?configurationVersionId=cfg-1$",
          ].join(""),
        ),
      );
      assert.equal(call.method, "POST");
      return mockResponse({
        status: 200,
        jsonBody: {
          oauthProfile: {
            id: "profile-1",
            environmentId: "env-1",
            configurationVersionId: "cfg-1",
            name: "Upstream Profile",
            description: "Initial upstream profile",
            profileType: "UPSTREAM",
            oauthVersion: "OAUTH2_1",
            isDefault: true,
            requirePkce: true,
            requireStateParameter: true,
            requireIssParameter: false,
            allowImplicit: false,
            allowRopc: false,
            senderConstrained: "DPOP",
            enforceRefreshSenderBinding: false,
            allowedGrantTypes: ["authorization_code", "refresh_token"],
            allowedResponseTypes: ["code"],
            tokenEndpointAuthMethodsAllowed: ["client_secret_basic"],
            expiresAt: null,
            status: "ACTIVE",
            createdAt: "2026-03-11T00:00:00Z",
            updatedAt: "2026-03-11T00:00:00Z",
          },
          environment: {
            id: "env-1",
            teamId: "team-default",
            tenantId: "tenant-1",
            name: "Prod",
            slug: "prod",
            issuerHost: "issuer.example.com",
            issuerUrl: "https://issuer.example.com",
            activeConfigurationVersionId: "cfg-1",
            createdAt: "2026-03-11T00:00:00Z",
            updatedAt: "2026-03-11T00:00:00Z",
          },
        },
      });
    },
    (call) => {
      assert.match(
        call.url,
        /\/api\/v1\/teams\/team-default\/environments\/env-1\/oauthProfiles\/profile-1$/,
      );
      assert.equal(call.method, "GET");
      return mockResponse({
        status: 200,
        jsonBody: {
          id: "profile-1",
          environmentId: "env-1",
          configurationVersionId: "cfg-1",
          name: "Upstream Profile",
          description: "Initial upstream profile",
          profileType: "UPSTREAM",
          oauthVersion: "OAUTH2_1",
          isDefault: true,
          requirePkce: true,
          requireStateParameter: true,
          requireIssParameter: false,
          allowImplicit: false,
          allowRopc: false,
          senderConstrained: "DPOP",
          enforceRefreshSenderBinding: false,
          allowedGrantTypes: ["authorization_code", "refresh_token"],
          allowedResponseTypes: ["code"],
          tokenEndpointAuthMethodsAllowed: ["client_secret_basic"],
          expiresAt: null,
          status: "ACTIVE",
          createdAt: "2026-03-11T00:00:00Z",
          updatedAt: "2026-03-11T00:00:00Z",
        },
      });
    },
    (call) => {
      assert.match(
        call.url,
        /\/api\/v1\/teams\/team-default\/environments\/env-1\/oauthProfiles\/profile-1$/,
      );
      assert.equal(call.method, "PATCH");
      return mockResponse({
        status: 200,
        jsonBody: {
          oauthProfile: {
            id: "profile-1",
            environmentId: "env-1",
            configurationVersionId: "cfg-1",
            name: "Upstream Profile Updated",
            description: "Updated upstream profile",
            profileType: "UPSTREAM",
            oauthVersion: "OAUTH2_1",
            isDefault: true,
            requirePkce: true,
            requireStateParameter: true,
            requireIssParameter: false,
            allowImplicit: false,
            allowRopc: false,
            senderConstrained: "DPOP",
            enforceRefreshSenderBinding: true,
            allowedGrantTypes: ["authorization_code", "refresh_token"],
            allowedResponseTypes: ["code"],
            tokenEndpointAuthMethodsAllowed: ["client_secret_basic"],
            expiresAt: null,
            status: "ACTIVE",
            createdAt: "2026-03-11T00:00:00Z",
            updatedAt: "2026-03-12T00:00:00Z",
          },
          environment: {
            id: "env-1",
            teamId: "team-default",
            tenantId: "tenant-1",
            name: "Prod",
            slug: "prod",
            issuerHost: "issuer.example.com",
            issuerUrl: "https://issuer.example.com",
            activeConfigurationVersionId: "cfg-1",
            createdAt: "2026-03-11T00:00:00Z",
            updatedAt: "2026-03-11T00:00:00Z",
          },
        },
      });
    },
    (call) => {
      assert.match(
        call.url,
        new RegExp(
          [
            "/api/v1/teams/team-default/environments/env-1/connections",
            "\\?configurationVersionId=cfg-1&pageSize=50$",
          ].join(""),
        ),
      );
      assert.equal(call.method, "GET");
      return mockResponse({
        status: 200,
        jsonBody: {
          connections: [],
          pageInfo: null,
        },
      });
    },
    (call) => {
      assert.match(
        call.url,
        new RegExp(
          [
            "/api/v1/teams/team-default/environments/env-1/connections",
            "\\?configurationVersionId=cfg-1$",
          ].join(""),
        ),
      );
      assert.equal(call.method, "POST");
      return mockResponse({
        status: 200,
        jsonBody: {
          connection: {
            id: "conn-1",
            environmentId: "env-1",
            configurationVersionId: "cfg-1",
            oauthProfileId: "profile-1",
            connectionIdentifier: "upstream-oidc",
            name: "Upstream OIDC",
            connectionType: "OIDC",
            issuerUrl: "https://idp.example.test",
            clientId: "upstream-client",
            clientAuthMethod: "client_secret_basic",
            status: "ACTIVE",
            createdAt: "2026-03-11T00:00:00Z",
            updatedAt: "2026-03-11T00:00:00Z",
          },
          environment: {
            id: "env-1",
            teamId: "team-default",
            tenantId: "tenant-1",
            name: "Prod",
            slug: "prod",
            issuerHost: "issuer.example.com",
            issuerUrl: "https://issuer.example.com",
            activeConfigurationVersionId: "cfg-1",
            createdAt: "2026-03-11T00:00:00Z",
            updatedAt: "2026-03-11T00:00:00Z",
          },
        },
      });
    },
    (call) => {
      assert.match(
        call.url,
        /\/api\/v1\/teams\/team-default\/environments\/env-1\/connections\/conn-1$/,
      );
      assert.equal(call.method, "GET");
      return mockResponse({
        status: 200,
        jsonBody: {
          id: "conn-1",
          environmentId: "env-1",
          configurationVersionId: "cfg-1",
          oauthProfileId: "profile-1",
          connectionIdentifier: "upstream-oidc",
          name: "Upstream OIDC",
          connectionType: "OIDC",
          issuerUrl: "https://idp.example.test",
          clientId: "upstream-client",
          clientAuthMethod: "client_secret_basic",
          status: "ACTIVE",
          createdAt: "2026-03-11T00:00:00Z",
          updatedAt: "2026-03-11T00:00:00Z",
        },
      });
    },
    (call) => {
      assert.match(
        call.url,
        /\/api\/v1\/teams\/team-default\/environments\/env-1\/connections\/conn-1$/,
      );
      assert.equal(call.method, "PATCH");
      return mockResponse({
        status: 200,
        jsonBody: {
          connection: {
            id: "conn-1",
            environmentId: "env-1",
            configurationVersionId: "cfg-1",
            oauthProfileId: "profile-1",
            connectionIdentifier: "upstream-oidc",
            name: "Upstream OIDC Updated",
            connectionType: "OIDC",
            issuerUrl: "https://idp.example.test/issuer",
            clientId: "upstream-client",
            clientAuthMethod: "client_secret_post",
            status: "DISABLED",
            createdAt: "2026-03-11T00:00:00Z",
            updatedAt: "2026-03-12T00:00:00Z",
          },
          environment: {
            id: "env-1",
            teamId: "team-default",
            tenantId: "tenant-1",
            name: "Prod",
            slug: "prod",
            issuerHost: "issuer.example.com",
            issuerUrl: "https://issuer.example.com",
            activeConfigurationVersionId: "cfg-1",
            createdAt: "2026-03-11T00:00:00Z",
            updatedAt: "2026-03-11T00:00:00Z",
          },
        },
      });
    },
    (call) => {
      assert.match(
        call.url,
        /\/api\/v1\/teams\/team-default\/environments\/env-1\/connections\/conn-1$/,
      );
      assert.equal(call.method, "DELETE");
      return mockResponse({
        status: 204,
      });
    },
    (call) => {
      assert.match(
        call.url,
        new RegExp(
          [
            "/api/v1/teams/team-default/environments/env-1/accountLinks",
            "\\?pageSize=50",
            "&upstreamIssuer=idp\\.example\\.test",
            "&upstreamSubject=stack-e2e-user-r0w0",
            "&endUserSubject=stack-e2e-user-r0w0",
            "&endUserEmail=stack-e2e-user-r0w0%40example\\.test",
            "&connectionIdentifier=upstream-oidc$",
          ].join(""),
        ),
      );
      assert.equal(call.method, "GET");
      return mockResponse({
        status: 200,
        jsonBody: {
          accountLinks: [
            {
              id: "link-1",
              environmentId: "env-1",
              connectionId: "conn-1",
              connectionIdentifier: "upstream-oidc",
              connectionName: "Upstream OIDC Updated",
              upstreamIssuer: "https://idp.example.test/issuer",
              endUserId: "user-1",
              endUserSubject: "stack-e2e-user-r0w0",
              endUserEmail: "stack-e2e-user-r0w0@example.test",
              endUserStatus: "ACTIVE",
              hasRefreshToken: true,
              createdAt: "2026-03-11T00:00:00Z",
              lastUsedAt: null,
            },
          ],
          pageInfo: null,
        },
      });
    },
    (call) => {
      assert.match(
        call.url,
        /\/api\/v1\/teams\/team-default\/environments\/env-1\/accountLinks$/,
      );
      assert.equal(call.method, "POST");
      const body = JSON.parse(String(call.body));
      assert.equal(body.connectionId, "conn-1");
      assert.equal(body.upstreamSubject, "stack-e2e-user-r0w0");
      assert.equal(body.endUserId, "user-1");
      return mockResponse({
        status: 201,
        jsonBody: {
          id: "link-2",
          environmentId: "env-1",
          connectionId: "conn-1",
          connectionIdentifier: "upstream-oidc",
          connectionName: "Upstream OIDC Updated",
          upstreamIssuer: "https://idp.example.test/issuer",
          endUserId: "user-1",
          endUserSubject: "stack-e2e-user-r0w0",
          endUserEmail: "stack-e2e-user-r0w0@example.test",
          endUserStatus: "ACTIVE",
          hasRefreshToken: false,
          createdAt: "2026-03-11T00:00:00Z",
          lastUsedAt: null,
        },
      });
    },
    (call) => {
      assert.match(
        call.url,
        /\/api\/v1\/teams\/team-default\/environments\/env-1\/accountLinks\/conflictPreview$/,
      );
      assert.equal(call.method, "POST");
      const body = JSON.parse(String(call.body));
      assert.equal(body.connectionId, "conn-1");
      assert.equal(body.upstreamSubject, "stack-e2e-user-r0w0");
      return mockResponse({
        status: 200,
        jsonBody: {
          requestedConnectionId: "conn-1",
          requestedConnectionIdentifier: "upstream-oidc",
          requestedConnectionName: "Upstream OIDC Updated",
          upstreamIssuer: "https://idp.example.test/issuer",
          upstreamSubject: "stack-e2e-user-r0w0",
          existingAccountLink: {
            id: "link-1",
            environmentId: "env-1",
            connectionId: "conn-1",
            connectionIdentifier: "upstream-oidc",
            connectionName: "Upstream OIDC Updated",
            upstreamIssuer: "https://idp.example.test/issuer",
            endUserId: "user-1",
            endUserSubject: "stack-e2e-user-r0w0",
            endUserEmail: "stack-e2e-user-r0w0@example.test",
            endUserStatus: "ACTIVE",
            hasRefreshToken: true,
            createdAt: "2026-03-11T00:00:00Z",
            lastUsedAt: null,
          },
          candidateEndUsers: [
            {
              endUser: {
                id: "user-1",
                environmentId: "env-1",
                subject: "stack-e2e-user-r0w0",
                email: "stack-e2e-user-r0w0@example.test",
                status: "ACTIVE",
                createdAt: "2026-03-11T00:00:00Z",
                updatedAt: "2026-03-11T00:00:00Z",
              },
              matchReasons: ["subject", "email"],
              recommended: true,
            },
            {
              endUser: {
                id: "user-2",
                environmentId: "env-1",
                subject: "stack-e2e-user-r0w0-relinked",
                email: "stack-e2e-user-r0w0@example.test",
                status: "ACTIVE",
                createdAt: "2026-03-11T00:05:00Z",
                updatedAt: "2026-03-11T00:05:00Z",
              },
              matchReasons: ["email"],
              recommended: false,
            },
          ],
        },
      });
    },
    (call) => {
      assert.match(
        call.url,
        /\/api\/v1\/teams\/team-default\/environments\/env-1\/accountLinks\/resolveConflict$/,
      );
      assert.equal(call.method, "POST");
      const body = JSON.parse(String(call.body));
      assert.equal(body.connectionId, "conn-1");
      assert.equal(body.upstreamSubject, "stack-e2e-user-r0w0");
      assert.equal(body.endUserId, "user-2");
      assert.equal(body.upstreamRefreshTokenHandling, "retain");
      assert.equal(body.lowConfidenceHandling, "allow_low_confidence");
      assert.equal(body.inactiveTargetHandling, "allow_inactive");
      return mockResponse({
        status: 200,
        jsonBody: {
          id: "link-1",
          environmentId: "env-1",
          connectionId: "conn-1",
          connectionIdentifier: "upstream-oidc",
          connectionName: "Upstream OIDC Updated",
          upstreamIssuer: "https://idp.example.test/issuer",
          endUserId: "user-2",
          endUserSubject: "stack-e2e-user-r0w0-relinked",
          endUserEmail: "stack-e2e-user-r0w0-relinked@example.test",
          endUserStatus: "ACTIVE",
          hasRefreshToken: true,
          createdAt: "2026-03-11T00:00:00Z",
          lastUsedAt: null,
        },
      });
    },
    (call) => {
      assert.match(
        call.url,
        /\/api\/v1\/teams\/team-default\/environments\/env-1\/accountLinks\/link-1$/,
      );
      assert.equal(call.method, "DELETE");
      return mockResponse({
        status: 204,
      });
    },
    (call) => {
      assert.match(
        call.url,
        /\/api\/v1\/teams\/team-default\/environments\/env-1\/accountLinks\/bulkRelink$/,
      );
      assert.equal(call.method, "POST");
      const body = JSON.parse(String(call.body));
      assert.deepEqual(body.accountLinkIds, ["link-1", "link-2"]);
      assert.equal(body.endUserId, "user-2");
      assert.equal(body.upstreamRefreshTokenHandling, "clear");
      assert.equal(body.inactiveTargetHandling, "allow_inactive");
      return mockResponse({
        status: 200,
        jsonBody: {
          accountLinks: [
            {
              id: "link-1",
              environmentId: "env-1",
              connectionId: "conn-1",
              connectionIdentifier: "upstream-oidc",
              connectionName: "Upstream OIDC Updated",
              upstreamIssuer: "https://idp.example.test/issuer",
              endUserId: "user-2",
              endUserSubject: "stack-e2e-user-r0w0-relinked",
              endUserEmail: "stack-e2e-user-r0w0-relinked@example.test",
              endUserStatus: "ACTIVE",
              hasRefreshToken: true,
              createdAt: "2026-03-11T00:00:00Z",
              lastUsedAt: null,
            },
            {
              id: "link-2",
              environmentId: "env-1",
              connectionId: "conn-1",
              connectionIdentifier: "upstream-oidc",
              connectionName: "Upstream OIDC Updated",
              upstreamIssuer: "https://idp.example.test/issuer",
              endUserId: "user-2",
              endUserSubject: "stack-e2e-user-r0w0-relinked",
              endUserEmail: "stack-e2e-user-r0w0-relinked@example.test",
              endUserStatus: "ACTIVE",
              hasRefreshToken: false,
              createdAt: "2026-03-11T00:00:00Z",
              lastUsedAt: null,
            },
          ],
        },
      });
    },
    (call) => {
      assert.match(
        call.url,
        /\/api\/v1\/teams\/team-default\/environments\/env-1\/accountLinks\/link-1\/relink$/,
      );
      assert.equal(call.method, "POST");
      const body = JSON.parse(String(call.body));
      assert.equal(body.endUserId, "user-2");
      assert.equal(body.upstreamRefreshTokenHandling, "retain");
      assert.equal(body.inactiveTargetHandling, "allow_inactive");
      return mockResponse({
        status: 200,
        jsonBody: {
          id: "link-1",
          environmentId: "env-1",
          connectionId: "conn-1",
          connectionIdentifier: "upstream-oidc",
          connectionName: "Upstream OIDC Updated",
          upstreamIssuer: "https://idp.example.test/issuer",
          endUserId: "user-2",
          endUserSubject: "stack-e2e-user-r0w0-relinked",
          endUserEmail: "stack-e2e-user-r0w0-relinked@example.test",
          endUserStatus: "ACTIVE",
          hasRefreshToken: true,
          createdAt: "2026-03-11T00:00:00Z",
          lastUsedAt: null,
        },
      });
    },
    (call) => {
      const url = new URL(call.url);
      assert.equal(
        url.pathname,
        "/api/v1/teams/team-default/environments/env-1/federationLogoutRecoveryIncidents",
      );
      assert.equal(call.method, "GET");
      assert.equal(url.searchParams.get("connectionId"), "conn-1");
      assert.equal(url.searchParams.get("status"), "OPEN");
      assert.equal(url.searchParams.get("recoveryPolicy"), "manual_review");
      assert.equal(url.searchParams.get("pageSize"), "10");
      return mockResponse({
        status: 200,
        jsonBody: {
          incidents: [
            {
              id: "incident-1",
              teamId: "team-default",
              tenantId: "tenant-1",
              environmentId: "env-1",
              connectionId: "conn-1",
              connectionIdentifier: "upstream-oidc",
              connectionName: "Upstream OIDC Updated",
              downstreamClientId: "client-identifier",
              upstreamIssuer: "https://idp.example.test/issuer",
              recoveryPolicy: "manual_review",
              status: "OPEN",
              sessionHintClaim: "sid-claim",
              sessionHintPresent: true,
              downstreamRedirectUri: "https://rp.example.test/logout/callback",
              downstreamStatePresent: true,
              failureReason: "logout_callback_timeout",
              requestId: "req-incident-1",
              createdAt: "2026-03-11T00:00:00Z",
              expiresAt: "2026-03-12T00:00:00Z",
              resolvedAt: null,
            },
          ],
          pageInfo: null,
        },
      });
    },
    (call) => {
      assert.equal(call.method, "GET");
      assert.equal(
        new URL(call.url).pathname,
        "/api/v1/teams/team-default/environments/env-1/" +
          "federationLogoutRecoveryIncidents/incident-1",
      );
      return mockResponse({
        status: 200,
        jsonBody: {
          id: "incident-1",
          teamId: "team-default",
          tenantId: "tenant-1",
          environmentId: "env-1",
          connectionId: "conn-1",
          connectionIdentifier: "upstream-oidc",
          connectionName: "Upstream OIDC Updated",
          downstreamClientId: "client-identifier",
          upstreamIssuer: "https://idp.example.test/issuer",
          recoveryPolicy: "manual_review",
          status: "OPEN",
          sessionHintClaim: "sid-claim",
          sessionHintPresent: true,
          downstreamRedirectUri: "https://rp.example.test/logout/callback",
          downstreamStatePresent: true,
          failureReason: "logout_callback_timeout",
          requestId: "req-incident-1",
          createdAt: "2026-03-11T00:00:00Z",
          expiresAt: "2026-03-12T00:00:00Z",
          resolvedAt: null,
        },
      });
    },
    (call) => {
      assert.equal(call.method, "POST");
      assert.equal(
        new URL(call.url).pathname,
        "/api/v1/teams/team-default/environments/env-1/" +
          "federationLogoutRecoveryIncidents/incident-1/clear",
      );
      assert.deepEqual(parseJsonBody(call), {
        reason: "confirmed downstream logout completion",
      });
      return mockResponse({
        status: 204,
      });
    },
    (call) => {
      assert.match(
        call.url,
        /\/api\/v1\/teams\/team-default\/environments\/env-1\/federationTrustAnchors$/,
      );
      assert.equal(call.method, "POST");
      return mockResponse({
        status: 200,
        jsonBody: {
          id: "anchor-1",
          environmentId: "env-1",
          entityId: "https://anchor.example.test",
          jwks: { keys: [{ kid: "anchor-key-1", kty: "RSA" }] },
          metadataPolicy: { federationEntity: { contacts: ["ops@example.test"] } },
          createdAt: "2026-03-11T00:00:00Z",
          updatedAt: "2026-03-11T00:00:00Z",
        },
      });
    },
    (call) => {
      assert.match(
        call.url,
        /\/api\/v1\/teams\/team-default\/environments\/env-1\/federationTrustAnchors\?pageSize=10$/,
      );
      assert.equal(call.method, "GET");
      return mockResponse({
        status: 200,
        jsonBody: {
          trustAnchors: [
            {
              id: "anchor-1",
              environmentId: "env-1",
              entityId: "https://anchor.example.test",
              jwks: { keys: [{ kid: "anchor-key-1", kty: "RSA" }] },
              metadataPolicy: { federationEntity: { contacts: ["ops@example.test"] } },
              createdAt: "2026-03-11T00:00:00Z",
              updatedAt: "2026-03-11T00:00:00Z",
            },
          ],
          pageInfo: null,
        },
      });
    },
    (call) => {
      assert.match(
        call.url,
        /\/api\/v1\/teams\/team-default\/environments\/env-1\/federationTrustAnchors\/anchor-1$/,
      );
      assert.equal(call.method, "GET");
      return mockResponse({
        status: 200,
        jsonBody: {
          id: "anchor-1",
          environmentId: "env-1",
          entityId: "https://anchor.example.test",
          jwks: { keys: [{ kid: "anchor-key-1", kty: "RSA" }] },
          metadataPolicy: { federationEntity: { contacts: ["ops@example.test"] } },
          createdAt: "2026-03-11T00:00:00Z",
          updatedAt: "2026-03-11T00:00:00Z",
        },
      });
    },
    (call) => {
      assert.match(
        call.url,
        /\/api\/v1\/teams\/team-default\/environments\/env-1\/federationEntityCache\?pageSize=10$/,
      );
      assert.equal(call.method, "GET");
      return mockResponse({
        status: 200,
        jsonBody: {
          entityCacheEntries: [
            {
              id: "entity-cache-1",
              environmentId: "env-1",
              entityId: "https://entity.example.test",
              entityConfigurationJws: "eyJhbGciOiJSUzI1NiJ9..signature",
              parsedStatement: { iss: "https://entity.example.test" },
              fetchedAt: "2026-03-11T00:00:00Z",
              expiresAt: "2026-03-12T00:00:00Z",
            },
          ],
          pageInfo: null,
        },
      });
    },
    (call) => {
      assert.match(
        call.url,
        new RegExp(
          [
            "/api/v1/teams/team-default/environments/env-1/",
            "federationEntityCache/entity-cache-1/refresh$",
          ].join(""),
        ),
      );
      assert.equal(call.method, "POST");
      return mockResponse({
        status: 200,
        jsonBody: {
          id: "entity-cache-1",
          environmentId: "env-1",
          entityId: "https://entity.example.test",
          entityConfigurationJws: "eyJhbGciOiJSUzI1NiJ9..signature",
          parsedStatement: {
            iss: "https://entity.example.test",
            refreshed: true,
          },
          fetchedAt: "2026-03-11T00:05:00Z",
          expiresAt: "2026-03-12T00:05:00Z",
        },
      });
    },
    (call) => {
      assert.match(
        call.url,
        new RegExp(
          [
            "/api/v1/teams/team-default/environments/env-1/",
            "federationEntityCache/entity-cache-1$",
          ].join(""),
        ),
      );
      assert.equal(call.method, "DELETE");
      return mockResponse({
        status: 204,
      });
    },
    (call) => {
      assert.match(
        call.url,
        /\/api\/v1\/teams\/team-default\/environments\/env-1\/federationTrustChains\?pageSize=10$/,
      );
      assert.equal(call.method, "GET");
      return mockResponse({
        status: 200,
        jsonBody: {
          trustChains: [
            {
              id: "trust-chain-1",
              environmentId: "env-1",
              leafEntityId: "https://entity.example.test",
              anchorEntityId: "https://anchor.example.test",
              chainJwts: [
                "eyJhbGciOiJSUzI1NiJ9.payload.signature",
                "eyJhbGciOiJSUzI1NiJ9.anchor.signature",
              ],
              resolvedAt: "2026-03-11T00:00:00Z",
              expiresAt: "2026-03-12T00:00:00Z",
            },
          ],
          pageInfo: null,
        },
      });
    },
    (call) => {
      assert.match(
        call.url,
        new RegExp(
          [
            "/api/v1/teams/team-default/environments/env-1/",
            "federationTrustChains/trust-chain-1/refresh$",
          ].join(""),
        ),
      );
      assert.equal(call.method, "POST");
      return mockResponse({
        status: 200,
        jsonBody: {
          id: "trust-chain-1",
          environmentId: "env-1",
          leafEntityId: "https://entity.example.test",
          anchorEntityId: "https://anchor.example.test",
          chainJwts: [
            "eyJhbGciOiJSUzI1NiJ9.payload.signature",
            "eyJhbGciOiJSUzI1NiJ9.anchor.signature",
          ],
          resolvedAt: "2026-03-11T00:05:00Z",
          expiresAt: "2026-03-12T00:05:00Z",
        },
      });
    },
    (call) => {
      assert.match(
        call.url,
        new RegExp(
          [
            "/api/v1/teams/team-default/environments/env-1/",
            "federationTrustChains/trust-chain-1$",
          ].join(""),
        ),
      );
      assert.equal(call.method, "DELETE");
      return mockResponse({
        status: 204,
      });
    },
    (call) => {
      assert.match(
        call.url,
        /\/api\/v1\/teams\/team-default\/environments\/env-1\/federationTrustAnchors\/anchor-1$/,
      );
      assert.equal(call.method, "DELETE");
      return mockResponse({
        status: 204,
      });
    },
    (call) => {
      assert.match(
        call.url,
        /\/api\/v1\/teams\/team-default\/environments\/env-1\/oauthProfiles\/profile-1$/,
      );
      assert.equal(call.method, "DELETE");
      return mockResponse({
        status: 204,
      });
    },
    (call) => {
      assert.match(call.url, /\/api\/v1\/teams\/team-default\/environments\/env-1\/clients$/);
      assert.equal(call.method, "POST");
      return mockResponse({
        status: 200,
        jsonBody: {
          client: {
            id: "client-1",
            environmentId: "env-1",
            clientIdentifier: "client-identifier",
            dpopBoundAccessTokens: false,
            name: "Console",
            clientType: "confidential",
            redirectUris: ["https://console.example.test/callback"],
            allowedGrantTypes: ["authorization_code", "refresh_token"],
            allowedResponseTypes: ["code"],
            allowedScopes: ["openid", "profile"],
            tokenEndpointAuthenticationMethod: "client_secret_post",
            requirePkce: true,
            createdAt: "2026-03-11T00:00:00Z",
            updatedAt: "2026-03-11T00:00:00Z",
          },
          environment: {
            id: "env-1",
            teamId: "team-default",
            tenantId: "tenant-1",
            name: "Prod",
            slug: "prod",
            issuerHost: "issuer.example.com",
            issuerUrl: "https://issuer.example.com",
            activeConfigurationVersionId: "cfg-2",
            createdAt: "2026-03-11T00:00:00Z",
            updatedAt: "2026-03-11T00:00:00Z",
          },
        },
      });
    },
    (call) => {
      assert.match(
        call.url,
        new RegExp(
          [
            "/api/v1/teams/team-default/auditEvents",
            "\\?pageSize=10",
            "&eventType=management\\.client\\.created",
            "&from=2026-03-10T00%3A00%3A00\\.000Z",
            "&to=2026-03-17T00%3A00%3A00\\.000Z$",
          ].join(""),
        ),
      );
      return mockResponse({
        status: 200,
        jsonBody: {
          auditEvents: [
            {
              id: "audit-1",
              teamId: "team-default",
              eventType: "management.client.created",
              category: "management",
              outcome: "success",
              severity: "info",
              occurredAt: "2026-03-11T00:00:00Z",
              actor: { actorType: "user", actorId: "user-1" },
              target: { targetType: "client", targetId: "client-1" },
              request: { requestId: "req-audit-1" },
            },
          ],
          pageInfo: null,
        },
      });
    },
    (call) => {
      const url = new URL(call.url);
      assert.equal(url.pathname, "/api/v1/teams/team-default/auditEvents/export");
      assert.equal(url.searchParams.get("eventType"), "management.client.created");
      assert.equal(url.searchParams.get("format"), "json");
      assert.equal(url.searchParams.get("limit"), "25");
      return mockResponse({
        status: 200,
        jsonBody: {
          totalCount: 1,
          exportedAt: "1760000000",
          timeRange: {
            from: "2026-03-10T00:00:00.000Z",
            to: "2026-03-17T00:00:00.000Z",
          },
          auditEvents: [
            {
              id: "audit-1",
              teamId: "team-default",
              eventType: "management.client.created",
              category: "management",
              outcome: "success",
              severity: "info",
              occurredAt: "2026-03-11T00:00:00Z",
              actor: { actorType: "user", actorId: "user-1" },
              target: { targetType: "client", targetId: "client-1" },
              request: { requestId: "req-audit-1" },
            },
          ],
        },
      });
    },
    (call) => {
      const url = new URL(call.url);
      assert.equal(url.pathname, "/api/v1/teams/team-default/auditEvents/export");
      assert.equal(url.searchParams.get("category"), "CONTROL_PLANE");
      assert.equal(url.searchParams.get("format"), "csv");
      assert.equal(url.searchParams.get("limit"), "50");
      return mockResponse({
        status: 200,
        textBody: [
          "id,event_type,outcome",
          "audit-1,management.client.created,success",
        ].join("\n"),
        headers: {
          "content-type": "text/csv; charset=utf-8",
        },
      });
    },
    (call) => {
      assert.match(
        call.url,
        new RegExp(
          [
            "/api/v1/teams/team-default/environments/env-1/auditEvents",
            "\\?pageSize=5",
            "&category=CONTROL_PLANE",
            "&from=2026-03-10T00%3A00%3A00\\.000Z",
            "&to=2026-03-17T00%3A00%3A00\\.000Z$",
          ].join(""),
        ),
      );
      return mockResponse({
        status: 200,
        jsonBody: {
          auditEvents: [],
          pageInfo: null,
        },
      });
    },
    (call) => {
      const url = new URL(call.url);
      assert.equal(
        url.pathname,
        "/api/v1/teams/team-default/environments/env-1/auditEvents/export",
      );
      assert.equal(url.searchParams.get("category"), "CONTROL_PLANE");
      assert.equal(url.searchParams.get("format"), "json");
      assert.equal(url.searchParams.get("limit"), "10");
      return mockResponse({
        status: 200,
        jsonBody: {
          totalCount: 1,
          exportedAt: "1760000000",
          timeRange: {
            from: "2026-03-10T00:00:00.000Z",
            to: "2026-03-17T00:00:00.000Z",
          },
          auditEvents: [
            {
              id: "audit-env-1",
              teamId: "team-default",
              tenantId: "tenant-1",
              environmentId: "env-1",
              eventType: "management.clientSecret.revokedAll.v1",
              category: "management",
              outcome: "success",
              severity: "info",
              occurredAt: "2026-03-11T00:00:00Z",
              actor: { actorType: "user", actorId: "user-1" },
              target: { targetType: "client", targetId: "client-1" },
              request: { requestId: "req-audit-env-1" },
            },
          ],
        },
      });
    },
    (call) => {
      const url = new URL(call.url);
      assert.equal(
        url.pathname,
        "/api/v1/teams/team-default/environments/env-1/auditEvents/export",
      );
      assert.equal(url.searchParams.get("eventType"), "management.clientSecret.revokedAll.v1");
      assert.equal(url.searchParams.get("format"), "csv");
      assert.equal(url.searchParams.get("limit"), "25");
      return mockResponse({
        status: 200,
        textBody: [
          "id,event_type,outcome",
          "audit-env-1,management.clientSecret.revokedAll.v1,success",
        ].join("\n"),
      });
    },
  ]);

  const sessionStore = createInMemoryManagementSessionStore({
    origin: "https://admin.example.com",
    teamId: "team-default",
  });

  const client = createManagementClient({
    baseUrl: "https://admin.example.com",
    fetchImpl,
    sessionStore,
  });

  await client.createAuthenticationSession({
    email: "ops@example.com",
    password: "correct horse battery staple",
  });
  assert.equal(sessionStore.getState().cookieJar.get("aegaeon_admin_session"), "sid-123");
  pass("createAuthenticationSession primes CSRF state and captures the session cookie");

  const teamList = await client.listTeams({ pageSize: 25 });
  assert.equal(teamList.teams[0]?.name, "Platform");
  pass("listTeams validates the JSON response body");

  const tenantList = await client.listTenants();
  assert.equal(tenantList.tenants[0]?.teamId, "team-default");
  pass("default teamId is auto-inserted into scoped management paths");

  const policyPatch = await client.patchPolicies({
    environmentId: "env-1",
    baseConfigurationVersionId: "cfg-1",
    comment: "tighten defaults",
    dcrEnabled: true,
  });
  assert.equal(policyPatch.environment.id, "env-1");
  const allowedSigningAlgorithms = policyPatch.policy
    .allowedSigningAlgorithms as string[] | undefined;
  assert.equal(allowedSigningAlgorithms?.[0], "RS256");
  pass("patchPolicies validates policy and environment payloads");

  const oauthProfiles = await client.listOAuthProfiles({
    environmentId: "env-1",
    configurationVersionId: "cfg-1",
    pageSize: 20,
  });
  assert.equal(oauthProfiles.oauthProfiles[0]?.profileType, "UPSTREAM");
  pass("listOAuthProfiles validates the upstream profile listing used by connection UIs");

  const createdOAuthProfile = await client.createOAuthProfile({
    environmentId: "env-1",
    configurationVersionId: "cfg-1",
    name: "Upstream Profile",
    description: "Initial upstream profile",
    profileType: "UPSTREAM",
    oauthVersion: "OAUTH2_1",
    isDefault: true,
    requirePkce: true,
    requireStateParameter: true,
    requireIssParameter: false,
    allowImplicit: false,
    allowRopc: false,
    senderConstrained: "DPOP",
    enforceRefreshSenderBinding: false,
    allowedGrantTypes: ["authorization_code", "refresh_token"],
    allowedResponseTypes: ["code"],
    tokenEndpointAuthMethodsAllowed: ["client_secret_basic"],
  });
  assert.equal(createdOAuthProfile.oauthProfile.name, "Upstream Profile");
  assert.equal(createdOAuthProfile.environment.id, "env-1");
  pass(
    "createOAuthProfile returns the mutation payload shape needed " +
      "for upstream profile management",
  );

  const oauthProfile = await client.getOAuthProfile({
    environmentId: "env-1",
    oauthProfileId: "profile-1",
  });
  assert.equal(oauthProfile.id, "profile-1");
  assert.equal(oauthProfile.tokenEndpointAuthMethodsAllowed[0], "client_secret_basic");
  pass("getOAuthProfile resolves a single upstream profile");

  const updatedOAuthProfile = await client.updateOAuthProfile({
    environmentId: "env-1",
    oauthProfileId: "profile-1",
    name: "Upstream Profile Updated",
    description: "Updated upstream profile",
    enforceRefreshSenderBinding: true,
  });
  assert.equal(updatedOAuthProfile.oauthProfile.name, "Upstream Profile Updated");
  assert.equal(updatedOAuthProfile.oauthProfile.enforceRefreshSenderBinding, true);
  pass("updateOAuthProfile returns the updated upstream profile mutation payload");

  const connections = await client.listConnections({
    environmentId: "env-1",
    configurationVersionId: "cfg-1",
    pageSize: 50,
  });
  assert.equal(connections.connections.length, 0);
  pass("listConnections validates the empty upstream connection listing");

  const createdConnection = await client.createConnection({
    environmentId: "env-1",
    configurationVersionId: "cfg-1",
    connectionIdentifier: "upstream-oidc",
    name: "Upstream OIDC",
    issuerUrl: "https://idp.example.test",
    clientId: "upstream-client",
    clientAuthMethod: "client_secret_basic",
    status: "ACTIVE",
    oauthProfileId: "profile-1",
  });
  assert.equal(createdConnection.connection.connectionIdentifier, "upstream-oidc");
  assert.equal(createdConnection.environment.activeConfigurationVersionId, "cfg-1");
  pass("createConnection returns the mutation payload used by upstream connection UIs");

  const connection = await client.getConnection({
    environmentId: "env-1",
    connectionId: "conn-1",
  });
  assert.equal(connection.connectionType, "OIDC");
  assert.equal(connection.clientAuthMethod, "client_secret_basic");
  pass("getConnection resolves a single upstream connection");

  const updatedConnection = await client.updateConnection({
    environmentId: "env-1",
    connectionId: "conn-1",
    name: "Upstream OIDC Updated",
    issuerUrl: "https://idp.example.test/issuer",
    clientAuthMethod: "client_secret_post",
    status: "DISABLED",
    oauthProfileId: "profile-1",
  });
  assert.equal(updatedConnection.connection.name, "Upstream OIDC Updated");
  assert.equal(updatedConnection.connection.status, "DISABLED");
  pass("updateConnection returns the updated upstream connection mutation payload");

  await client.deleteConnection({
    environmentId: "env-1",
    connectionId: "conn-1",
  });
  pass("deleteConnection supports removing an upstream connection");

  const accountLinks = await client.listAccountLinks({
    teamId: "team-default",
    environmentId: "env-1",
    pageSize: 50,
    upstreamIssuer: "idp.example.test",
    upstreamSubject: "stack-e2e-user-r0w0",
    endUserSubject: "stack-e2e-user-r0w0",
    endUserEmail: "stack-e2e-user-r0w0@example.test",
    connectionIdentifier: "upstream-oidc",
  });
  assert.equal(accountLinks.accountLinks.length, 1);
  assert.equal(accountLinks.accountLinks[0]?.connectionName, "Upstream OIDC Updated");
  assert.equal(accountLinks.accountLinks[0]?.hasRefreshToken, true);
  pass("listAccountLinks validates upstream account link inventory");

  const createdAccountLink = await client.createAccountLink({
    teamId: "team-default",
    environmentId: "env-1",
    connectionId: "conn-1",
    upstreamSubject: "stack-e2e-user-r0w0",
    endUserId: "user-1",
  });
  assert.equal(createdAccountLink.connectionIdentifier, "upstream-oidc");
  assert.equal(createdAccountLink.endUserId, "user-1");
  pass("createAccountLink creates explicit upstream account links");

  const accountLinkConflictPreview = await client.previewAccountLinkConflict({
    teamId: "team-default",
    environmentId: "env-1",
    connectionId: "conn-1",
    upstreamSubject: "stack-e2e-user-r0w0",
  });
  assert.equal(accountLinkConflictPreview.requestedConnectionIdentifier, "upstream-oidc");
  assert.equal(accountLinkConflictPreview.upstreamIssuer, "https://idp.example.test/issuer");
  assert.equal(accountLinkConflictPreview.existingAccountLink?.id, "link-1");
  assert.equal(accountLinkConflictPreview.candidateEndUsers.length, 2);
  assert.equal(accountLinkConflictPreview.candidateEndUsers[0]?.endUser.id, "user-1");
  assert.deepEqual(accountLinkConflictPreview.candidateEndUsers[0]?.matchReasons, [
    "subject",
    "email",
  ]);
  assert.equal(accountLinkConflictPreview.candidateEndUsers[0]?.recommended, true);
  assert.equal(accountLinkConflictPreview.candidateEndUsers[1]?.endUser.id, "user-2");
  assert.deepEqual(accountLinkConflictPreview.candidateEndUsers[1]?.matchReasons, ["email"]);
  assert.equal(accountLinkConflictPreview.candidateEndUsers[1]?.recommended, false);
  pass("previewAccountLinkConflict surfaces conflicting upstream account links");

  const resolvedAccountLink = await client.resolveAccountLinkConflict({
    teamId: "team-default",
    environmentId: "env-1",
    connectionId: "conn-1",
    upstreamSubject: "stack-e2e-user-r0w0",
    endUserId: "user-2",
    upstreamRefreshTokenHandling: "retain",
    lowConfidenceHandling: "allow_low_confidence",
    inactiveTargetHandling: "allow_inactive",
  });
  assert.equal(resolvedAccountLink.endUserId, "user-2");
  assert.equal(resolvedAccountLink.endUserSubject, "stack-e2e-user-r0w0-relinked");
  assert.equal(resolvedAccountLink.endUserEmail, "stack-e2e-user-r0w0-relinked@example.test");
  pass("resolveAccountLinkConflict resolves previewed upstream account link conflicts");

  await client.deleteAccountLink({
    teamId: "team-default",
    environmentId: "env-1",
    accountLinkId: "link-1",
  });
  pass("deleteAccountLink supports unlinking upstream accounts");

  const bulkRelinkedAccountLinks = await client.bulkRelinkAccountLinks({
    teamId: "team-default",
    environmentId: "env-1",
    accountLinkIds: ["link-1", "link-2"],
    endUserId: "user-2",
    upstreamRefreshTokenHandling: "clear",
    inactiveTargetHandling: "allow_inactive",
  });
  assert.equal(bulkRelinkedAccountLinks.accountLinks.length, 2);
  assert.equal(bulkRelinkedAccountLinks.accountLinks[0]?.endUserId, "user-2");
  assert.equal(
    bulkRelinkedAccountLinks.accountLinks[1]?.endUserEmail,
    "stack-e2e-user-r0w0-relinked@example.test",
  );
  pass("bulkRelinkAccountLinks reassigns multiple upstream accounts");

  const relinkedAccountLink = await client.relinkAccountLink({
    teamId: "team-default",
    environmentId: "env-1",
    accountLinkId: "link-1",
    endUserId: "user-2",
    upstreamRefreshTokenHandling: "retain",
    inactiveTargetHandling: "allow_inactive",
  });
  assert.equal(relinkedAccountLink.endUserId, "user-2");
  assert.equal(relinkedAccountLink.endUserSubject, "stack-e2e-user-r0w0-relinked");
  assert.equal(relinkedAccountLink.endUserEmail, "stack-e2e-user-r0w0-relinked@example.test");
  pass("relinkAccountLink reassigns upstream accounts");

  const logoutRecoveryIncidents = await client.listFederationLogoutRecoveryIncidents({
    teamId: "team-default",
    environmentId: "env-1",
    connectionId: "conn-1",
    status: "OPEN",
    recoveryPolicy: "manual_review",
    pageSize: 10,
  });
  assert.equal(logoutRecoveryIncidents.incidents.length, 1);
  assert.equal(logoutRecoveryIncidents.incidents[0]?.id, "incident-1");
  assert.equal(logoutRecoveryIncidents.incidents[0]?.sessionHintPresent, true);
  pass("listFederationLogoutRecoveryIncidents validates incident inventory and query encoding");

  const logoutRecoveryIncident = await client.getFederationLogoutRecoveryIncident({
    teamId: "team-default",
    environmentId: "env-1",
    incidentId: "incident-1",
  });
  assert.equal(logoutRecoveryIncident.id, "incident-1");
  assert.equal(logoutRecoveryIncident.downstreamClientId, "client-identifier");
  pass("getFederationLogoutRecoveryIncident resolves a single recovery incident");

  await client.clearFederationLogoutRecoveryIncident({
    teamId: "team-default",
    environmentId: "env-1",
    incidentId: "incident-1",
    reason: "confirmed downstream logout completion",
  });
  pass("clearFederationLogoutRecoveryIncident posts the audit reason and accepts empty success");

  const createdFederationTrustAnchor = await client.createFederationTrustAnchor({
    teamId: "team-default",
    environmentId: "env-1",
    entityId: "https://anchor.example.test",
    jwks: { keys: [{ kid: "anchor-key-1", kty: "RSA" }] },
    metadataPolicy: { federationEntity: { contacts: ["ops@example.test"] } },
  });
  assert.equal(createdFederationTrustAnchor.entityId, "https://anchor.example.test");
  assert.deepEqual(createdFederationTrustAnchor.jwks, {
    keys: [{ kid: "anchor-key-1", kty: "RSA" }],
  });
  pass("createFederationTrustAnchor creates federation trust anchors");

  const federationTrustAnchors = await client.listFederationTrustAnchors({
    teamId: "team-default",
    environmentId: "env-1",
    pageSize: 10,
  });
  assert.equal(federationTrustAnchors.trustAnchors.length, 1);
  assert.equal(federationTrustAnchors.trustAnchors[0]?.entityId, "https://anchor.example.test");
  pass("listFederationTrustAnchors validates federation trust anchor inventory");

  const federationTrustAnchor = await client.getFederationTrustAnchor({
    teamId: "team-default",
    environmentId: "env-1",
    trustAnchorId: "anchor-1",
  });
  assert.equal(federationTrustAnchor.id, "anchor-1");
  assert.deepEqual(federationTrustAnchor.metadataPolicy, {
    federationEntity: { contacts: ["ops@example.test"] },
  });
  pass("getFederationTrustAnchor resolves a single federation trust anchor");

  const federationEntityCache = await client.listFederationEntityCache({
    teamId: "team-default",
    environmentId: "env-1",
    pageSize: 10,
  });
  assert.equal(federationEntityCache.entityCacheEntries.length, 1);
  assert.equal(
    federationEntityCache.entityCacheEntries[0]?.entityId,
    "https://entity.example.test",
  );
  pass("listFederationEntityCache validates federation entity cache inventory");

  const refreshedFederationEntityCacheEntry = await client.refreshFederationEntityCacheEntry({
    teamId: "team-default",
    environmentId: "env-1",
    entityCacheId: "entity-cache-1",
  });
  assert.equal(calls.at(-1)?.method, "POST");
  assert.equal(calls.at(-1)?.headers.get("content-type"), "application/json");
  assert.equal(calls.at(-1)?.body, "{}");
  assert.equal(refreshedFederationEntityCacheEntry.id, "entity-cache-1");
  assert.equal(
    (refreshedFederationEntityCacheEntry.parsedStatement as { refreshed?: boolean }).refreshed,
    true,
  );
  pass("refreshFederationEntityCacheEntry validates federation entity cache refresh");

  await client.deleteFederationEntityCacheEntry({
    teamId: "team-default",
    environmentId: "env-1",
    entityCacheId: "entity-cache-1",
  });
  assert.equal(calls.at(-1)?.method, "DELETE");
  assert.equal(calls.at(-1)?.headers.get("content-type"), "application/json");
  assert.equal(calls.at(-1)?.body, "{}");
  pass("deleteFederationEntityCacheEntry supports removing federation entity cache entries");

  const federationTrustChains = await client.listFederationTrustChains({
    teamId: "team-default",
    environmentId: "env-1",
    pageSize: 10,
  });
  assert.equal(federationTrustChains.trustChains.length, 1);
  assert.equal(
    federationTrustChains.trustChains[0]?.anchorEntityId,
    "https://anchor.example.test",
  );
  pass("listFederationTrustChains validates federation trust chain inventory");

  const refreshedFederationTrustChain = await client.refreshFederationTrustChain({
    teamId: "team-default",
    environmentId: "env-1",
    trustChainId: "trust-chain-1",
  });
  assert.equal(calls.at(-1)?.method, "POST");
  assert.equal(calls.at(-1)?.headers.get("content-type"), "application/json");
  assert.equal(calls.at(-1)?.body, "{}");
  assert.equal(refreshedFederationTrustChain.id, "trust-chain-1");
  assert.equal(
    refreshedFederationTrustChain.anchorEntityId,
    "https://anchor.example.test",
  );
  pass("refreshFederationTrustChain validates federation trust chain refresh");

  await client.deleteFederationTrustChain({
    teamId: "team-default",
    environmentId: "env-1",
    trustChainId: "trust-chain-1",
  });
  assert.equal(calls.at(-1)?.method, "DELETE");
  assert.equal(calls.at(-1)?.headers.get("content-type"), "application/json");
  assert.equal(calls.at(-1)?.body, "{}");
  pass("deleteFederationTrustChain supports removing federation trust chains");

  await client.deleteFederationTrustAnchor({
    teamId: "team-default",
    environmentId: "env-1",
    trustAnchorId: "anchor-1",
  });
  pass("deleteFederationTrustAnchor supports removing trust anchors");

  await client.deleteOAuthProfile({
    environmentId: "env-1",
    oauthProfileId: "profile-1",
  });
  pass("deleteOAuthProfile supports removing an upstream profile");

  const createdClient = await client.createClient({
    environmentId: "env-1",
    baseConfigurationVersionId: "cfg-1",
    name: "Console",
    clientType: "confidential",
    redirectUris: ["https://console.example.test/callback"],
  });
  assert.equal(createdClient.client.clientIdentifier, "client-identifier");
  assert.equal(createdClient.environment.activeConfigurationVersionId, "cfg-2");
  pass("createClient returns the client mutation payload shape used by admin UIs");

  const teamAudit = await client.listTeamAuditEvents({
    pageSize: 10,
    eventType: "management.client.created",
    from: "2026-03-10T00:00:00.000Z",
    to: "2026-03-17T00:00:00.000Z",
  });
  assert.equal(teamAudit.auditEvents[0]?.eventType, "management.client.created");
  pass("listTeamAuditEvents resolves full control-plane audit responses");

  const auditExport = await client.exportTeamAuditEvents({
    eventType: "management.client.created",
    from: "2026-03-10T00:00:00.000Z",
    to: "2026-03-17T00:00:00.000Z",
    format: "json",
    limit: 25,
  });
  assert.equal(auditExport.totalCount, 1);
  assert.equal(auditExport.auditEvents[0]?.eventType, "management.client.created");
  pass("exportTeamAuditEvents returns exported audit payloads for admin tooling");

  const auditExportCsv = await client.exportTeamAuditEventsCsv({
    category: "CONTROL_PLANE",
    from: "2026-03-10T00:00:00.000Z",
    to: "2026-03-17T00:00:00.000Z",
    limit: 50,
  });
  assert.match(auditExportCsv, /^id,event_type,outcome/m);
  assert.match(auditExportCsv, /management\.client\.created/);
  pass("exportTeamAuditEventsCsv returns CSV export payloads for admin tooling");

  const environmentAudit = await client.listEnvironmentAuditEvents({
    environmentId: "env-1",
    pageSize: 5,
    category: "CONTROL_PLANE",
    from: "2026-03-10T00:00:00.000Z",
    to: "2026-03-17T00:00:00.000Z",
  });
  assert.equal(environmentAudit.auditEvents.length, 0);
  pass("audit list helpers encode time-window and filter query parameters");

  const environmentAuditExport = await client.exportEnvironmentAuditEvents({
    environmentId: "env-1",
    category: "CONTROL_PLANE",
    from: "2026-03-10T00:00:00.000Z",
    to: "2026-03-17T00:00:00.000Z",
    format: "json",
    limit: 10,
  });
  assert.equal(environmentAuditExport.totalCount, 1);
  assert.equal(environmentAuditExport.auditEvents[0]?.environmentId, "env-1");
  pass("exportEnvironmentAuditEvents returns environment-scoped audit payloads");

  const environmentAuditExportCsv = await client.exportEnvironmentAuditEventsCsv({
    environmentId: "env-1",
    eventType: "management.clientSecret.revokedAll.v1",
    from: "2026-03-10T00:00:00.000Z",
    to: "2026-03-17T00:00:00.000Z",
    limit: 25,
  });
  assert.match(environmentAuditExportCsv, /^id,event_type,outcome/m);
  assert.match(environmentAuditExportCsv, /management\.clientSecret\.revokedAll\.v1/);
  pass("exportEnvironmentAuditEventsCsv returns CSV export payloads");

  const userLifecycleQueue = createFetchQueue([
    (call) => {
      assert.equal(call.method, "GET");
      const url = new URL(call.url);
      assert.equal(url.pathname, "/api/v1/teams/team-default/environments/env-1/users");
      assert.equal(url.searchParams.get("pageSize"), "50");
      assert.equal(url.searchParams.get("includeDeleted"), "true");
      return mockResponse({
        status: 200,
        jsonBody: {
          users: [
            {
              id: "user-1",
              environmentId: "env-1",
              subject: "local-user",
              status: "ACTIVE",
              createdAt: "2026-03-11T00:00:00Z",
              updatedAt: "2026-03-11T00:00:00Z",
              email: "local-user@example.test",
            },
          ],
          pageInfo: null,
        },
      });
    },
    (call) => {
      assert.equal(call.method, "POST");
      assert.equal(
        new URL(call.url).pathname,
        "/api/v1/teams/team-default/environments/env-1/users",
      );
      const body = parseJsonBody(call) as { subject?: string; email?: string };
      assert.equal(body.subject, "local-user");
      assert.equal(body.email, "local-user@example.test");
      return mockResponse({
        status: 201,
        jsonBody: {
          id: "user-1",
          environmentId: "env-1",
          subject: "local-user",
          status: "ACTIVE",
          createdAt: "2026-03-11T00:00:00Z",
          updatedAt: "2026-03-11T00:00:00Z",
          email: "local-user@example.test",
        },
      });
    },
    (call) => {
      assert.equal(call.method, "PATCH");
      assert.equal(
        new URL(call.url).pathname,
        "/api/v1/teams/team-default/environments/env-1/users/user-1",
      );
      const body = parseJsonBody(call) as { subject?: string; email?: string };
      assert.equal(body.subject, "local-user-updated");
      assert.equal(body.email, "updated@example.test");
      return mockResponse({
        status: 200,
        jsonBody: {
          id: "user-1",
          environmentId: "env-1",
          subject: "local-user-updated",
          status: "ACTIVE",
          createdAt: "2026-03-11T00:00:00Z",
          updatedAt: "2026-03-12T00:00:00Z",
          email: "updated@example.test",
        },
      });
    },
    (call) => {
      assert.equal(call.method, "DELETE");
      assert.equal(
        new URL(call.url).pathname,
        "/api/v1/teams/team-default/environments/env-1/users/user-1",
      );
      return mockResponse({ status: 204 });
    },
    (call) => {
      assert.equal(call.method, "POST");
      assert.equal(new URL(call.url).pathname,
        "/api/v1/teams/team-default/environments/env-1/users/user-1/finalizeWithdrawal");
      assert.deepEqual(parseJsonBody(call), {});
      return mockResponse({ status: 204 });
    },
    (call) => {
      assert.equal(call.method, "POST");
      assert.equal(
        new URL(call.url).pathname,
        "/api/v1/teams/team-default/environments/env-1/users/user-1/restore",
      );
      assert.deepEqual(parseJsonBody(call), {});
      return mockResponse({
        status: 200,
        jsonBody: {
          id: "user-1",
          environmentId: "env-1",
          subject: "local-user-updated",
          status: "ACTIVE",
          createdAt: "2026-03-11T00:00:00Z",
          updatedAt: "2026-03-12T00:00:00Z",
          email: "updated@example.test",
        },
      });
    },
    (call) => {
      assert.equal(call.method, "GET");
      assert.equal(
        new URL(call.url).pathname,
        "/api/v1/teams/team-default/environments/env-1/users/user-1/credentials",
      );
      return mockResponse({
        status: 200,
        jsonBody: {
          password: {
            id: "pwd-1",
            status: "ACTIVE",
            createdAt: "2026-03-11T00:00:00Z",
            updatedAt: "2026-03-12T00:00:00Z",
            lastUsedAt: null,
          },
          recoveryTokens: [],
        },
      });
    },
    (call) => {
      assert.equal(call.method, "POST");
      assert.equal(
        new URL(call.url).pathname,
        "/api/v1/teams/team-default/environments/env-1/users/user-1/activationTokens",
      );
      assert.deepEqual(parseJsonBody(call), { expiresInSeconds: 3600 });
      return mockResponse({
        status: 200,
        jsonBody: {
          token: "activation-token",
          redeemUrl: "https://issuer.example.test/auth/activate?token=activation-token",
          recoveryToken: {
            id: "rt-activation",
            purpose: "activation",
            status: "ACTIVE",
            expiresAt: "2026-03-12T01:00:00Z",
            redeemedAt: null,
            revokedAt: null,
            createdAt: "2026-03-12T00:00:00Z",
          },
        },
      });
    },
    (call) => {
      assert.equal(call.method, "POST");
      assert.equal(
        new URL(call.url).pathname,
        "/api/v1/teams/team-default/environments/env-1/users/user-1/passwordResetTokens",
      );
      assert.deepEqual(parseJsonBody(call), { expiresInSeconds: 1800 });
      return mockResponse({
        status: 200,
        jsonBody: {
          token: "reset-token",
          redeemUrl: "https://issuer.example.test/auth/password/reset?token=reset-token",
          recoveryToken: {
            id: "rt-reset",
            purpose: "password_reset",
            status: "ACTIVE",
            expiresAt: "2026-03-12T00:30:00Z",
            redeemedAt: null,
            revokedAt: null,
            createdAt: "2026-03-12T00:00:00Z",
          },
        },
      });
    },
    (call) => {
      assert.equal(call.method, "POST");
      assert.equal(
        new URL(call.url).pathname,
        "/api/v1/teams/team-default/environments/env-1/users/user-1/credentials/password/revoke",
      );
      assert.deepEqual(parseJsonBody(call), {});
      return mockResponse({
        status: 200,
        jsonBody: {
          password: null,
          recoveryTokens: [
            {
              id: "rt-reset",
              purpose: "password_reset",
              status: "ACTIVE",
              expiresAt: "2026-03-12T00:30:00Z",
              redeemedAt: null,
              revokedAt: null,
              createdAt: "2026-03-12T00:00:00Z",
            },
          ],
        },
      });
    },
    (call) => {
      assert.equal(call.method, "POST");
      assert.equal(
        new URL(call.url).pathname,
        "/api/v1/teams/team-default/environments/env-1/users/user-1/recoveryTokens/rt-reset/revoke",
      );
      assert.deepEqual(parseJsonBody(call), {});
      return mockResponse({
        status: 200,
        jsonBody: {
          password: null,
          recoveryTokens: [],
        },
      });
    },
    (call) => {
      assert.equal(call.method, "GET");
      assert.equal(
        new URL(call.url).pathname,
        "/api/v1/teams/team-default/environments/env-1/users/user-1/profile",
      );
      return mockResponse({
        status: 200,
        jsonBody: {
          userId: "user-1",
          subject: "local-user-updated",
          subjectPolicy: "explicit",
          email: "updated@example.test",
          emailVerified: true,
          displayName: "Local User",
          customClaims: { department: "security" },
          version: 3,
          updatedAt: "2026-03-12T00:00:00Z",
        },
      });
    },
    (call) => {
      assert.equal(call.method, "PATCH");
      assert.equal(
        new URL(call.url).pathname,
        "/api/v1/teams/team-default/environments/env-1/users/user-1/profile",
      );
      assert.deepEqual(parseJsonBody(call), {
        baseVersion: 3,
        email: "profile@example.test",
        emailVerified: false,
        displayName: "Profile User",
        customClaims: { department: "platform" },
      });
      return mockResponse({
        status: 200,
        jsonBody: {
          userId: "user-1",
          subject: "local-user-updated",
          subjectPolicy: "explicit",
          email: "profile@example.test",
          emailVerified: false,
          displayName: "Profile User",
          customClaims: { department: "platform" },
          version: 4,
          updatedAt: "2026-03-13T00:00:00Z",
        },
      });
    },
    (call) => {
      assert.equal(call.method, "GET");
      assert.equal(
        new URL(call.url).pathname,
        "/api/v1/teams/team-default/environments/env-1/users/user-1/sessions",
      );
      return mockResponse({
        status: 200,
        jsonBody: {
          sessions: [
            {
              id: "session-fingerprint",
              authTimeEpochSeconds: 1710200000,
              acr: "pwd",
            },
          ],
        },
      });
    },
    (call) => {
      assert.equal(call.method, "POST");
      assert.equal(
        new URL(call.url).pathname,
        "/api/v1/teams/team-default/environments/env-1/users/user-1/" +
          "sessions/session-fingerprint/revoke",
      );
      assert.deepEqual(parseJsonBody(call), {});
      return mockResponse({ status: 204 });
    },
    (call) => {
      assert.equal(call.method, "GET");
      assert.equal(
        new URL(call.url).pathname,
        "/api/v1/teams/team-default/environments/env-1/users/user-1/grants",
      );
      return mockResponse({
        status: 200,
        jsonBody: {
          grants: [
            {
              id: "grant-fingerprint",
              source: "refresh_token",
              clientId: "client-1",
              scopes: ["openid", "profile"],
              audience: "api://default",
              authorizationDetails: { type: "example" },
              authTimeEpochSeconds: 1710200000,
              acr: "pwd",
              expiresAtEpochSeconds: 1710300000,
            },
          ],
        },
      });
    },
    (call) => {
      assert.equal(call.method, "POST");
      assert.equal(
        new URL(call.url).pathname,
        "/api/v1/teams/team-default/environments/env-1/users/user-1/" +
          "grants/grant-fingerprint/revoke",
      );
      assert.deepEqual(parseJsonBody(call), {});
      return mockResponse({ status: 204 });
    },
    (call) => {
      assert.equal(call.method, "GET");
      assert.equal(
        new URL(call.url).pathname,
        "/api/v1/teams/team-default/environments/env-1/users/user-1/refreshTokens",
      );
      return mockResponse({
        status: 200,
        jsonBody: {
          refreshTokens: [
            {
              id: "refresh-fingerprint",
              clientId: "client-1",
              scopes: ["openid", "profile"],
              resource: "api://default",
              senderBinding: "bearer",
              authorizationDetails: { type: "example" },
              authTimeEpochSeconds: 1710200000,
              acr: "pwd",
              expiresAtEpochSeconds: 1710400000,
              rotationCount: 2,
            },
          ],
        },
      });
    },
    (call) => {
      assert.equal(call.method, "POST");
      assert.equal(
        new URL(call.url).pathname,
        "/api/v1/teams/team-default/environments/env-1/users/user-1/" +
          "refreshTokens/refresh-fingerprint/revoke",
      );
      assert.deepEqual(parseJsonBody(call), {});
      return mockResponse({ status: 204 });
    },
    (call) => {
      assert.equal(call.method, "POST");
      assert.equal(
        new URL(call.url).pathname,
        "/api/v1/teams/team-default/environments/env-1/users/invitations",
      );
      assert.deepEqual(parseJsonBody(call), {
        subject: "invited-user",
        email: "invited@example.test",
        expiresInSeconds: 7200,
      });
      return mockResponse({
        status: 200,
        jsonBody: {
          user: {
            id: "user-2",
            environmentId: "env-1",
            subject: "invited-user",
            status: "INVITED",
            createdAt: "2026-03-13T00:00:00Z",
            updatedAt: "2026-03-13T00:00:00Z",
            email: "invited@example.test",
          },
          activation: {
            token: "invite-activation-token",
            redeemUrl: "https://issuer.example.test/auth/activate?token=invite-activation-token",
            recoveryToken: {
              id: "rt-invite",
              purpose: "activation",
              status: "ACTIVE",
              expiresAt: "2026-03-13T02:00:00Z",
              redeemedAt: null,
              revokedAt: null,
              createdAt: "2026-03-13T00:00:00Z",
            },
          },
        },
      });
    },
    (call) => {
      assert.equal(call.method, "POST");
      assert.equal(
        new URL(call.url).pathname,
        "/api/v1/teams/team-default/environments/env-1/users/importCsv",
      );
      assert.deepEqual(parseJsonBody(call), {
        csv: "subject,email\\nimported-user,imported@example.test\\n",
        issueActivationTokens: true,
        activationTokenExpiresInSeconds: 7200,
      });
      return mockResponse({
        status: 200,
        jsonBody: {
          importedUsers: [
            {
              rowNumber: 2,
              user: {
                id: "user-3",
                environmentId: "env-1",
                subject: "imported-user",
                status: "INVITED",
                createdAt: "2026-03-13T00:00:00Z",
                updatedAt: "2026-03-13T00:00:00Z",
                email: "imported@example.test",
              },
              activation: {
                token: "import-activation-token",
                redeemUrl:
                  "https://issuer.example.test/auth/activate" +
                  "?token=import-activation-token",
                recoveryToken: {
                  id: "rt-import",
                  purpose: "activation",
                  status: "ACTIVE",
                  expiresAt: "2026-03-13T02:00:00Z",
                  redeemedAt: null,
                  revokedAt: null,
                  createdAt: "2026-03-13T00:00:00Z",
                },
              },
            },
          ],
        },
      });
    },
  ]);
  const userLifecycleClient = createManagementClient({
    baseUrl: "https://admin.example.test",
    fetchImpl: userLifecycleQueue.fetchImpl,
    sessionStore,
    defaultTeamId: "team-default",
  });
  const listedUsers = await userLifecycleClient.listUsers({
    environmentId: "env-1",
    pageSize: 50,
    includeDeleted: true,
  });
  assert.equal(listedUsers.users.length, 1);
  assert.equal(listedUsers.users[0]?.subject, "local-user");
  const createdUser = await userLifecycleClient.createUser({
    environmentId: "env-1",
    subject: "local-user",
    email: "local-user@example.test",
  });
  assert.equal(createdUser.email, "local-user@example.test");
  const updatedUser = await userLifecycleClient.updateUser({
    environmentId: "env-1",
    userId: "user-1",
    subject: "local-user-updated",
    email: "updated@example.test",
  });
  assert.equal(updatedUser.subject, "local-user-updated");
  const deletedUser = await userLifecycleClient.deleteUser({
    environmentId: "env-1",
    userId: "user-1",
  });
  assert.equal(deletedUser, null);
  assert.equal(await userLifecycleClient.finalizeWithdrawal({ environmentId: "env-1", userId: "user-1" }), null);
  const restoredUser = await userLifecycleClient.restoreUser({
    environmentId: "env-1",
    userId: "user-1",
  });
  assert.equal(restoredUser.status, "ACTIVE");
  const credentials = await userLifecycleClient.getUserCredentials({
    environmentId: "env-1",
    userId: "user-1",
  });
  assert.equal(credentials.password?.id, "pwd-1");
  const activationToken = await userLifecycleClient.issueActivationToken({
    environmentId: "env-1",
    userId: "user-1",
    expiresInSeconds: 3600,
  });
  assert.equal(activationToken.recoveryToken.purpose, "activation");
  const passwordResetToken = await userLifecycleClient.issuePasswordResetToken({
    environmentId: "env-1",
    userId: "user-1",
    expiresInSeconds: 1800,
  });
  assert.equal(passwordResetToken.recoveryToken.purpose, "password_reset");
  const revokedPassword = await userLifecycleClient.revokeUserPasswordCredential({
    environmentId: "env-1",
    userId: "user-1",
  });
  assert.equal(revokedPassword.password, null);
  const revokedRecovery = await userLifecycleClient.revokeUserRecoveryToken({
    environmentId: "env-1",
    userId: "user-1",
    tokenId: "rt-reset",
  });
  assert.equal(revokedRecovery.recoveryTokens.length, 0);
  const profile = await userLifecycleClient.getUserProfile({
    environmentId: "env-1",
    userId: "user-1",
  });
  assert.equal(profile.customClaims.department, "security");
  const updatedProfile = await userLifecycleClient.updateUserProfile({
    environmentId: "env-1",
    userId: "user-1",
    baseVersion: 3,
    email: "profile@example.test",
    emailVerified: false,
    displayName: "Profile User",
    customClaims: { department: "platform" },
  });
  assert.equal(updatedProfile.version, 4);
  const sessions = await userLifecycleClient.listUserSessions({
    environmentId: "env-1",
    userId: "user-1",
  });
  assert.equal(sessions.sessions[0]?.id, "session-fingerprint");
  const revokedSession = await userLifecycleClient.revokeUserSession({
    environmentId: "env-1",
    userId: "user-1",
    sessionId: "session-fingerprint",
  });
  assert.equal(revokedSession, null);
  const grants = await userLifecycleClient.listUserGrants({
    environmentId: "env-1",
    userId: "user-1",
  });
  assert.equal(grants.grants[0]?.id, "grant-fingerprint");
  const revokedGrant = await userLifecycleClient.revokeUserGrant({
    environmentId: "env-1",
    userId: "user-1",
    grantId: "grant-fingerprint",
  });
  assert.equal(revokedGrant, null);
  const refreshInventory = await userLifecycleClient.listUserRefreshTokens({
    environmentId: "env-1",
    userId: "user-1",
  });
  assert.equal(refreshInventory.refreshTokens[0]?.rotationCount, 2);
  const revokedRefreshInventory = await userLifecycleClient.revokeUserRefreshToken({
    environmentId: "env-1",
    userId: "user-1",
    refreshTokenId: "refresh-fingerprint",
  });
  assert.equal(revokedRefreshInventory, null);
  const invitedUser = await userLifecycleClient.inviteUser({
    environmentId: "env-1",
    subject: "invited-user",
    email: "invited@example.test",
    expiresInSeconds: 7200,
  });
  assert.equal(invitedUser.activation.recoveryToken.id, "rt-invite");
  const importedUsers = await userLifecycleClient.importUsersCsv({
    environmentId: "env-1",
    csv: "subject,email\\nimported-user,imported@example.test\\n",
    issueActivationTokens: true,
    activationTokenExpiresInSeconds: 7200,
  });
  assert.equal(importedUsers.importedUsers[0]?.activation?.recoveryToken.id, "rt-import");
  pass("supports end-user lifecycle operations");

  assert.equal(calls[0]?.credentials, "include");
  assert.equal(calls[1]?.method, "POST");
  pass("requests default to credentialed fetch semantics");

  const failureQueue = createFetchQueue([
    () => mockResponse({
      status: 401,
      jsonBody: {
        errorCode: "unauthenticated",
        message: "Session cookie required",
        requestId: "req-123",
      },
    }),
  ]);
  const failingClient = createManagementClient({
    baseUrl: "https://admin.example.com",
    fetchImpl: failureQueue.fetchImpl,
    sessionStore: createInMemoryManagementSessionStore({
      origin: "https://admin.example.com",
    }),
  });

  await assert.rejects(
    () => failingClient.listTeams(),
    (error) => {
      assert.ok(error instanceof ManagementApiError);
      assert.equal(error.status, 401);
      assert.equal(error.errorCode, "unauthenticated");
      assert.equal(error.requestId, "req-123");
      assert.equal(error.error?.requestId, "req-123");
      const raw = error.raw as { requestId?: string } | null | undefined;
      assert.equal(raw?.requestId, "req-123");
      return true;
    },
  );
  pass("non-2xx JSON responses raise ManagementApiError with UI-friendly error fields");

  const inventoryClient = createManagementClient({
    baseUrl: "https://admin.example.com",
    defaultTeamId: "unrelated-team",
    fetchImpl: async (input, init) => {
      const url = new URL(String(input));
      assert.equal(url.pathname, "/api/v1/installations/installation-1/inventory/teams");
      assert.equal(url.searchParams.get("grantId"), "grant-1");
      assert.equal(url.searchParams.get("limit"), "1");
      assert.equal(url.searchParams.get("cursor"), "opaque+/cursor=");
      assert.equal(url.searchParams.has("teamId"), false);
      assert.equal(init?.method, "GET");
      return new Response(JSON.stringify({ items: [], pageInfo: { hasNextPage: false } }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    },
  });
  const inventoryPage = await inventoryClient.requestOperation("listInstallationInventory", {
    pathParams: { installationId: "installation-1", resourceKind: "teams" },
    query: { grantId: "grant-1", limit: 1, cursor: "opaque+/cursor=" },
  });
  assert.deepEqual(inventoryPage, { items: [], pageInfo: { hasNextPage: false } });
  pass("installation inventory preserves explicit grant and cursor without implicit Team scope");

  await testApplicationAuthorization();
  await testOrganizationOperations();
  await testLocalAttributes();
  await testTrustEtags();
  await testTrustRetirement();
  await testLtiRegistrationOperations();
  await testAttributeSnapshotDuringCsrfPriming();

  console.log(`=== ${passed} management-client checks passed ===`);
}

main().catch((error) => {
  console.error("[fail] management_client_test:", error);
  process.exitCode = 1;
});
