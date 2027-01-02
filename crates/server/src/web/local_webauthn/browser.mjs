// Run from the Rust integration test. Only the test issuer reaches the
// loopback server. Use an ephemeral TLS certificate and a private CDP pipe.
import assert from "node:assert/strict";
import { spawn, execFileSync } from "node:child_process";
import { createHash, X509Certificate, sign, createPrivateKey } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync, openSync, closeSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:https";
import { request } from "node:http";
import { setTimeout as sleep } from "node:timers/promises";

const { port, origin, subject, password, pki, requestTag } = JSON.parse(readFileSync(0, "utf8"));
const host = new URL(origin).hostname;
assert(host.endsWith(".test.example.com"));
const dir = mkdtempSync(join(tmpdir(), "webauthn-"));
const cert = join(dir, "cert.pem");
const key = join(dir, "key.pem");
execFileSync("openssl", ["req", "-new", "-x509", "-newkey", "ec",
  "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1", "-subj",
  "/CN=" + host, "-out", cert, "-keyout", key], { stdio: "ignore" });
const spki = new X509Certificate(readFileSync(cert)).publicKey.export({ type: "spki", format: "der" });
const pin = createHash("sha256").update(spki).digest("base64");
let conditionalOffered = false;
const responses = [];
const proxy = createServer({ key: readFileSync(key), cert: readFileSync(cert) }, (req, res) => {
  if (req.headers.host !== host) { res.writeHead(400).end(); return; }
  const path = req.url.split("?")[0];
  req.headers["x-request-id"] = requestTag;
  const upstream = request({ host: "127.0.0.1", port, path: req.url, method: req.method, headers: req.headers }, r => {
    if (path.startsWith("/auth/")) {
      responses.push({ path, code: r.statusCode, policy: r.headers["content-security-policy"],
        cache: r.headers["cache-control"], sameOrigin: req.headers.origin === origin });
      console.error("WebAuthn HTTP", req.method, path, r.statusCode,
        req.method === "POST" ? (req.headers.origin === origin ? "same origin" : "other origin") : "");
    }
    if (path === "/auth/webauthn/start") {
      let html = "";
      r.on("data", part => { html += part.toString(); });
      r.on("end", () => { conditionalOffered ||= html.includes('autocomplete="username webauthn"'); });
    }
    res.writeHead(r.statusCode, r.headers);
    r.pipe(res);
  });
  upstream.on("error", () => res.destroy());
  req.pipe(upstream);
});
proxy.listen(0, "127.0.0.1");
await once(proxy, "listening");
// Keep the Unix socket path short even under deeply nested build roots.
const fd = openSync(dir, "r");
const temp = process.platform === "linux" ? "/proc/" + process.pid + "/fd/" + fd : dir;
const child = spawn(process.env.AEGAEON_CHROMIUM ?? "chromium", [
  "--headless", "--no-sandbox", "--disable-gpu", "--no-first-run", "--disable-background-networking",
  "--disable-component-update", "--no-proxy-server", "--remote-debugging-pipe",
  "--user-data-dir=" + join(dir, "profile"),
  "--host-resolver-rules=MAP " + host + ":443 127.0.0.1:" + proxy.address().port + ", MAP * ~NOTFOUND",
  "--ignore-certificate-errors-spki-list=" + pin, "about:blank",
], { stdio: ["ignore", "ignore", "pipe", "pipe", "pipe"], env: {
  PATH: process.env.PATH, HOME: dir, XDG_CACHE_HOME: dir, XDG_CONFIG_HOME: dir, TMPDIR: temp,
  CHROME_CONFIG_HOME: join(dir, "chrome"), LANG: "C.UTF-8",
} });
const exited = once(child, "exit");
for (const pipe of [child.stdio[3],child.stdio[4]]) {
  pipe.on("error", () => { if (child.exitCode === null) child.kill("SIGTERM"); });
}
const pending = new Map();
let buffer = "";
let sequence = 0;
let sessionId;
let loads = 0;
let log = "";
child.stderr.on("data", data => { log = (log + data.toString()).slice(-2048); });
child.stdio[4].setEncoding("utf8");
child.stdio[4].on("data", text => {
  const parts = (buffer + text).split("\0");
  buffer = parts.pop();
  for (const part of parts) {
    const message = JSON.parse(part);
    if (message.method === "Page.loadEventFired") loads++;
    const reply = pending.get(message.id);
    if (reply) {
      pending.delete(message.id);
      clearTimeout(reply.timer);
      if (message.error) reply.reject(Error(message.error.message));
      else reply.resolve(message.result);
    }
  }
});
child.on("exit", () => {
  for (const { reject, timer } of pending.values()) {
    clearTimeout(timer);
    reject(Error("browser terminated"));
  }
  pending.clear();
});
function call(method, params = {}, sid = sessionId) {
  return new Promise((resolve, reject) => {
    const id = ++sequence;
    const timer = setTimeout(() => { pending.delete(id); reject(Error(method + " timed out")); }, 15000);
    pending.set(id, { resolve, reject, timer });
    child.stdio[3].write(JSON.stringify({ id, method, params, sessionId: sid }) + "\0");
  });
}
async function evaluate(expression) {
  const value = await call("Runtime.evaluate", { expression, returnByValue: true, userGesture: true, awaitPromise: true });
  if (value.exceptionDetails) throw Error("page evaluation failed " + value.exceptionDetails.text);
  return value.result.value;
}
async function waitFor(condition, detail, timeout = 12000) {
  const end = Date.now() + timeout;
  do {
    if (await condition()) return;
    await sleep(50);
  } while (Date.now() < end);
  throw Error("timeout waiting for " + detail);
}
async function load(action, expected, status = 200) {
  const before = loads;
  const count = responses.length;
  await action();
  await waitFor(() => loads > before && responses.length > count, expected);
  const r = responses.at(-1);
  assert.equal(r.path, expected);
  assert.equal(r.code, status, "request did not complete at " + expected);
  assert.match(r.cache, /no-store/);
  assert.match(r.policy, /frame-ancestors 'none'/);
  return r;
}
const navigate = path => load(() => call("Page.navigate", { url: origin + path }), path.split("?")[0]);
const main = "/auth/webauthn";
const session = async () => (await call("Network.getCookies", { urls: [origin + "/"] }))
  .cookies.find(c => c.name === "aegaeon_auth_session")?.value;
async function press(action, path, index = 0) {
  const selector = JSON.stringify('button[value="' + action + '"]');
  await load(() => evaluate("(() => { const b = document.querySelectorAll(" + selector + ")[" + index + "];" +
    "if (!b || b.closest('[hidden]')) throw Error('unavailable');" +
    "if (b.form.elements.password) { b.form.elements.identifier.value=" + JSON.stringify(subject) +
    "; b.form.elements.password.value=" + JSON.stringify(password) + "; } b.click(); })()"), main + path);
}
async function complete(status = 200) {
  await load(() => evaluate("document.querySelector('#continue').click()"), main + "/finish", status);
}
async function authenticator(platform, resident = platform) {
  const result = await call("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", ctap2Version: "ctap2_1", transport: platform ? "internal" : "usb",
    hasResidentKey: resident, hasUserVerification: true, isUserVerified: true,
    automaticPresenceSimulation: true,
  } });
  return result.authenticatorId;
}
async function presence(authenticatorId, enabled) {
  await call("WebAuthn.setAutomaticPresenceSimulation", { authenticatorId, enabled });
}
// Chromium supplies genuine resident credentials and assertions. Only the
// virtual device's batch certificate is synthetic. Sign the test registration
// with this run's private, offline PKI and a qualified fixture AAGUID.
async function packedRegistration() {
  const result = await evaluate("(async () => { const options = JSON.parse(document.querySelector('#continue').dataset.options);" +
    "if (options.attestation !== 'direct') throw Error('missing direct attestation');" +
    "const cred=await navigator.credentials.create({publicKey:PublicKeyCredential.parseCreationOptionsFromJSON(options)});" +
    "return {id:cred.toJSON().rawId, client:cred.toJSON().response.clientDataJSON, data:[...new Uint8Array(cred.response.getAuthenticatorData())]}; })()");
  const auth = Buffer.from(result.data);
  assert.equal(auth[32] & 0x4d, 0x45);
  Buffer.from(pki.model.replaceAll("-", ""), "hex").copy(auth, 37);
  const batch = createPrivateKey({ key: Buffer.from(pki.key, "base64"), format: "der", type: "pkcs8" });
  const clientHash = createHash("sha256").update(Buffer.from(result.client, "base64url")).digest();
  const sig = sign("sha256", Buffer.concat([auth, clientHash]), batch);
  const bytes = data => Buffer.concat([data.length < 256 ? Buffer.from([0x58, data.length]) :
    Buffer.from([0x59, data.length >> 8, data.length & 255]), data]);
  const attestation = Buffer.concat([
    Buffer.from("a363666d74667061636b65646761747453746d74a363616c672663736967", "hex"), bytes(sig),
    Buffer.from("6378356381", "hex"), bytes(Buffer.from(pki.leaf, "base64")),
    Buffer.from("686175746844617461", "hex"), bytes(auth),
  ]).toString("base64url");
  const fields = { id: result.id, client: result.client, attestation };
  await load(() => evaluate("(() => { const f = document.querySelector('#wa form');" +
    "for (const [name, value] of Object.entries(" + JSON.stringify(fields) + ")) {" +
    "const i = document.createElement('input'); i.name=name; i.value=value; f.append(i); } f.submit(); })()"), main + "/finish");
}
async function journey() {
  const { targetId } = await call("Target.createTarget", { url: "about:blank" });
  sessionId = (await call("Target.attachToTarget", { targetId, flatten: true })).sessionId;
  await call("Page.enable");
  await call("Runtime.enable");
  await call("Network.enable");
  await call("WebAuthn.enable", { enableUI: false });
  const platform = await authenticator(true);
  for (const path of ["/auth/login", "/auth/totp"]) {
    assert.match((await navigate(path)).policy, /script-src 'none'/);
  }
  await call("Emulation.setScriptExecutionDisabled", { value: true });
  const required = "?acr=urn%3Atest%3Aacr%3A" + (pki ? "hardware" : "passkey");
  const login = await navigate("/auth/login" + required);
  assert.match(login.policy, /script-src 'none'/);
  const document = await call("DOM.getDocument");
  const fallback = await call("DOM.getOuterHTML", { nodeId: document.root.nodeId });
  assert(!fallback.outerHTML.includes('name="password"'));
  assert(fallback.outerHTML.includes("/auth/webauthn?"));
  const first = await navigate(main + required);
  assert.match(first.policy, /connect-src 'self'/);
  assert.match(first.policy, /script-src 'nonce-/);
  const { root } = await call("DOM.getDocument");
  const { outerHTML } = await call("DOM.getOuterHTML", { nodeId: root.nodeId });
  assert.match(outerHTML, /<noscript>[^<]*JavaScript/);
  assert.match(outerHTML, /id="wa" hidden/);
  assert(!outerHTML.includes('value="manage_first"'));
  assert(!outerHTML.includes('value="security_key"'));
  if (pki) assert(!outerHTML.includes('value="passkey"'));
  const nonce = /script-src 'nonce-([^']+)'/.exec(first.policy)[1];
  assert(nonce && !first.policy.includes("'unsafe-inline'"));
  assert.equal(await session(), undefined);
  await call("Emulation.setScriptExecutionDisabled", { value: false });
  const second = await navigate(main);
  assert.notEqual(first.policy, second.policy);
  assert.equal(await evaluate('document.querySelector("script").nonce'), /script-src 'nonce-([^']+)'/.exec(second.policy)[1]);
  await press("manage_first", "/start");
  await press("passkey", "/change");
  await complete();
  assert.equal(await session(), undefined);
  const { credentials } = await call("WebAuthn.getCredentials", { authenticatorId: platform });
  assert.equal(credentials.length, 1);
  assert(credentials[0].isResidentCredential);
  assert.equal(Buffer.from(credentials[0].userHandle, "base64").length, 32);
  await navigate(main);
  await sleep(1100);
  const primaryFloors = [Math.floor(Date.now() / 1000)];
  const before = loads;
  // The virtual platform authenticator can respond before the first DOM
  // query. Check both documents and never click the explicit sign-in button.
  await evaluate("document.querySelector('button[value=passkey]').click()");
  await waitFor(() => loads >= before + 2, "conditional mediation");
  assert(conditionalOffered);
  assert.equal(responses.at(-2).path, main + "/start");
  assert.equal(responses.at(-1).path, main + "/finish");
  assert.equal(responses.at(-1).code, 200);
  console.error("Conditional mediation completed");
  const passkey = await session();
  assert(passkey);
  await navigate(main);
  await press("manage_passkey", "/start");
  await complete();
  await sleep(1100);
  await press("security_key", "/change");
  await presence(platform, false);
  const roaming = await authenticator(false);
  await complete();
  assert((await session()) === passkey);
  await navigate(main);
  await press("security_key", "/start");
  await complete();
  const dual = await session();
  assert(dual && dual !== passkey);
  await presence(roaming, false);
  await presence(platform, true);
  await navigate(main);
  await press("manage_passkey", "/start");
  await complete();
  await press("revoke", "/change", 1);
  assert((await session()) === dual);
  const ids = [passkey, dual];
  if (pki) {
    await navigate(main);
    await press("manage_passkey", "/start");
    await complete();
    await press("hardware", "/change");
    await call("WebAuthn.removeVirtualAuthenticator", { authenticatorId: platform });
    await call("WebAuthn.removeVirtualAuthenticator", { authenticatorId: roaming });
    const hardware = await authenticator(false, true);
    await packedRegistration();
    assert((await session()) === dual);
    await sleep(Math.max(0, pki.not_after * 1000 - Date.now() + 1200));
    for (const action of ["hardware", "hardware_password"]) {
      await navigate(main);
      await sleep(1100);
      primaryFloors.push(Math.floor(Date.now() / 1000));
      await press(action, "/start");
      await complete();
      const id = await session();
      assert(id && !ids.includes(id));
      ids.push(id);
    }
    console.error("Hardware profile accepted after batch leaf expiry in both modes");
    // An ordinary virtual device cannot qualify a hardware replacement.
    await navigate(main);
    await press("manage_hardware", "/start");
    await complete();
    await press("hardware", "/change", 1);
    await call("WebAuthn.removeVirtualAuthenticator", { authenticatorId: hardware });
    await authenticator(false, true);
    await complete(403);
    assert((await session()) === ids.at(-1));
    console.error("Unqualified hardware replacement rejected");
  }
  process.stdout.write(JSON.stringify([ids, primaryFloors]));
}
try {
  await journey();
} catch (err) {
  if (!responses.length) console.error(log.slice(-1200));
  throw err;
} finally {
  if (child.exitCode === null && child.signalCode === null) {
    await call("Browser.close", {}, undefined).catch(() => {});
    await Promise.race([exited, sleep(2000, undefined, { ref: false })]);
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
  }
  await exited;
  proxy.closeAllConnections();
  proxy.close();
  closeSync(fd);
  rmSync(dir, { recursive: true, force: true });
}
