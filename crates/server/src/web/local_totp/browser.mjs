// Run from the Rust integration test. Only the test issuer reaches the
// loopback server. Use an ephemeral TLS certificate and a private CDP pipe.
import assert from "node:assert/strict";
import { spawn, execFileSync } from "node:child_process";
import { createHash, X509Certificate, createHmac } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync, openSync, closeSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:https";
import { request } from "node:http";
import { setTimeout as sleep } from "node:timers/promises";

const { port, origin, subject, password } = JSON.parse(readFileSync(0, "utf8"));
const host = new URL(origin).hostname;
assert(host.endsWith(".test.example.com"));
const dir = mkdtempSync(join(tmpdir(), "totp-"));
const cert = join(dir, "cert.pem");
const key = join(dir, "key.pem");
execFileSync("openssl", ["req", "-new", "-x509", "-newkey", "ec",
  "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1", "-subj",
  "/CN=" + host, "-out", cert, "-keyout", key], { stdio: "ignore" });
const spki = new X509Certificate(readFileSync(cert)).publicKey.export({ type: "spki", format: "der" });
const pin = createHash("sha256").update(spki).digest("base64");
const responses = [];
const proxy = createServer({ key: readFileSync(key), cert: readFileSync(cert) }, (req, res) => {
  if (req.headers.host !== host) { res.writeHead(400).end(); return; }
  const path = req.url.split("?")[0];
  const upstream = request({ host: "127.0.0.1", port, path: req.url, method: req.method, headers: req.headers }, r => {
    if (path.startsWith("/auth/")) {
      responses.push({ path, method: req.method,
        session: (r.headers["set-cookie"] ?? []).some(c => c.startsWith("aegaeon_auth_session=")),
        code: r.statusCode, policy: r.headers["content-security-policy"],
        referrer: r.headers["referrer-policy"], cache: r.headers["cache-control"], sameOrigin: req.headers.origin === origin });
      console.error("TOTP HTTP", req.method, path, r.statusCode,
        req.method === "POST" ? (req.headers.origin === origin ? "same origin" : "other origin") : "");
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
  assert.match(r.policy, /script-src 'none'/);
  const signedIn = expected === "/auth/totp/verify";
  if (!signedIn && expected !== "/auth/totp/confirm") assert.equal(r.referrer, "same-origin");
  if (r.method === "POST") assert.equal(r.sameOrigin, true);
  assert.equal(r.session, signedIn, "unexpected session publication");
}
async function node(selector) {
  const { root } = await call("DOM.getDocument");
  const { nodeId } = await call("DOM.querySelector", { nodeId: root.nodeId, selector });
  assert(nodeId, "missing " + selector);
  return nodeId;
}
async function type(selector, text) {
  await call("DOM.focus", { nodeId: await node(selector) });
  await call("Input.insertText", { text });
}
async function submit(path, status = 200) {
  const selector = 'form[action="' + path + '"] button';
  const nodeId = await node(selector);
  await call("DOM.scrollIntoViewIfNeeded", { nodeId });
  const { model: { content: [x1, y1, , , x2, y2] } } = await call("DOM.getBoxModel", { nodeId });
  const point = { x: (x1+x2)/2, y: (y1+y2)/2, button: "left", clickCount: 1 };
  await load(async () => {
    for (const type of ["mousePressed", "mouseReleased"]) {
      await call("Input.dispatchMouseEvent", { ...point, type });
    }
  }, path, status);
}
async function journey() {
  const { targetId } = await call("Target.createTarget", { url: "about:blank" });
  sessionId = (await call("Target.attachToTarget", { targetId, flatten: true })).sessionId;
  await call("Page.enable");
  await call("Emulation.setScriptExecutionDisabled", { value: true });
  console.error((await call("Browser.getVersion")).product, "scripts disabled");
  await load(() => call("Page.navigate", { url: origin + "/auth/totp" }), "/auth/totp");
  await type("#totp-identifier", subject);
  await type("#totp-password", password);
  await submit("/auth/totp/start");
  await submit("/auth/totp/enroll");
  const { outerHTML } = await call("DOM.getOuterHTML", { nodeId: await node("code[dir=ltr]") });
  const match = />([A-Z2-7]{52})</.exec(outerHTML);
  assert(match, "manual setup key missing");
  const bits = Array.from(match[1], c =>
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0")).join("");
  const seed = Buffer.from(bits.match(/.{8}/g).map(b => parseInt(b, 2)));
  function digits(step) {
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(step));
    const tag = createHmac("sha256", seed).update(counter).digest();
    const code = (tag.readUInt32BE(tag.at(-1) & 15) & 0x7fffffff) % 1000000;
    return String(code).padStart(6, "0");
  }
  const enrolled = Math.floor(Date.now() / 30000);
  await type("#totp-confirm-code", digits(enrolled));
  await submit("/auth/totp/confirm");

  // Exercise native initial and retry forms with scripting still disabled.
  await load(() => call("Page.navigate", { url: origin + "/auth/login" }), "/auth/login");
  await type("#identifier", subject);
  await type("#password", password + "!");
  await submit("/auth/login", 401);
  await type("#identifier", subject);
  await type("#password", password);
  await submit("/auth/login");
  await sleep(1100);
  await type("#totp-signin-code", digits(Math.max(enrolled + 1, Math.floor(Date.now() / 30000))));
  await submit("/auth/totp/verify");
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
