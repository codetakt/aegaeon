// Checks the actual Rust-rendered landing in Chromium over HTTPS. A scripted
// actions endpoint isolates the browser contract from issuer and DB tests.
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { createHash, X509Certificate } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import https from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { BrowserProtocol } from '../lti/browser_protocol.mjs';
import { checkReviewedSignIn } from './hosted_sign_in_contrast.mjs';
import { checkPickerPages } from './hosted_picker_contrast.mjs';

const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
const { locale, headers, html, outages, formPost, reviewedLanding, accountPages = {}, loginPages = {}, loginHeaders, confirmations = {}, pickerPages = {} } = JSON.parse(Buffer.concat(chunks).toString());
if (!outages) assert.ok(['en', 'ja'].includes(locale));
const localized = (en, ja) => locale === 'ja' ? ja : en;
const directory = await mkdtemp(join(tmpdir(), 'hosted-invitation-browser-'));
const issuer = 'https://issuer.example.test';
const mailbox = 'https://mail.example.org';
const landing = '/organization-invitations/hosted';
const flow = 'opaque-flow-1234567890';
const browserCsrf = 'synthetic-landing-csrf';
const flowCsrf = 'synthetic-flow-csrf';
const account = { identifier: 'Registrar <test@example.test>', subject: 'subject-1' };
const details = {
  issuer, organizationId: '00000000-0000-0000-0000-000000000008',
  organizationName: '<untrusted display text>',
  roles: [{ key: 'registrar', label: 'Registrar & owner' }, { key: 'school-registrar', label: 'Registrar & owner' }],
};
const encode = value => Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)).toString('base64url');
const invitation = {
  issuer, environmentId: '00000000-0000-0000-0000-000000000001', domainId: '00000000-0000-0000-0000-000000000002',
  invitationId: '00000000-0000-0000-0000-000000000003', objectId: '00000000-0000-0000-0000-000000000003',
  template: 'organization_invitation', capability: Buffer.alloc(32, 7).toString('base64url'), deliveryRevision: 1, expiresAt: 1800000299,
};
const proof = template => ({ ...invitation, template, objectId: '00000000-0000-0000-0000-000000000004' });
let mail = encode(invitation);
let pending;
let fatal;
let chromium;
let protocol;
let session;
let server;
const observed = [];
let useReviewedLanding = false;
let outageBackend;
const callbackForms = [];
const pickerSubmissions = [];

async function until(test, description, timeout = 10000) {
  const deadline = performance.now() + timeout;
  while (!await test()) {
    if (fatal) throw fatal;
    assert(performance.now() < deadline, 'deadline: ' + description);
    await delay(10);
  }
}
function stopBrowser() {
  if (chromium?.pid) {
    try { process.kill(-chromium.pid, 'SIGKILL'); } catch (error) { if (error.code !== 'ESRCH') throw error; }
  }
}
async function route(req, res) {
  assert(!req.url.includes(invitation.capability) && !req.url.includes('#'));
  const path = new URL(req.url, issuer).pathname;
  observed.push([req.method, path]);
  if (path === '/logout') {
    assert.equal(req.headers.host, 'issuer.example.test');
    assert.equal(req.method, 'GET');
    const page = confirmations[new URL(req.url, issuer).searchParams.get('ui_locales')];
    assert.equal(page.headers['referrer-policy'], 'same-origin');
    res.writeHead(200, page.headers); res.end(page.html); return;
  }
  if (path === '/legal/privacy' || path === '/service') {
    assert.equal(req.headers.host, path === '/service' ? 'mail.example.org' : 'issuer.example.test');
    assert.equal(req.url, path === '/service' ? '/service' : '/legal/privacy?edition=1&lang=all');
    assert.equal(req.method, 'GET');
    assert.equal(req.headers.referer, undefined);
    res.writeHead(200, { 'content-type': 'text/plain' }); res.end('Destination'); return;
  }
  if (path === '/form-post/success' || path === '/form-post/denial') {
    assert.equal(req.headers.host, 'issuer.example.test');
    assert.equal(req.method, 'GET');
    const page = formPost[path.split('/').pop()];
    res.writeHead(200, page.headers); res.end(page.html); return;
  }
  if (path === '/callback') {
    assert.equal(req.headers.host, 'mail.example.org');
    assert.equal(req.method, 'POST');
    assert.equal(req.headers['content-type'], 'application/x-www-form-urlencoded');
    assert.equal(req.headers.referer, undefined);
    const raw = [];
    for await (const chunk of req) raw.push(chunk);
    callbackForms.push(Array.from(new URLSearchParams(Buffer.concat(raw).toString())));
    res.writeHead(200, { 'content-type': 'text/plain' }); res.end('Callback received'); return;
  }
  if (req.headers.host === 'mail.example.org' && req.method === 'GET' && path === '/') {
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end('<a id="mail" href="' + issuer + landing + '#aegaeon=' + mail + '">Open message</a>'); return;
  }
  if (path === '/favicon.ico') { res.writeHead(404); res.end(); return; }
  assert.equal(req.headers.host, 'issuer.example.test');
  if (Object.hasOwn(accountPages, path) && req.method === 'GET') {
    res.writeHead(200, loginHeaders);
    res.end(accountPages[path]); return;
  }
  if (Object.hasOwn(loginPages, path) && req.method === 'GET') {
    res.writeHead(200, loginHeaders);
    res.end(loginPages[path]); return;
  }
  if (Object.hasOwn(pickerPages, path) && req.method === 'GET') {
    assert.equal(pickerPages[path].headers['referrer-policy'], 'same-origin');
    res.writeHead(200, pickerPages[path].headers);
    res.end(pickerPages[path].html); return;
  }
  if (path === '/auth/consent' && req.method === 'POST') {
    assert.equal(req.headers.origin, issuer);
    assert.equal(req.headers['content-type'], 'application/x-www-form-urlencoded');
    const raw = [];
    for await (const chunk of req) raw.push(chunk);
    pickerSubmissions.push(Array.from(new URLSearchParams(Buffer.concat(raw).toString())));
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('Selection received'); return;
  }
  if (path === landing && req.method === 'GET') {
    if (outageBackend) {
      const page = await fetch(new URL(landing, outageBackend), {
        redirect: 'error',
        headers: { 'accept-language': req.headers['accept-language'] },
      });
      assert.equal(page.status, 200);
      assert.match(page.headers.get('content-type'), /^text\/html/);
      assert.equal(page.headers.get('cache-control'), 'no-store');
      assert.equal(page.headers.get('referrer-policy'), 'no-referrer');
      assert.match(page.headers.get('content-security-policy'), /connect-src 'none'/);
      assert.equal(page.headers.get('x-frame-options'), 'DENY');
      assert.equal(page.headers.has('set-cookie'), false);
      const responseHeaders = Object.fromEntries(page.headers);
      // The local TLS frontend owns downstream framing.
      delete responseHeaders['transfer-encoding'];
      delete responseHeaders['connection'];
      const body = await page.text();
      const clear = body.indexOf('clearFragment();');
      assert(clear >= 0 && clear < body.indexOf('<style'));
      for (const tag of ['<link', '<source', '<img']) {
        const first = body.indexOf(tag);
        assert(first === -1 || clear < first);
      }
      res.writeHead(200, responseHeaders); res.end(body); return;
    }
    const page = useReviewedLanding ? reviewedLanding : {headers, html};
    res.writeHead(200, page.headers); res.end(page.html); return;
  }
  assert.equal(path, landing + '/actions');
  assert.equal(req.method, 'POST');
  assert.equal(req.headers.origin, issuer);
  assert.equal(req.headers.referer, undefined);
  assert.equal(req.headers['content-type'], 'application/json');
  const raw = [];
  for await (const chunk of req) raw.push(chunk);
  assert(!pending);
  pending = { body: JSON.parse(Buffer.concat(raw).toString()), csrf: req.headers['x-csrf-token'], res };
}
async function checkRememberFocus(scheme, surface, ink) {
  // The disclosure is the first control on this page. Exercise native
  // keyboard focus and toggle both states without submitting a grant.
  const key = async (name, code, windowsVirtualKeyCode) => {
    const event = {key: name, code, windowsVirtualKeyCode};
    await protocol.send('Input.dispatchKeyEvent', {...event, type: 'keyDown'}, session);
    await protocol.send('Input.dispatchKeyEvent', {...event, type: 'keyUp'}, session);
  };
  if (scheme === 'light') await key('Tab', 'Tab', 9);
  for (const checked of [false, true]) {
    if (checked) await key(' ', 'Space', 32);
    const actual = await evaluate(`(() => {
      const box = document.querySelector('input[type="checkbox"][name="remember"]');
      const style = getComputedStyle(box);
      return [document.activeElement === box, box.matches(':focus-visible'), box.checked,
        style.outlineStyle, parseFloat(style.outlineWidth) > 0, style.outlineColor,
        getComputedStyle(box.closest('main')).backgroundColor];
    })()`);
    assert.deepEqual(actual, [true, true, checked, 'solid', true, ink, surface],
      'remember checkbox ' + locale + ' ' + scheme);
  }
  await key(' ', 'Space', 32);
}

async function checkAccountPageColors() {
  const passwords = ['token', 'password', 'password_confirmation'];
  const approvalPath = Object.keys(accountPages).find(path => path.startsWith('/auth/permissions/'));
  assert(approvalPath);
  const routes = [
    ['/auth/activate', passwords], ['/auth/password/reset', passwords],
    ['/auth/contact', ['operation', 'address', 'password']],
    ['/auth/contact/verify', ['operation', 'proof', 'password']],
    ['/auth/contact/status', ['operation', 'password']],
    ['/auth/permissions', []], [approvalPath, []], ['/auth/consent', []],
  ];
  for (const [path, fields] of routes) {
    await protocol.send('Page.navigate', {url: issuer + path}, session);
    await until(() => evaluate('location.pathname === ' + JSON.stringify(path) +
      ' && document.readyState === "complete" && Boolean(document.querySelector("main"))'), path);
    for (const [scheme, surface, ink] of [
      ['light', 'rgb(245, 245, 245)', 'rgb(0, 0, 0)'],
      ['dark', 'rgb(34, 34, 34)', 'rgb(255, 255, 255)'],
    ]) {
      await protocol.send('Emulation.setEmulatedMedia', {
        features: [{name: 'prefers-color-scheme', value: scheme}],
      }, session);
      if (path === '/auth/consent') {
        await checkRememberFocus(scheme, surface, ink);
      }
      for (const id of fields) {
        await evaluate(`document.getElementById('${id}').focus()`);
        await protocol.send('Input.insertText', {text: 'sample'}, session);
        const colors = await evaluate(`(() => {
          const field = document.getElementById('${id}');
          const style = getComputedStyle(field);
          return [getComputedStyle(field.labels[0]).color, style.webkitTextFillColor,
            style.backgroundColor, style.borderTopColor, style.outlineColor,
            field.matches(':focus-visible') && style.outlineStyle !== 'none',
            field.value.length > 0, style.webkitTextSecurity];
        })()`);
        assert.deepEqual(colors, [ink, ink, surface, ink, ink, true, true, id.startsWith('password') ? 'disc' : 'none'],
          path + ' ' + locale + ' ' + scheme + ' ' + id);
      }
      if (path.startsWith('/auth/contact') || path.startsWith('/auth/permissions')) {
        const measured = await evaluate(`(() => {
          const card = document.querySelector('main.card');
          const links = Array.from(card.querySelectorAll('a[href]'));
          const details = Array.from(card.querySelectorAll('p, dt, dd, dd bdi, dd li'));
          return {
            details: details.map(node => getComputedStyle(node).color),
            links: links.map(node => {
              node.focus();
              const style = getComputedStyle(node);
              return [style.color, style.outlineColor, style.outlineStyle !== 'none' && node.matches(':focus-visible')];
            }),
          };
        })()`);
        assert(measured.details.length > 0 && measured.links.length > 0, path);
        for (const color of measured.details) assert.equal(color, ink, path + ' ' + locale + ' ' + scheme);
        for (const link of measured.links) assert.deepEqual(link, [ink, ink, true], path + ' link ' + locale + ' ' + scheme);
      }
    }
  }
  await protocol.send('Emulation.setEmulatedMedia', {features: []}, session);
}

async function checkFormPost() {
  for (const scripted of [true, false]) {
    await protocol.send('Emulation.setScriptExecutionDisabled', { value: !scripted }, session);
    for (const result of ['success', 'denial']) {
      const expected = result === 'success'
        ? [['code', 'example+code'], ['iss', issuer], ['state', 'opaque & state']]
        : [['error', 'access_denied'], ['iss', issuer], ['error_description', 'consent denied'], ['state', 'opaque & state']];
      const before = callbackForms.length;
      await protocol.send('Page.navigate', { url: issuer + '/form-post/' + result }, session);
      if (!scripted) {
        let nodeId;
        await until(async () => {
          const { root } = await protocol.send('DOM.getDocument', { depth: 0 }, session);
          ({ nodeId } = await protocol.send('DOM.querySelector', { nodeId: root.nodeId, selector: 'noscript button' }, session));
          return nodeId;
        }, 'manual form button');
        const { outerHTML } = await protocol.send('DOM.getOuterHTML', { nodeId }, session);
        assert.equal(outerHTML, '<button type="submit">' + localized('Continue', '続行') + '</button>');
        const { model } = await protocol.send('DOM.getBoxModel', { nodeId }, session);
        assert(model.width > 0 && model.height > 0);
        assert.equal(callbackForms.length, before);
        const x = (model.content[0] + model.content[4]) / 2;
        const y = (model.content[1] + model.content[5]) / 2;
        for (const type of ['mousePressed', 'mouseReleased']) {
          await protocol.send('Input.dispatchMouseEvent', { type, x, y, button: 'left', clickCount: 1 }, session);
        }
      }
      await until(() => callbackForms.length === before + 1, 'RP callback ' + locale + '/' + result + (scripted ? ' (automatic)' : ' (manual)'));
      assert.deepEqual(callbackForms[before], expected);
    }
  }
}
async function evaluate(expression) {
  const result = await protocol.send('Runtime.evaluate', { expression, returnByValue: true }, session);
  if (result.exceptionDetails) throw new Error('Browser evaluation failed');
  return result.result.value;
}
async function textIncludes(value) {
  await until(() => evaluate('document.getElementById("view")?.innerText.includes(' + JSON.stringify(value) + ')'), value);
}
async function click(action, en, ja, purpose) {
  const selector = 'button[data-action="' + action + '"]' + (purpose ? '[data-purpose="' + purpose + '"]' : '');
  const target = 'document.querySelector(' + JSON.stringify(selector) + ')';
  assert.equal(await evaluate(target + '?.textContent'), localized(en, ja));
  assert.equal(await evaluate(target + '.disabled'), false);
  await evaluate(target + '.click()');
}
async function navigateChoice(name, en, ja) {
  const selector = 'button[data-route="' + name + '"]';
  await until(() => evaluate('!!document.querySelector(' + JSON.stringify(selector) + ')'), name);
  const target = 'document.querySelector(' + JSON.stringify(selector) + ')';
  assert.equal(await evaluate(target + '.textContent'), localized(en, ja));
  await evaluate(target + '.click()');
}
async function savedActions(action) {
  const tree = await protocol.send('Accessibility.getFullAXTree', {}, session);
  const buttons = tree.nodes.filter(node => !node.ignored && node.role?.value === 'button');
  const names = buttons.map(node => node.name.value);
  const signIn = localized('Sign in to this invitation', 'サインインして招待の手続きを続ける');
  const leave = localized('Leave this invitation for now', '招待の手続きを中断');
  assert.deepEqual(names, [signIn, leave]);
  const selected = buttons.find(node => node.name.value === (action === 'login' ? signIn : leave));
  const {object} = await protocol.send('DOM.resolveNode', {backendNodeId: selected.backendDOMNodeId}, session);
  await protocol.send('Runtime.callFunctionOn', {objectId: object.objectId, functionDeclaration: 'function () { this.click(); }'}, session);
}
async function openMail(encoded) {
  mail = encoded;
  await protocol.send('Page.navigate', { url: mailbox + '/' }, session);
  await until(() => evaluate('location.origin === ' + JSON.stringify(mailbox) + ' && Boolean(document.querySelector("#mail"))'), 'test mailbox');
  await evaluate('document.querySelector("#mail").click()');
}
async function checkImportFailures() {
  const fragment = encode(invitation);
  for (const status of [400, 403, 503]) {
    await openMail(fragment);
    await exchange({action: 'import', fragment}, {step: 'unavailable'}, browserCsrf, status);
    const temporary = status === 503;
    await textIncludes(temporary
      ? localized('Invitation temporarily unavailable', '現在、招待を開けません')
      : localized('Unable to open this invitation', '招待を開けませんでした'));
    if (temporary) await textIncludes(localized('Reopen the link from your email to try again later.',
      '時間をおいて、招待メールのリンクをもう一度開いてください。'));
    assert.equal(await evaluate('document.querySelectorAll("#view button, #view form").length'), 0);
  }
}

async function checkMailExpiry() {
  const now = 1800000000; // The server timestamp in this landing fixture.
  const heading = localized('This email link has expired', 'このメールのリンクは有効期限が切れています');
  for (const link of [invitation, proof('organization_identity_registration'),
    proof('organization_identity_recovery'), proof('organization_recipient_challenge')]) {
    await readMail({...link, expiresAt: now + 1}, 'invitation');
    await textIncludes(localized('Would you like to join this organization?', 'この組織への参加手続きに進みますか？'));
    const before = observed.length;
    for (const expiresAt of [now, now - 1]) {
      await openMail(encode({...link, expiresAt}));
      await textIncludes(heading);
      await textIncludes(link === invitation
        ? localized('Ask the inviter for a new invitation.', '招待した方に新しい招待を依頼してください。')
        : localized('Reopen the original invitation email in the browser where you started.', '手続きを始めたブラウザーで、元の招待メールを開き直してください。'));
      assert.equal(await evaluate('document.documentElement.lang'), locale);
      assert.equal(await evaluate('location.hash'), '');
      assert.equal(await evaluate('document.querySelectorAll("#view button, #view form").length'), 0);
    }
    assert.ok(!observed.slice(before).some(([method]) => method === 'POST'));
  }
  // A second mail navigation can deliver a fragment to the already-open page.
  const before = observed.length;
  await delay(1100);
  const url = issuer + landing + '#aegaeon=' + encode({...invitation, expiresAt: now + 1});
  await protocol.send('Page.navigate', {url}, session);
  await textIncludes(localized('Ask the inviter for a new invitation.', '招待した方に新しい招待を依頼してください。'));
  assert.equal(await evaluate('location.hash'), '');
  assert.ok(!observed.slice(before).some(([method]) => method === 'POST'));
}
async function exchange(expected, response, token = flowCsrf, status = 200) {
  await until(() => pending != null, expected.action);
  const packet = pending;
  // Observe the already-clean browser URL while the first request is still
  // outstanding. No script injection, request interception or manual proof entry.
  assert.equal(await evaluate('location.hash'), '');
  assert.deepEqual(packet.body, expected);
  assert.equal(packet.csrf, token);
  pending = undefined;
  packet.res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  packet.res.end(JSON.stringify({ flow, csrfToken: flowCsrf, ...response }));
}
async function readMail(template, step, extra = {}) {
  const encoded = encode(template);
  await openMail(encoded);
  await exchange({ action: 'import', fragment: encoded }, { step, ...extra }, browserCsrf);
}
try {
  const keyPath = join(directory, 'tls.key');
  const certPath = join(directory, 'tls.crt');
  execFileSync('openssl', ['req', '-newkey', 'rsa:2048', '-x509', '-noenc', '-days', '1',
    '-subj', '/CN=issuer.example.test', '-addext', 'subjectAltName=DNS:issuer.example.test,DNS:mail.example.org',
    '-keyout', keyPath, '-out', certPath], { stdio: 'ignore', timeout: 10000 });
  const cert = await readFile(certPath);
  const hash = createHash('sha256').update(new X509Certificate(cert).publicKey.export({ type: 'spki', format: 'der' })).digest('base64');
  server = https.createServer({ cert, key: await readFile(keyPath) }, (req, res) => {
    route(req, res).catch(error => { fatal = error; res.destroy(); });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  chromium = spawn(process.env.AEGAEON_CHROMIUM, ['--headless', '--no-sandbox', '--disable-gpu', '--disable-background-networking',
    '--no-first-run', '--disable-component-update', '--no-default-browser-check', '--no-proxy-server',
    '--host-resolver-rules=MAP issuer.example.test:443 127.0.0.1:' + port + ',MAP mail.example.org:443 127.0.0.1:' + port,
    '--ignore-certificate-errors-spki-list=' + hash, '--remote-debugging-port=0', '--user-data-dir=' + join(directory, 'profile'), 'about:blank'],
  { detached: true, stdio: ['ignore', 'ignore', 'pipe'], env: { ...process.env, CHROME_CONFIG_HOME: join(directory, 'config') } });
  let startup = '';
  let devtools;
  chromium.stderr.on('data', data => {
    if (devtools) return;
    startup = (startup + data).slice(-32768);
    devtools = startup.match(/DevTools listening on (ws:\/\/[^\s]+)\s/)?.[1];
  });
  chromium.on('error', error => { fatal = error; });
  process.once('exit', stopBrowser);
  await until(() => {
    assert.equal(chromium.exitCode, null, 'Chromium exited before reporting its debug socket');
    assert.equal(chromium.signalCode, null, 'Chromium was signalled during startup');
    return Boolean(devtools);
  }, 'Chromium startup', 45000);
  protocol = new BrowserProtocol(new WebSocket(devtools));
  await protocol.ready();
  if (outages) await checkOutageLandings();
  else {
    await checkWithoutJavaScript(locale, locale);
    await openPage();
    await walkthrough();
  }
} finally {
  protocol?.close();
  if (chromium?.pid && chromium.exitCode === null && chromium.signalCode === null) {
    const exited = new Promise(resolve => chromium.once('exit', resolve)); stopBrowser(); await exited;
  }
  process.removeListener('exit', stopBrowser);
  server?.closeAllConnections();
  if (server?.listening) await new Promise(resolve => server.close(resolve));
  await rm(directory, { recursive: true, force: true, maxRetries: 3 });
}

async function openPage(browserContextId) {
  const { targetId } = await protocol.send('Target.createTarget', { url: 'about:blank', browserContextId });
  ({ sessionId: session } = await protocol.send('Target.attachToTarget', { targetId, flatten: true }));
  await protocol.send('Page.enable', {}, session);
}

async function checkWithoutJavaScript(preference, expected) {
  const { browserContextId } = await protocol.send('Target.createBrowserContext');
  try {
    await openPage(browserContextId);
    await protocol.send('Network.enable', {}, session);
    await protocol.send('Network.setExtraHTTPHeaders', { headers: { 'Accept-Language': preference } }, session);
    await protocol.send('Emulation.setScriptExecutionDisabled', { value: true }, session);
    const before = observed.length;
    await protocol.send('Page.navigate', { url: issuer + landing + '#aegaeon=' + encode(invitation) }, session);
    const help = expected === 'ja' ? 'JavaScript を有効にして、メールのリンクを開き直してください。'
      : 'Enable JavaScript and reopen the link from your email.';
    await until(async () => {
      const { nodes } = await protocol.send('Accessibility.getFullAXTree', {}, session);
      return nodes.some(node => node.role?.value === 'StaticText' && node.name?.value === help);
    }, 'visible instructions when JavaScript is disabled');
    assert.deepEqual(observed.slice(before), [['GET', landing]]);
    console.log('Verified ' + expected + ' invitation instructions with JavaScript disabled.');
  } finally {
    await protocol.send('Target.disposeBrowserContext', { browserContextId });
  }
}

async function checkOutageLandings() {
  for (const [condition, backend] of outages) {
    outageBackend = backend;
    for (const [preference, expected] of [['ja-JP', 'ja'], ['en-US', 'en'], ['fr', 'ja']]) {
      await checkOutageLanguage(condition, preference, expected);
      await checkWithoutJavaScript(preference, expected);
    }
  }
  if (fatal) throw fatal;
}

async function checkOutageLanguage(condition, preference, expected) {
  const { browserContextId } = await protocol.send('Target.createBrowserContext');
  try {
    await openPage(browserContextId);
    await protocol.send('Emulation.setDeviceMetricsOverride', {
      width: 390, height: 844, deviceScaleFactor: 1, mobile: true,
    }, session);
    await protocol.send('Network.enable', {}, session);
    await protocol.send('Network.setExtraHTTPHeaders', { headers: { 'Accept-Language': preference } }, session);
    const before = observed.length;
    await openMail(encode(invitation));
    await until(() => evaluate('document.querySelector("main h1") && location.hash === ""'), condition);
    assert.equal(await evaluate('document.documentElement.lang'), expected);
    const japanese = expected === 'ja';
    const named = condition !== 'unconfigured';
    assert.equal(await evaluate('document.querySelector("header .brand-name").textContent'),
      named ? 'Example & Co' : 'Aegaeon');
    assert.equal(await evaluate('document.querySelector("footer.attribution span")?.textContent ?? null'),
      named ? (japanese ? '認証基盤: Aegaeon' : 'Sign-in powered by Aegaeon') : null);
    assert.equal(await evaluate('getComputedStyle(document.querySelector("header.brand")).display'), 'flex');
    assert(await evaluate("Boolean(document.querySelector('header.brand svg, footer.attribution svg') && document.querySelector('main.card'))"));
    assert.equal(await evaluate('window.innerWidth'), 390);
    assert(await evaluate('document.documentElement.scrollWidth <= window.innerWidth'));
    assert.equal(await evaluate('document.querySelector("h1").textContent'),
      japanese ? '現在、招待を開けません' : 'Invitation temporarily unavailable');
    assert.equal(await evaluate('document.querySelector("main p").textContent'),
      japanese ? '時間をおいて、招待メールのリンクをもう一度開いてください。' : 'Reopen the link from your email to try again later.');
    assert.equal(await evaluate("document.querySelectorAll('button, form, a').length"), 0);
    await evaluate("location.hash = 'second-mail-link'");
    await until(() => evaluate('location.hash === ""'), condition + ' second fragment');
    assert.deepEqual(observed.slice(before).filter(([, path]) => path !== '/favicon.ico'), [['GET', '/'], ['GET', landing]], condition);
    console.log('Verified browser landing: ' + condition + ' (' + preference + ' → ' + expected + ')');
  } finally {
    await protocol.send('Target.disposeBrowserContext', { browserContextId });
  }
}

async function checkInvitationFieldColors(names) {
  for (const [scheme, surface, ink] of [
    ['light', 'rgb(245, 245, 245)', 'rgb(0, 0, 0)'],
    ['dark', 'rgb(34, 34, 34)', 'rgb(255, 255, 255)'],
  ]) {
    await protocol.send('Emulation.setEmulatedMedia', {
      features: [{name: 'prefers-color-scheme', value: scheme}],
    }, session);
    for (const name of names) {
      const measured = await evaluate(`(() => {
        const node = document.querySelector('input[name=' + ${JSON.stringify(name)} + ']');
        node.focus();
        const style = getComputedStyle(node);
        return [getComputedStyle(node.labels[0]).color, style.webkitTextFillColor, style.backgroundColor,
          style.borderTopColor, style.outlineColor, node.matches(':focus-visible') && style.outlineStyle !== 'none',
          style.webkitTextSecurity];
      })()`);
      assert.deepEqual(measured, [ink, ink, surface, ink, ink, true, name === 'loginIdentifier' ? 'none' : 'disc'],
        'invitation field ' + locale + ' ' + scheme + ' ' + name);
    }
  }
  await protocol.send('Emulation.setEmulatedMedia', {features: []}, session);
}

async function typeField(name, value) {
  await evaluate(`(() => {
    const field = document.querySelector('[name=' + ${JSON.stringify(name)} + ']');
    field.focus();
    field.select();
  })()`);
  await protocol.send('Input.insertText', {text: value}, session);
}

async function rejectedField(name, expected) {
  const state = await evaluate(`(() => {
    const field = document.querySelector('[name=' + ${JSON.stringify(name)} + ']');
    field.form.requestSubmit();
    return {focused: document.activeElement === field, message: field.validationMessage};
  })()`);
  assert.deepEqual(state, {focused: true, message: expected});
  assert.equal(pending, undefined);
}

async function openIdentityChoice(id, label) {
  const section = 'document.getElementById(' + JSON.stringify(id) + ')';
  assert.equal(await evaluate(section + '.open'), false);
  assert.equal(await evaluate(section + '.firstElementChild.textContent'), label);
  await evaluate(section + '.firstElementChild.focus()');
  const enter = {key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13};
  await protocol.send('Input.dispatchKeyEvent', {...enter, type: 'keyDown', text: '\r'}, session);
  await protocol.send('Input.dispatchKeyEvent', {...enter, type: 'keyUp'}, session);
  await until(() => evaluate(section + '.open'), 'open ' + id);
  assert.equal(pending, undefined);
}

async function checkServiceLinks(language) {
  const labels = language === 'ja'
    ? ['サービス情報', '利用規約', 'プライバシーポリシー', 'お問い合わせ', 'サービスに戻る']
    : ['Service links', 'Terms of service', 'Privacy policy', 'Contact support', 'Return to service'];
  const actual = await evaluate(`(() => {
    const nav = document.querySelector('.service-links nav');
    return {
      labels: [nav.getAttribute('aria-label'), ...Array.from(nav.querySelectorAll('a'), a => a.textContent)],
      hrefs: Array.from(nav.querySelectorAll('a'), a => a.href),
    };
  })()`);
  assert.deepEqual(actual.labels, labels);
  assert.deepEqual(actual.hrefs, [issuer + '/legal/terms', issuer + '/legal/privacy',
    'https://mail.example.org/support', 'https://mail.example.org/service']);
}

async function checkSignInTheme() {
  for (const path of Object.keys(loginPages)) {
    const [, kind, locale, face] = path.split('/');
    await protocol.send('Page.navigate', { url: issuer + path }, session);
    await until(() => evaluate('location.pathname === ' + JSON.stringify(path) +
      ' && document.readyState === "complete" && Boolean(document.querySelector("#identifier"))'), path);
    if (kind === 'reviewed-login') {
      await checkReviewedSignIn(protocol, session, evaluate, locale);
      continue;
    }
    const attribution = locale === 'ja' ? '認証基盤: Aegaeon' : 'Sign-in powered by Aegaeon';
    const shown = face === 'sans';
    assert.equal(await evaluate('Boolean(document.querySelector("footer.attribution"))'), shown);
    assert.equal(await evaluate('Boolean(document.querySelector("footer.attribution svg"))'), shown);
    const {nodes} = await protocol.send('Accessibility.getFullAXTree', {}, session);
    assert.equal(nodes.some(node => !node.ignored && node.name?.value === attribution), shown);
    for (const scheme of ['light', 'dark']) {
      await protocol.send('Emulation.setEmulatedMedia', {
        features: [{ name: 'prefers-color-scheme', value: scheme }],
      }, session);
      const styles = await evaluate(`(() => {
        const style = selector => getComputedStyle(document.querySelector(selector));
        return {
          scheme: matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light',
          lang: document.documentElement.lang, tracking: style('.brand-name').letterSpacing,
          title: style('h1').fontFamily, name: style('.brand-name').fontFamily,
          body: style('body').fontFamily, input: style('#identifier').fontFamily,
          control: style('button').fontFamily, bg: style('body').backgroundColor,
          panel: style('.card').backgroundColor, field: style('#identifier').backgroundColor,
          text: style('body').color, heading: style('h1').color,
          errorBorder: style('.error').borderTopStyle, fontFaces: document.fonts.size,
          loads: performance.getEntriesByType('resource').map(r => new URL(r.name).pathname)
        };
      })()`);
      assert.equal(styles.scheme, scheme);
      assert.equal(styles.lang, locale);
      assert.ok(locale === 'ja' ? ['0px', 'normal'].includes(styles.tracking) : parseFloat(styles.tracking) < 0);
      assert.equal(styles.name, styles.title);
      if (face === 'serif') assert.match(styles.title, /Yu Mincho/);
      else assert.equal(styles.title, styles.body);
      assert.equal(styles.input, styles.body);
      assert.equal(styles.control, styles.body);
      assert.equal(styles.bg, scheme === 'light' ? 'rgb(242, 247, 246)' : 'rgb(17, 33, 35)');
      assert.equal(styles.panel, scheme === 'light' ? 'rgb(255, 255, 255)' : 'rgb(24, 45, 48)');
      assert.equal(styles.field, styles.panel);
      assert.equal(styles.text, scheme === 'light' ? 'rgb(19, 43, 48)' : 'rgb(241, 250, 249)');
      assert.equal(styles.heading, 'rgb(101, 123, 122)');
      assert.equal(styles.errorBorder, 'solid');
      assert.equal(styles.fontFaces, 0);
      assert.ok(styles.loads.every(p => p === '/favicon.ico'));
    }
  }
}

async function walkthrough() {
  await checkSignInTheme();
  await readMail(invitation, 'invitation', { canRegister: true, canRecover: true, canRecoverToInvitationAddress: true,
    offer: {organizationName: 'Example school', roleLabels: ['Member'], inviterName: 'Membership office', delegated: true} });
  await textIncludes('Membership office');
  await textIncludes('Example school');
  await textIncludes('Member');
  // The real mail landing admits only its nonce-bound stylesheet.
  assert.equal(await evaluate('getComputedStyle(document.body).backgroundColor'), 'rgb(17, 33, 35)');
  assert.match(await evaluate('getComputedStyle(document.querySelector("h1")).fontFamily'), /Yu Mincho/);
  for (const width of [320, 375, 1024]) {
    await protocol.send('Emulation.setDeviceMetricsOverride', { width, height: 740, deviceScaleFactor: 1, mobile: width < 480 }, session);
    const layout = await evaluate(`(() => {
      const name = document.querySelector('.brand-name');
      const rect = name.getBoundingClientRect();
      return { name: name.textContent, left: rect.left, right: rect.right, height: rect.height,
        lineHeight: parseFloat(getComputedStyle(name).lineHeight), pageWidth: document.documentElement.scrollWidth };
    })()`);
    assert.equal(layout.name, 'W'.repeat(64));
    assert.ok(layout.left >= 0 && layout.right <= width && layout.pageWidth <= width);
    assert.ok(layout.height > layout.lineHeight);
    for (const scheme of ['light', 'dark']) {
      await protocol.send('Emulation.setEmulatedMedia', {
        features: [{ name: 'prefers-color-scheme', value: scheme }],
      }, session);
      const headings = await evaluate(`['.brand-name', 'h1', 'h2'].map(selector => {
        const style = getComputedStyle(document.querySelector(selector));
        return { color: style.color, size: parseFloat(style.fontSize), font: style.fontFamily };
      })`);
      const [brand, title, subheading] = headings;
      assert.ok(brand.size >= 24 && title.size >= 24 && subheading.size === 18);
      assert.equal(brand.color, 'rgb(101, 123, 122)');
      assert.equal(title.color, brand.color);
      assert.equal(subheading.color, scheme === 'light' ? 'rgb(19, 43, 48)' : 'rgb(241, 250, 249)');
      assert.equal(subheading.font, title.font);
    }
  }
  await protocol.send('Emulation.setDeviceMetricsOverride', { width: 320, height: 740, deviceScaleFactor: 1, mobile: true }, session);
  await protocol.send('Page.setFontSizes', { fontSizes: { standard: 12 } }, session);
  const smallerDefault = await evaluate(`['body', '.brand-name', 'h1', 'h2'].map(selector =>
    parseFloat(getComputedStyle(document.querySelector(selector)).fontSize))`);
  assert.deepEqual(smallerDefault, [12, 24, 24, 13.5]);
  await protocol.send('Page.setFontSizes', { fontSizes: { standard: 16 } }, session);
  await protocol.send('Emulation.clearDeviceMetricsOverride', {}, session);
  const closed = await protocol.send('Accessibility.getFullAXTree', {}, session);
  assert.deepEqual(closed.nodes.filter(n => !n.ignored && n.role?.value === 'button').map(n => n.name.value), [
    localized('Continue to join', '参加手続きに進む'), localized('Not now', '今は参加しない')
  ]);
  const mailLimit = localized(
    'For this invitation, you can request up to five emails in total to register or reset your password.',
    '登録とパスワード再設定のメールは、この招待で合わせて5回まで依頼できます。'
  );
  assert.ok(!closed.nodes.some(node => !node.ignored && node.name?.value?.includes(mailLimit)));
  await navigateChoice('join', 'Continue to join', '参加手続きに進む');
  assert.deepEqual(await evaluate("Array.from(document.querySelectorAll('[data-route]'), b => b.dataset.route)"), ['register', 'signin']);
  await navigateChoice('signin', 'I have an account', 'アカウントをお持ちの方');
  await openIdentityChoice('recovery', localized('Recover your password', 'パスワードを再設定する'));
  assert.ok((await evaluate('document.getElementById("recovery").innerText')).includes(mailLimit));
  const alternate = localized('Use a different sign-in identifier', '別のメールアドレスまたはアカウントIDを使う');
  await openIdentityChoice('alternate-login', alternate);
  await rejectedField('loginIdentifier', localized('Enter your sign-in identifier.', 'メールアドレスまたはアカウントIDを入力してください。'));
  await typeField('loginIdentifier', 'あ'.repeat(86));
  await rejectedField('loginIdentifier', localized('Use at most 255 bytes, without leading or trailing whitespace or control characters.', '255バイト以内で入力してください。前後に空白を入れず、制御文字は使わないでください。'));
  assert.deepEqual(observed.filter(([method]) => method === 'POST').length, 1);
  await navigateChoice('back', 'Back', '戻る');
  await navigateChoice('register', 'Create an account', '初めての方');
  await textIncludes(mailLimit);
  await click('identityRequest', 'Send registration email', '登録メールを送信', 'registration');
  await exchange({ action: 'identityRequest', purpose: 'registration', flow }, { step: 'identityWaiting' });
  await textIncludes(localized('Check your email', 'メールを確認'));
  const switchMessage = localized('This browser is signed in to another account.', 'このブラウザーでは別のアカウントを使用中です。');
  for (const sessionAccount of [null, 'different', 'matching']) {
    await readMail(invitation, 'invitation', {canRegister: true, sessionAccount});
    await textIncludes(localized('Would you like to join this organization?', 'この組織への参加手続きに進みますか？'));
    assert.equal(await evaluate('document.querySelector("#view").innerText.includes(' + JSON.stringify(switchMessage) + ')'), sessionAccount === 'different');
    await navigateChoice('join', 'Continue to join', '参加手続きに進む');
    assert.equal(await evaluate('!!document.querySelector("[data-route=register]")'), sessionAccount !== 'matching');
    if (sessionAccount === 'matching') await navigateChoice('back', 'Back', '戻る');
    await click('cancel', 'Not now', '今は参加しない');
    await exchange({action: 'cancel', flow}, {step: 'closed'});
    await textIncludes(localized('Invitation flow closed', '招待の手続きは終了しました'));
  }
  // An older replica offers the existing manual form. The hosted default is only
  // available when the serving replica explicitly advertises it.
  useReviewedLanding = true;
  for (const bound of [false, true]) {
    await readMail(invitation, 'invitation', bound ? {canRecover: true, canRecoverToInvitationAddress: true} : {canRecover: true});
    await navigateChoice('join', 'Continue to join', '参加手続きに進む');
    await textIncludes(localized('Recover your password', 'パスワードを再設定する'));
    await openIdentityChoice('recovery', localized('Recover your password', 'パスワードを再設定する'));
    const request = {action: 'identityRequest', purpose: 'password_recovery', flow};
    if (bound) {
      await click('identityRequest', 'Send recovery email', 'パスワード再設定メールを送信', 'password_recovery');
    } else {
      assert.equal(await evaluate('document.getElementById("alternate-login")'), null);
      request.loginIdentifier = 'local-user';
      await typeField('loginIdentifier', request.loginIdentifier);
      await checkInvitationFieldColors(['loginIdentifier']);
      await click('identityRequest', 'Send recovery email', 'パスワード再設定メールを送信');
    }
    await exchange(request, {step: 'identityWaiting'});
    await textIncludes(localized('Check your email', 'メールを確認'));
  }
  for (const template of ['organization_identity_registration', 'organization_identity_recovery']) {
    await readMail(proof(template), 'identityReady');
    await textIncludes(localized('Set your password', 'パスワードを設定'));
    const size = localized('Use a password between 12 and 1024 bytes.', 'パスワードは12〜1024バイトで入力してください。');
    await typeField('password', 'あああab'); // 11 UTF-8 bytes
    await rejectedField('password', size);
    await typeField('password', 'あ'.repeat(341) + 'ab'); // 1025 bytes
    await rejectedField('password', size);
    const registration = template === 'organization_identity_registration';
    const value = registration ? 'あいうえ' : 'あ'.repeat(341) + 'a'; // inclusive byte boundaries
    await typeField('password', value);
    await typeField('passwordConfirmation', 'different-password');
    await rejectedField('passwordConfirmation', localized('The two passwords must match.', '2つのパスワードが一致していません。'));
    await typeField('passwordConfirmation', value);
    await checkInvitationFieldColors(['password', 'passwordConfirmation']);
    await click('identityComplete', 'Save credentials', 'パスワードを保存');
    const saved = { step: 'passwordSaved', completedPurpose: registration ? 'registration' : 'password_recovery' };
    await exchange({ action: 'identityComplete', password: value, passwordConfirmation: value, flow }, saved);
    const heading = registration ? localized('Account created and password saved', 'アカウントを登録し、パスワードを保存しました')
      : localized('Password reset complete', 'パスワードを再設定しました');
    await textIncludes(heading);
    await protocol.send('Page.reload', {}, session);
    await exchange({ action: 'resume', flow }, saved, browserCsrf);
    await textIncludes(heading);
    const action = registration ? 'cancel' : 'login';
    await savedActions(action);
    await exchange({action, flow}, { step: registration ? 'closed' : 'passwordSaved', completedPurpose: saved.completedPurpose });
    if (registration) await textIncludes(localized('Invitation flow closed', '招待の手続きは終了しました'));
    else await textIncludes(heading);
  }
  useReviewedLanding = false;
  // A resumed grant from an older replica can use its subject as the account identifier.
  await readMail(invitation, 'signedIn', { account: {identifier: account.subject, subject: account.subject} });
  await textIncludes(localized('The account signed in to this browser', 'このブラウザーでサインイン中のアカウント'));
  assert.equal(await evaluate('document.getElementById("view").textContent.includes(' + JSON.stringify(account.subject) + ')'), false);
  await textIncludes(localized('Continue as this account', 'このアカウントで手続きを続ける'));
  await click('status', 'Review participation', '参加内容を確認する');
  await exchange({ action: 'status', flow }, { step: 'sendReady', remainingChallenges: 1, expiresAt: invitation.expiresAt, account, confirmation: 'send-1' });
  await textIncludes(localized('1 of 5 verification email requests left for this invitation across all your devices', 'すべての端末を合わせて5回までです。残り1回です。'));
  await click('send', 'Send verification email', '確認メールを送信');
  await exchange({ action: 'send', flow, confirmation: 'send-1' }, { step: 'challengeWaiting', remainingChallenges: 0, expiresAt: invitation.expiresAt });
  await textIncludes(localized('same browser profile you used to request the email', 'メールを依頼したときと同じブラウザープロファイル'));
  await textIncludes(localized('open the original invitation on that device, sign in and request a new verification email', 'その端末で元の招待メールを開き、サインインして新しい確認メールを依頼'));
  await readMail(proof('organization_recipient_challenge'), 'proofReady', { account });
  await textIncludes(localized('Review the invitation', '招待を確認'));
  await click('preview', 'Show invitation details', '招待の詳細を表示');
  await exchange({ action: 'preview', flow }, { step: 'confirm', account, preview: details, confirmation: 'preview-1' });
  for (const value of [details.organizationName, details.roles[0].label, account.identifier]) await textIncludes(value);
  const summary = localized('Technical details', '技術情報');
  assert.equal(await evaluate('document.querySelector("#view details > summary").textContent'), summary);
  assert.equal(await evaluate('document.querySelector("#view details").open'), false);
  const technicalValues = [details.organizationId, ...details.roles.map(role => role.key), account.subject, issuer];
  const visibleNames = async () => (await protocol.send('Accessibility.getFullAXTree', {}, session)).nodes
    .filter(node => !node.ignored && node.role?.value === 'StaticText').map(node => node.name?.value);
  const closedNames = await visibleNames();
  assert.ok(technicalValues.every(value => !closedNames.includes(value)), 'secondary identifiers start collapsed');
  await evaluate('document.querySelector("#view details > summary").focus()');
  const enter = {key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13};
  await protocol.send('Input.dispatchKeyEvent', {...enter, type: 'keyDown', text: '\r'}, session);
  await protocol.send('Input.dispatchKeyEvent', {...enter, type: 'keyUp'}, session);
  await until(() => evaluate('document.querySelector("#view details").open'), 'open technical details using the keyboard');
  const openNames = await visibleNames();
  assert.ok(technicalValues.every(value => openNames.includes(value)), 'authorized identifiers are accessible on demand');
  const listedRoles = await evaluate('Array.from(document.querySelectorAll("#view details h3 + dl dt"), dt => ({label: dt.textContent, key: dt.nextElementSibling.textContent}))');
  assert.deepEqual(listedRoles, details.roles, 'equal role labels remain distinguishable by key');
  const expanded = await evaluate('document.querySelector("#view details").textContent');
  for (const value of [invitation.capability, flow, flowCsrf, 'preview-1']) assert.ok(!expanded.includes(value));
  assert.equal(await evaluate("Boolean(document.querySelector('untrusted'))"), false);
  await click('confirm', 'Accept and join organization', '招待を承諾して組織に参加');
  await exchange({ action: 'confirm', flow, confirmation: 'preview-1' }, { step: 'complete' });
  await textIncludes(localized('Invitation accepted', '招待を承諾しました'));
  assert.equal(await evaluate('document.querySelectorAll("button").length'), 0);
  for (const [step, en, ja] of [
    ['expired', 'The verification link has expired', '確認メールのリンクは期限切れです'],
    ['restart', 'Restart this invitation', '招待を最初からやり直す'],
    ['unconfirmed', 'Outcome unconfirmed', '結果を確認できません'],
  ]) {
    await readMail(invitation, step, { locale });
    await textIncludes(localized(en, ja));
    assert.equal(await evaluate('document.documentElement.lang'), locale);
  }
  // A reopened page first uses its own browser preference. The durable flow
  // chooses the catalog for its data and the surrounding heading on resume.
  const other = locale === 'ja' ? 'en' : 'ja';
  const otherHeading = other === 'en' ? 'Outcome unconfirmed' : '結果を確認できません';
  await readMail(invitation, 'unconfirmed', { locale: other });
  await textIncludes(otherHeading);
  assert.equal(await evaluate('document.documentElement.lang'), other);
  await protocol.send('Page.reload', {}, session);
  await until(() => pending != null, 'resume before the saved language is returned');
  await checkServiceLinks(locale);
  await exchange({ action: 'resume', flow }, { step: 'unconfirmed', locale: other }, browserCsrf);
  await textIncludes(otherHeading);
  assert.equal(await evaluate('document.documentElement.lang'), other);
  await checkServiceLinks(other);
  await checkImportFailures();
  await checkMailExpiry();
  const count = observed.filter(([method]) => method === 'POST').length;
  for (const bad of ['_', encode({ ...invitation, expiresAt: 1800000000, capability: '' }), encode({ ...invitation, template: 'organization_identity_recovery' }),
    encode('{"domain\\u0049d": "bad",' + JSON.stringify(invitation).slice(1)), encode({ ...invitation, extra: 1 }),
    encode(JSON.stringify(invitation).replace('"deliveryRevision":1', '"deliveryRevision":1e0')),
    encode({ ...invitation, issuer: 'https://other.example.test' }), 'A'.repeat(10924)]) {
    await openMail(bad);
    await textIncludes(localized('Unable to open this invitation', '招待を開けませんでした'));
    assert.equal(await evaluate('location.hash'), '');
  }
  assert.equal(observed.filter(([method]) => method === 'POST').length, count);
  assert.equal(await evaluate('localStorage.length + sessionStorage.length'), 0);
  for (const [locale, labels] of Object.entries({
    en: ['Privacy policy', 'Return to service'], ja: ['プライバシーポリシー', 'サービスに戻る'],
  })) {
    for (const [index, destination] of ['/legal/privacy', '/service'].entries()) {
      const hits = () => observed.filter(([, path]) => path === destination).length;
      const before = hits();
      const url = issuer + '/logout?ui_locales=' + locale + '&state=confidential-test-state';
      await protocol.send('Page.navigate', { url }, session);
      await until(() => evaluate('location.href === ' + JSON.stringify(url)
        + ' && document.readyState === "complete" && !!document.querySelector(".service-links a")'), 'logout form');
      assert.equal(await evaluate('document.querySelector("footer.attribution")'), null);
      assert.equal(hits(), before);
      const selector = 'document.querySelectorAll(".service-links a")[' + index + ']';
      const scheme = index === 0 ? 'light' : 'dark';
      await protocol.send('Emulation.setEmulatedMedia', {
        features: [{ name: 'prefers-color-scheme', value: scheme }],
      }, session);
      assert.equal(await evaluate(selector + '.textContent'), labels[index]);
      await evaluate(selector + '.focus({focusVisible: true})');
      const styles = await evaluate(`(() => {
        const link = ${selector};
        const style = getComputedStyle(link);
        return [link === document.activeElement, style.color, style.outlineColor, style.outlineStyle];
      })()`);
      assert.deepEqual(styles, scheme === 'light'
        ? [true, 'rgb(36, 88, 100)', 'rgb(20, 89, 102)', 'solid']
        : [true, 'rgb(148, 209, 220)', 'rgb(164, 218, 226)', 'solid']);
      await evaluate(selector + '.click()');
      await until(() => hits() === before + 1, 'footer destination');
    }
  }
  await checkAccountPageColors();
  await checkPickerPages({
    protocol,
    session,
    evaluate,
    until,
    issuer,
    pickerPages,
    pickerSubmissions,
  });
  await checkFormPost();
  if (fatal) throw fatal;
  console.log('Chromium verified ' + locale + ' invitation pages, explicit actions, error and restart states, retained language, four exclusive email deadlines and eight invalid fragments.');
}
