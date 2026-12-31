// Human-facing sequence over the actual first-party pages and adapter mail.
// CDP drives a normal browser; no OAuth or invitation proof is transcribed.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, X509Certificate } from 'node:crypto';
import { readFile, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { BrowserProtocol } from '../lti/browser_protocol.mjs';
const input = [];
for await (const chunk of process.stdin) input.push(chunk);
const { directory, issuer, hostedClientId, organization, password, locale, delegated, ordinaryMember, memberSignInId, recoveryIdentifier, secondOrganization, brandImages, directRegistration, issuerClock, importStoreBusy, returnUrl, returnClientId, previousPassword, parentLifetimeSeconds } = JSON.parse(Buffer.concat(input).toString());
assert.ok(['en', 'ja'].includes(locale));
const localized = (en, ja) => locale === 'ja' ? ja : en;
const loginWindowSeconds = 60;
const credentialLayout = {};
const viewportWidth = locale === 'ja' ? 390 : 1024;
const budget = remaining => localized(remaining + ' of 5', '5回までです。残り' + remaining + '回です。');
const accepted = localized('Invitation accepted', '招待を承諾しました');
const savedRegistration = localized('Account created and password saved', 'アカウントを登録し、パスワードを保存しました');
const savedRecovery = localized('Password reset complete', 'パスワードを再設定しました');
const signedInHeading = localized('Continue as this account', 'このアカウントで手続きを続ける');
const leaveInvitation = ['button[data-action="cancel"]', localized('Leave this invitation for now', '招待の手続きを中断')];
const entryHeading = localized('Would you like to join this organization?', 'この組織への参加手続きに進みますか？');
const controls = {
  join: ['button[data-route="join"]', localized('Continue to join', '参加手続きに進む')],
  notNow: ['button[data-action="cancel"]', localized('Not now', '今は参加しない')],
  existing: ['button[data-route="signin"]', localized('I have an account', 'アカウントをお持ちの方')],
  resumeSaved: ['button[data-action="login"]', localized('Sign in to this invitation', 'サインインして招待の手続きを続ける')],
  leaveSaved: leaveInvitation,
  checkStep: ['#view button', localized('Check current step', '現在の手順を確認')],
  login: ['button[data-action="login"]', localized('Sign in', 'サインイン')],
  continueLogin: ['button[data-action="login"]', localized('Continue sign-in', 'サインインを続ける')],
  switchAccount: ['button[data-action="switch"]', localized('Switch account', 'アカウントを切り替える')],
  register: ['button[data-action="identityRequest"][data-purpose="registration"]', localized('Send registration email', '登録メールを送信')],
  recoverBound: ['#recovery > button', localized('Send recovery email', 'パスワード再設定メールを送信')],
  registrationChoice: ['button[data-route="register"]', localized('Create an account', '初めての方')],
  recoveryChoice: ['#recovery > summary', localized('Recover your password', 'パスワードを再設定する')],
  alternateChoice: ['#alternate-login > summary', localized('Use a different sign-in identifier', '別のメールアドレスまたはアカウントIDを使う')],
  recover: ['form button[data-action="identityRequest"]', localized('Send recovery email', 'パスワード再設定メールを送信')],
  save: ['button[data-action="identityComplete"]', localized('Save credentials', 'パスワードを保存')],
  allow: ['button[name="decision"][value="approve"]', localized('Allow access', 'アクセスを許可')],
  deny: ['button[name="decision"][value="deny"]', localized('Deny access', 'アクセスを拒否')],
  budget: ['button[data-action="status"]', localized('Review participation', '参加内容を確認する')],
  remaining: ['button[data-action="status"]', localized('Check remaining requests', 'メールをあと何回送れるか確認')],
  replacement: ['button[data-action="status"]', localized('Review a replacement request', '確認メールの再発行内容を確認')],
  send: ['button[data-action="send"]', localized('Send verification email', '確認メールを送信')],
  retrySend: ['button[data-action="send"]', localized('Retry the same send', '同じメールの送信をもう一度試す')],
  preview: ['button[data-action="preview"]', localized('Show invitation details', '招待の詳細を表示')],
  accept: ['button[data-action="confirm"]', localized('Accept and join organization', '招待を承諾して組織に参加')],
  retryAccept: ['button[data-action="confirm"]', localized('Retry the same acceptance', '同じ参加手続きをもう一度試す')],
  cancel: leaveInvitation,
  restart: ['button[data-action="restart"]', localized('Restart invitation', '招待をやり直す')],
  back: ['button[data-action="return"]', localized('Return to application', 'アプリに戻る')],
};
const pins = [];
for (const name of ['browser.crt', 'mailbox.example.org.crt']) {
  const cert = new X509Certificate(await readFile(join(directory, name)));
  pins.push(createHash('sha256').update(cert.publicKey.export({ type: 'spki', format: 'der' })).digest('base64'));
}
// Stay in the test owner's process group for cancellation and cleanup.
const child = spawn(process.env.AEGAEON_CHROMIUM, ['--headless', '--no-sandbox', '--disable-gpu',
  '--no-first-run', '--disable-background-networking', '--disable-component-update',
  '--no-default-browser-check', '--no-proxy-server', '--ignore-certificate-errors-spki-list=' + pins.join(','),
  '--remote-debugging-port=0', '--user-data-dir=' + join(directory, 'chromium'), 'about:blank'],
{ stdio: ['ignore', 'ignore', 'pipe'], env: { ...process.env, CHROME_CONFIG_HOME: join(directory, 'chromium-config') } });
let startup = '';
let devtools;
let fatal;
let protocol;
let session;
const exit = new Promise(resolve => child.once('exit', resolve));
child.on('error', error => { fatal = error; });
child.stderr.on('data', data => {
  if (devtools) return;
  startup = (startup + data).slice(-32768);
  devtools = startup.match(/DevTools listening on (ws:\/\/[^\s]+)\s/)?.[1];
});
async function expectClosedInvitation() {
  await waitText(localized('Invitation flow closed', '招待の手続きは終了しました'));
  await waitText(localized(
    'If you still need to join, reopen the original invitation email. If the invitation has expired, ask the person who invited you for a new one.',
    '参加手続きが済んでいない場合は、元の招待メールを開き直してください。招待の期限が切れていたら、招待した方に新しい招待を依頼してください。'
  ));
}

async function until(check, message, limit = 12000) {
  const end = performance.now() + limit;
  while (!await check()) {
    if (fatal) throw fatal;
    if (performance.now() >= end) {
      // Only the trusted UI heading and path (no query, email link or fields).
      const page = protocol && session ? await evaluate("({path:location.pathname, heading:document.querySelector('h1')?.textContent, step:document.querySelector('h2')?.textContent})") : {};
      throw new Error(message + ': ' + JSON.stringify(page));
    }
    await delay(35);
  }
}
async function evaluate(expression, target = session) {
  const r = await protocol.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true }, target);
  if (r.exceptionDetails) throw new Error('page evaluation failed');
  return r.result.value;
}
async function waitText(text) {
  await until(() => evaluate('document.body?.innerText.includes(' + JSON.stringify(text) + ')'), 'wait for ' + text);
}
const inspectedPrimary = new Set();
async function checkReviewedPrimary(selector) {
  if (!secondOrganization || inspectedPrimary.has(selector)) return;
  await protocol.send('Page.bringToFront', {}, session);
  await until(() => evaluate(`Boolean(document.querySelector(${JSON.stringify(selector)})?.checkVisibility())`), 'visible primary action');
  await protocol.send('DOM.enable', {}, session);
  await protocol.send('CSS.enable', {}, session);
  const {root} = await protocol.send('DOM.getDocument', {}, session);
  const {nodeId} = await protocol.send('DOM.querySelector', {nodeId: root.nodeId, selector}, session);
  assert.ok(nodeId);
  const white = 'rgb(255, 255, 255)';
  try {
    await protocol.send('Input.dispatchMouseEvent', {type: 'mouseMoved', x: 0, y: 0}, session);
    for (const value of ['light', 'dark']) {
      await protocol.send('Emulation.setEmulatedMedia', {features: [{name: 'prefers-color-scheme', value}]}, session);
      const path = '/assets/branding/' + brandImages[value === 'dark' ? 'darkLogo' : 'lightLogo'] + '.png';
      assert.ok(await evaluate("Boolean(document.querySelector('img.brand-mark'))"));
      await until(() => evaluate(`document.querySelector('img.brand-mark').currentSrc === new URL(${JSON.stringify(path)},location.origin).href`), value + ' logo source');
      await until(() => evaluate("document.querySelector('img.brand-mark').complete"), value + ' image completion');
      const logo = await evaluate(`(() => {
        const image = document.querySelector('img.brand-mark');
        const box = image.getBoundingClientRect();
        return [image.naturalWidth, image.naturalHeight, getComputedStyle(image).objectFit,
          box.width > 0 && box.width === box.height];
      })()`);
      assert.deepEqual(logo, value === 'light' ? [16, 8, 'contain', true] : [8, 16, 'contain', true],
        value + ' rectangular logo');
      const identity = await evaluate(`({
        visible: document.querySelector('.brand-name')?.checkVisibility(),
        text: document.querySelector('.brand-name')?.textContent.trim().length,
        icon: document.querySelector('link[rel="icon"]')?.getAttribute('href')
      })`);
      assert.ok(identity.visible && identity.text);
      assert.equal(identity.icon, '/assets/branding/' + brandImages.favicon + '.png');
      for (const [state, background, ink] of [
        [[], 'rgb(92, 166, 182)', white],
        [['focus', 'focus-visible'], 'rgb(92, 166, 182)', white],
        [['hover'], white, 'rgb(0, 0, 0)'],
      ]) {
        await protocol.send('CSS.forcePseudoState', {nodeId, forcedPseudoClasses: state}, session);
        const painted = await evaluate(`(() => {
          const style = getComputedStyle(document.querySelector(${JSON.stringify(selector)}));
          return [style.backgroundColor, style.color];
        })()`);
        assert.deepEqual(painted, [background, ink], [locale, value, selector, state].join(' '));
      }
    }
  } finally {
    await protocol.send('CSS.forcePseudoState', {nodeId, forcedPseudoClasses: []}, session);
    await protocol.send('Emulation.setEmulatedMedia', {features: []}, session);
  }
  inspectedPrimary.add(selector);
}

async function click([selector, label]) {
  if ([controls.allow[0], controls.accept[0], 'button[value="confirm"]'].includes(selector)) {
    await checkReviewedPrimary(selector);
  }
  await until(() => evaluate(`(() => {
    const control = document.querySelector(${JSON.stringify(selector)});
    if (!control?.checkVisibility() || control.disabled || control.textContent !== ${JSON.stringify(label)}) return false;
    control.click();
    return true;
  })()`), 'button ' + label);
}
// Inspect the same three screens on the named mobile and default desktop journeys.
async function pressEnter() {
  const key = {key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13};
  await protocol.send('Input.dispatchKeyEvent', {...key, type: 'keyDown', text: '\r'}, session);
  await protocol.send('Input.dispatchKeyEvent', {...key, type: 'keyUp'}, session);
}
async function expectNextTab([selector, label]) {
  const key = {key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9};
  await protocol.send('Input.dispatchKeyEvent', {...key, type: 'keyDown'}, session);
  await protocol.send('Input.dispatchKeyEvent', {...key, type: 'keyUp'}, session);
  assert.equal(await evaluate(`document.activeElement === document.querySelector(${JSON.stringify(selector)})
    && document.activeElement.textContent === ${JSON.stringify(label)}`), true, 'Tab reaches ' + label);
}
async function returnManually([selector, label]) {
  await until(() => evaluate(`(() => {
    const button = document.querySelector(${JSON.stringify(selector)});
    if (!button || button.disabled || button.textContent !== ${JSON.stringify(label)}) return false;
    button.focus();
    return document.activeElement === button;
  })()`), 'focus consent decision');
  const heading = localized('Returning to the application', 'アプリケーションに戻っています');
  const link = localized('Return to the application', 'アプリケーションに戻る');
  let linkNode;
  await protocol.send('Emulation.setScriptExecutionDisabled', {value: true}, session);
  try {
    await pressEnter();
    await until(async () => {
      const {nodes} = await protocol.send('Accessibility.getFullAXTree', {}, session);
      linkNode = nodes.find(node => node.role?.value === 'link' && node.name?.value === link)?.backendDOMNodeId;
      return linkNode && nodes.some(node => node.role?.value === 'heading' && node.name?.value === heading);
    }, 'accessible return link with JavaScript disabled');
    await protocol.send('DOM.focus', {backendNodeId: linkNode}, session);
  } finally {
    // The destination is the hosted invitation application and needs JavaScript.
    await protocol.send('Emulation.setScriptExecutionDisabled', {value: false}, session);
  }
  await pressEnter();
}
async function checkLayout(heading) {
  await evaluate('document.fonts.ready.then(() => true)');
  const layout = await evaluate(`({
    language: document.documentElement.lang,
    viewport: innerWidth,
    content: document.documentElement.scrollWidth,
    heading: document.querySelector(${JSON.stringify(heading)}).getBoundingClientRect().width,
  })`);
  assert.equal(layout.language, locale);
  assert.equal(layout.viewport, viewportWidth);
  assert.ok(layout.heading > 0 && layout.content <= layout.viewport, 'visible heading and no horizontal scroll');
}
async function renderedFonts(selector) {
  const {root} = await protocol.send('DOM.getDocument', {}, session);
  const {nodeId} = await protocol.send('DOM.querySelector', {nodeId: root.nodeId, selector}, session);
  const {fonts} = await protocol.send('CSS.getPlatformFontsForNode', {nodeId}, session);
  assert.ok(fonts.length && fonts.every(font => font.glyphCount > 0 && !font.isCustomFont),
    'credential screens render with installed fonts');
  return fonts.map(font => font.familyName);
}
async function measureCredentialSpacing() {
  return evaluate(`(() => {
    const form = document.querySelector('input[name="password"]').form;
    const fields = [...form.querySelectorAll('input:not([type="hidden"])')];
    const last = fields.at(-1);
    const previous = fields.at(-2);
    const rect = element => element.getBoundingClientRect();
    return {
      viewport: innerWidth,
      rem: parseFloat(getComputedStyle(document.documentElement).fontSize),
      fieldGap: rect(last.labels[0]).top - rect(previous).bottom,
      submitGap: rect(form.querySelector('button[type="submit"]')).top - rect(last).bottom,
    };
  })()`);
}
async function checkCredentialLayout(screen) {
  if (credentialLayout[screen]) return;
  await evaluate('document.fonts.ready.then(() => true)');
  const layout = {widths: []};
  for (const width of [viewportWidth === 390 ? 1024 : 390, viewportWidth]) {
    await setViewport(session, width);
    const spacing = await measureCredentialSpacing();
    assert.equal(spacing.viewport, width);
    assert.ok(spacing.fieldGap >= spacing.rem && spacing.submitGap >= spacing.fieldGap,
      screen + ' field and submit gaps: ' + JSON.stringify(spacing));
    layout.widths.push(spacing);
  }
  if (screen === 'signIn') {
    const label = 'label[for="identifier"]';
    assert.equal(await evaluate("document.querySelector('#identifier').labels[0].textContent"),
      localized('Email address or account ID', 'メールアドレスまたはアカウントID'));
    await protocol.send('DOM.enable', {}, session);
    await protocol.send('CSS.enable', {}, session);
    const selectors = [label];
    if (locale === 'ja') selectors.push('footer.attribution span');
    layout.fonts = {};
    for (const selector of selectors) {
      layout.fonts[selector] = await renderedFonts(selector);
      const proportional = await evaluate(`(() => {
        const style = getComputedStyle(document.querySelector(${JSON.stringify(selector)}));
        const ctx = document.createElement('canvas').getContext('2d');
        ctx.font = style.fontWeight + ' ' + style.fontSize + ' ' + style.fontFamily;
        return ctx.measureText('WWWW').width > ctx.measureText('iiii').width;
      })()`);
      assert.ok(proportional, 'proportional Latin glyphs in ' + selector + ': ' + layout.fonts[selector]);
    }
  }
  credentialLayout[screen] = layout;
}
async function inputValue(name, value) {
  const selector = JSON.stringify('[name=' + name + ']');
  await until(() => evaluate('!!document.querySelector(' + selector + ')'), 'field ' + name);
  await evaluate('document.querySelector(' + selector + ').value=' + JSON.stringify(value));
}
async function checkNoReturn() {
  await waitText(accepted);
  await until(() => evaluate('!document.querySelector(' + JSON.stringify(controls.back[0]) + ')'), 'completion without a return link');
  assert.equal(await evaluate('location.origin + location.pathname'), issuer + '/organization-invitations/hosted');
  // Use the actual browser session and CSRF-protected endpoint to send one
  // extra JSON field a caller might try. No credential leaves this origin.
  const result = await evaluate(`(async () => {
    const flow = new URL(location.href).searchParams.get('flow');
    const path = location.pathname + '/actions';
    const post = (csrf, body) => fetch(path, {method: 'POST', headers: {'content-type': 'application/json', 'x-csrf-token': csrf}, body: JSON.stringify({flow,...body})});
    const landing = await fetch(location.href, {cache:'no-store', redirect:'error'});
    const page = new DOMParser().parseFromString(await landing.text(), 'text/html');
    const resumed = await post(page.querySelector('script[data-csrf]').dataset.csrf, {action:'resume'});
    if (!resumed.ok) return {status:resumed.status};
    const view = await resumed.json();
    const forged = await post(view.csrfToken, {action:'return', returnUrl:'https://client.example.test/unregistered'});
    const ordinary = await post(view.csrfToken, {action:'return'});
    const completion = await ordinary.json();
    return {status:forged.status, ordinary:ordinary.status, step:completion.step, allowed:completion.canReturn, redirect: 'navigateTo' in completion};
  })()`);
  assert.deepEqual(result, {status:400, ordinary:200, step:'complete', allowed:false, redirect:false});
}
async function waitForMail(subject, count, folder = delegated ? 'member' : '') {
  const end = performance.now() + 18000;
  for (;;) {
    await protocol.send('Page.navigate', { url: 'https://mailbox.example.org/' + folder }, session);
    await until(() => evaluate("document.title==='Test mailbox'"), 'mailbox navigation');
    const delivered = await evaluate("Array.from(document.querySelectorAll('a')).filter(a => a.textContent===" +
      JSON.stringify(subject) + ").length");
    if (delivered === count) return;
    assert(performance.now() < end, 'mail delivery: ' + subject);
    await delay(300);
  }
}
async function openMail(subject, count = 1, folder = delegated ? 'member' : '') {
  await waitForMail(subject, count, folder);
  await evaluate("Array.from(document.querySelectorAll('a')).filter(a => a.textContent===" + JSON.stringify(subject) + ").at(-1).click()");
  await until(() => evaluate('location.origin===' + JSON.stringify(issuer) + ' && !location.hash'), 'sanitized mail landing');
}
async function checkExpiredMail(subject, folder, guidance) {
  const original = session;
  const {browserContextId} = await protocol.send('Target.createBrowserContext');
  try {
    session = await tab(browserContextId);
    await openMail(subject, 1, folder);
    await waitText(localized('This email link has expired', 'このメールのリンクは有効期限が切れています'));
    await waitText(guidance);
    const actionsUrl = issuer + '/organization-invitations/hosted/actions';
    assert.equal(await evaluate('performance.getEntriesByName(' + JSON.stringify(actionsUrl) + ').length'), 0);
    assert.equal(await evaluate('document.documentElement.lang'), locale);
  } finally {
    session = original;
    await protocol.send('Target.disposeBrowserContext', {browserContextId});
  }
}
async function openPendingInvitation() {
  const main = session;
  session = await tab();
  await openMail('Organization invitation', 1, 'pending');
  await waitText(entryHeading);
  const pending = {tab: session, url: await evaluate('location.href')};
  assert.ok(new URL(pending.url).searchParams.has('flow'), 'pending invitation has a handle');
  session = main;
  return pending;
}
async function verifyInvitationAdmission(pending) {
  const main = session;
  async function openOnNewDevice(folder, expectedStatus) {
    const {browserContextId} = await protocol.send('Target.createBrowserContext');
    try {
      session = await tab(browserContextId);
      const target = session;
      let status;
      const onResponse = ({data}) => {
        const event = JSON.parse(data);
        if (event.sessionId === target && event.method === 'Network.responseReceived' &&
            event.params.response.url === issuer + '/organization-invitations/hosted/actions') {
          status = event.params.response.status;
        }
      };
      await protocol.send('Network.enable', {}, target);
      protocol.socket.addEventListener('message', onResponse);
      try {
        await openMail('Organization invitation', 1, folder);
        await until(() => status !== undefined, 'invitation import response');
        assert.equal(status, expectedStatus);
        if (expectedStatus === 200) await waitText(entryHeading);
      } finally {
        protocol.socket.removeEventListener('message', onResponse);
      }
    } finally {
      session = main;
      await protocol.send('Target.disposeBrowserContext', {browserContextId});
    }
  }
  // The pending invitation already has one admitted device.
  for (let device = 1; device < 16; device++) await openOnNewDevice('pending', 200);
  await openOnNewDevice('pending', 503);
  await openOnNewDevice('member', 200);
  await resumePendingInvitation(pending);
}
async function resumePendingInvitation(pending) {
  const main = session;
  session = pending.tab;
  await protocol.send('Page.navigate', {url: 'about:blank'}, session);
  await until(() => evaluate("location.href==='about:blank'"), 'clear previous page');
  await protocol.send('Page.navigate', {url: pending.url}, session);
  await waitText(entryHeading);
  assert.ok(await evaluate('location.href') === pending.url, 'same anonymous flow resumed');
  session = main;
}
async function forgetPromotedSession(pending) {
  const names = JSON.parse(await readFile(join(directory, 'member-cookie-names.json'), 'utf8'));
  assert.ok(names.length > 0);
  for (const name of names) {
    await protocol.send('Network.deleteCookies', {name, url: issuer}, session);
  }
  const promoted = await evaluate('location.href');
  await protocol.send('Page.navigate', {url: 'about:blank'}, session);
  await until(() => evaluate("location.href==='about:blank'"), 'clear completed invitation');
  await protocol.send('Page.navigate', {url: promoted}, session);
  await waitText(localized('Unable to confirm this step', 'この手順の結果を確認できませんでした'));
  await resumePendingInvitation(pending);
}
async function concurrentResume(expected) {
  const tabs = await Promise.all([tab(), tab(undefined, locale === 'ja' ? 'en' : 'ja')]);
  const mailbox = 'https://mailbox.example.org/' + (delegated ? 'member' : '');
  const invitation = "Array.from(document.querySelectorAll('a')).find(a => a.textContent==='Organization invitation')";
  await Promise.all(tabs.map(async target => {
    await protocol.send('Page.navigate', {url: mailbox}, target);
    await until(() => evaluate('!!' + invitation, target), 'original invitation in second tab');
  }));
  await Promise.all(tabs.map(target => evaluate(invitation + '.click()', target)));
  const views = await Promise.all(tabs.map(async target => {
    await until(() => evaluate("location.origin===" + JSON.stringify(issuer) + " && !location.hash && document.querySelector('#view')?.innerText.includes(" + JSON.stringify(expected) + ")", target), 'concurrent resume of ' + expected);
    assert.equal(await evaluate('document.documentElement.lang', target), locale);
    return evaluate("({handle:new URL(location.href).searchParams.get('flow'),text:document.getElementById('view').innerText})", target);
  }));
  assert(views[0].handle && views[0].handle === views[1].handle && views[0].text === views[1].text,
    'both mail opens resumed one hosted flow with identical pending details');
  await Promise.all(tabs.map(async target => {
    const { targetInfo } = await protocol.send('Target.getTargetInfo', {}, target);
    await protocol.send('Target.closeTarget', {targetId: targetInfo.targetId});
  }));
}
async function applicationCheck(path, text) {
  const invitation = session;
  session = await tab();
  await protocol.send('Page.navigate', { url: 'https://client.example.test/sso/' + path }, session);
  await waitText(text);
  session = invitation;
}
async function submitLogin(identifier, value) {
  await inputValue('identifier', identifier);
  await checkLayout('main h1');
  await checkCredentialLayout('signIn');
  await checkReviewedPrimary('form:has(input[name="identifier"]) button[type="submit"]');
  await inputValue('password', value);
  await evaluate("document.querySelector('[name=identifier]').form.dataset.submitted='1'; document.querySelector('[name=identifier]').form.requestSubmit()");
}
async function checkFailedLogin(identifier) {
  await submitLogin(identifier, 'incorrect-password');
  await until(() => evaluate("Boolean(document.querySelector('[role=alert]'))"), 'sign-in retry form');
  assert.equal(await evaluate('document.documentElement.lang'), locale);
  assert.equal(await evaluate("getComputedStyle(document.querySelector('[role=alert]')).borderTopStyle"), 'solid');
  assert.equal(await evaluate("document.querySelector('[role=alert]').textContent"),
    localized('Sign-in failed.', 'サインインできませんでした。'));
}
async function checkInvitationConsent(accountLabel) {
  const page = await evaluate(`(() => {
    const visible = selector => Array.from(document.querySelectorAll(selector)).filter(el => el.checkVisibility());
    return {
      lang: document.documentElement.lang,
      heading: document.querySelector('main h1').innerText,
      fields: Object.fromEntries(visible('main dt').map(dt => [dt.innerText, dt.nextElementSibling.innerText])),
      permissions: visible('main .permissions li').map(item => [item.querySelector('code').innerText, item.innerText]),
      permissionsBeforeDecision: Boolean(document.querySelector('main .permissions').compareDocumentPosition(
        document.querySelector('form button[name=decision]')) & Node.DOCUMENT_POSITION_FOLLOWING),
      notice: document.querySelector('main section p').innerText,
      actions: visible('form button[name=decision]').map(button => [button.value, button.innerText]),
    };
  })()`);
  assert.equal(page.lang, locale);
  assert.equal(page.heading, localized('Allow application access', 'アプリに次の操作を許可しますか？'));
  assert.equal(page.fields[localized('Application (client ID)', 'アプリ（クライアントID）')], hostedClientId);
  assert.equal(page.fields[localized('Signed-in account', 'サインイン中のアカウント')], accountLabel);
  assert.equal(page.fields[localized('Resource', 'リソース')], issuer + '/userinfo');
  assert.ok(Object.hasOwn(page.fields, localized('Requested permissions', '要求された権限')));
  assert.ok(page.permissionsBeforeDecision);
  const permissions = Object.fromEntries(page.permissions);
  assert.deepEqual(page.permissions.map(([key]) => key).sort(), ['offline_access', 'openid', 'read']);
  assert.equal(permissions.openid, 'openid ' + localized(
    'Identify the account you use to sign in to this application.', 'このアプリへのサインインに使うアカウントを識別します。'));
  assert.equal(permissions.read, 'read');
  assert.equal(permissions.offline_access, 'offline_access');
  const endpoint = issuer + '/organization-invitations';
  assert.ok(page.notice.includes(localized(
    'Allow this client to verify your invitation at ' + endpoint + ' with permission organization.invitation.accept',
    'このアプリに、' + endpoint + ' で招待を確認する権限 organization.invitation.accept を')));
  assert.match(page.notice, locale === 'ja' ? /最長 [0-9]+ 秒間/ : /for up to [0-9]+ seconds/);
  assert.ok(page.notice.endsWith(localized(
    'It never uses it to renew access. You will review the organization and roles before choosing whether to join.',
    'アクセスの延長には使いません。参加を決める前に、組織と役割を確認できます。')));
  assert.deepEqual(page.actions, [['approve', controls.allow[1]], ['deny', controls.deny[1]]]);
}
async function loginAs(identifier, value, accountLabel = identifier) {
  const limited = localized('Too many sign-in attempts. Please wait and try again.', 'サインインの試行回数が上限に達しました。時間をおいてもう一度お試しください。');
  const consent = localized('Invitation access', '招待へのアクセス');
  for (let attempt = 0; attempt < 2; attempt++) {
    await submitLogin(identifier, value);
    await until(() => evaluate("!document.querySelector('form[data-submitted]') && (document.body?.innerText.includes(" + JSON.stringify(consent) + ") || document.body?.innerText.includes(" + JSON.stringify(limited) + "))"), 'issuer sign-in response');
    if (await evaluate("document.body.innerText.includes(" + JSON.stringify(consent) + ")")) break;
    assert.equal(attempt, 0, 'issuer still rate-limited after its full window');
    assert.ok(!issuerClock, 'controlled sign-ins fit in the fresh rate-limit window');
    await delay((loginWindowSeconds + 1) * 1000);
  }
  await checkInvitationConsent(accountLabel);
  await checkLayout('main h1');
}
async function startSignInWithPendingIdentityChecks(identifier) {
  const original = session;
  const stale = [];
  for (const control of [controls.register, controls.recover]) {
    session = await tab();
    await openMail('Organization invitation');
    await enterAccountPath(control === controls.register);
    if (control === controls.recover) await click(controls.recoveryChoice);
    if (control === controls.recover) {
      await click(controls.alternateChoice);
      await inputValue('loginIdentifier', identifier);
    }
    await waitText(control[1]);
    stale.push({target: session, control});
  }
  session = original;
  await enterAccountPath(false);
  await click(controls.login);
  await until(() => evaluate("Boolean(document.querySelector('[name=identifier]'))"), 'issuer login started');
  // These are the original, valid forms in two already-open tabs. Neither
  // action may allocate mail once the issuer authorization has begun.
  for (const {target, control} of stale) {
    session = target;
    let status;
    const observe = ({data}) => {
      const event = JSON.parse(data);
      if (event.sessionId === target && event.method === 'Network.responseReceived' &&
          event.params.response.url === issuer + '/organization-invitations/hosted/actions') status = event.params.response.status;
    };
    await protocol.send('Network.enable', {}, target);
    protocol.socket.addEventListener('message', observe);
    try {
      await click(control);
      await waitText(localized('Unable to confirm this step', 'この手順の結果を確認できませんでした'));
      await until(() => status !== undefined, 'stale identity action response');
      assert.equal(status, 403, control[1]);
    } finally {
      protocol.socket.removeEventListener('message', observe);
    }
  }
  const verifyPending = async () => {
    await waitText(localized('Continue sign-in', 'サインインを続ける'));
    assert.deepEqual(await evaluate("Array.from(document.querySelectorAll('button'), b => b.textContent)"), [controls.continueLogin[1], controls.cancel[1]]);
  };
  await openMail('Organization invitation');
  await verifyPending();
  session = original;
  await evaluate('history.back()');
  await verifyPending();
  await click(controls.continueLogin);
  for (const {target} of stale) {
    const {targetInfo} = await protocol.send('Target.getTargetInfo', {}, target);
    await protocol.send('Target.closeTarget', {targetId: targetInfo.targetId});
  }
}
async function restartFromInvitation(identifier, secret) {
  await openMail('Organization invitation');
  await waitText(entryHeading);
  await enterAccountPath(false);
  await click(controls.login);
  await loginAs(identifier, secret);
  await click(controls.allow);
  await waitText(localized('Continue as this account', 'このアカウントで手続きを続ける'));
  await click(controls.budget);
}
async function reviewDetails(count, identifier, role, name = 'Example school', folder) {
  await openMail('Confirm your invitation', count, folder);
  await waitText(localized('Review the invitation', '招待を確認'));
  await click(controls.preview);
  for (const text of [localized('Confirm organization membership', '組織への参加を確認'), name, role, identifier]) await waitText(text);
  assert.equal(await evaluate('document.querySelector("#view details").open'), false);
  assert.equal(await evaluate('document.body.innerText.includes(' + JSON.stringify(organization) + ')'), false);
  await evaluate('document.querySelector("#view details > summary").click()');
  await waitText(organization);
  await evaluate('document.querySelector("#view details > summary").click()');
  await checkLayout('#view h2');
}
async function savePassword(value, heading, browserContextId) {
  const original = session;
  await inputValue('password', value);
  await checkCredentialLayout('passwordSetup');
  await inputValue('passwordConfirmation', value);
  const boundUrl = await evaluate('location.href');
  // Keep the actual save form from the same bound flow in a second tab.
  session = await tab(browserContextId);
  const retry = session;
  await protocol.send('Page.navigate', {url: boundUrl}, retry);
  await inputValue('password', value);
  await inputValue('passwordConfirmation', value);
  session = original;
  const actionsUrl = issuer + '/organization-invitations/hosted/actions';
  await protocol.send('Fetch.enable', {patterns: [{urlPattern: actionsUrl, requestStage: 'Response'}]}, original);
  let interrupted = false;
  const loseResponse = ({data}) => {
    const event = JSON.parse(data);
    if (event.method !== 'Fetch.requestPaused' || event.sessionId !== original) return;
    const {requestId, responseStatusCode} = event.params;
    if (responseStatusCode !== 200) {
      fatal = new Error('Unexpected status from the password save');
    }
    protocol.send('Fetch.failRequest', {requestId, errorReason: 'ConnectionReset'}, original)
      .then(() => { interrupted = true; }, error => { fatal = error; });
  };
  protocol.socket.addEventListener('message', loseResponse);
  try {
    await click(controls.save);
    await until(() => interrupted, 'lost successful save response');
    await waitText(localized('Unable to confirm this step', 'この手順の結果を確認できませんでした'));
  } finally {
    protocol.socket.removeEventListener('message', loseResponse);
    await protocol.send('Fetch.disable', {}, original);
  }
  session = retry;
  await click(controls.save);
  await waitText(heading);
  session = original;
  await click(controls.checkStep);
  await waitText(heading);
  assert.equal(await evaluate('location.href'), boundUrl);
  assert.deepEqual(await evaluate("Array.from(document.querySelectorAll('button'), b => b.textContent)"),
    [controls.resumeSaved[1], controls.leaveSaved[1]]);
}
async function setBrowserLanguage(target, browserLanguage) {
  const { userAgent } = await protocol.send('Browser.getVersion');
  await protocol.send('Emulation.setUserAgentOverride', { userAgent, acceptLanguage: browserLanguage }, target);
}
async function setViewport(target, width) {
  await protocol.send('Emulation.setDeviceMetricsOverride', {
    width, height: width === 390 ? 844 : 768, deviceScaleFactor: 1, mobile: width === 390,
  }, target);
}
async function tab(browserContextId, browserLanguage = locale) {
  const { targetId } = await protocol.send('Target.createTarget', {url: 'about:blank', browserContextId});
  const connected = await protocol.send('Target.attachToTarget', { targetId, flatten: true });
  await protocol.send('Page.enable', {}, connected.sessionId);
  await setBrowserLanguage(connected.sessionId, browserLanguage);
  await setViewport(connected.sessionId, viewportWidth);
  return connected.sessionId;
}
async function setIssuerClock(second) {
  const time = second === null ? '+0' : new Date(second * 1000).toISOString().slice(0, 19).replace('T', ' ');
  await writeFile(issuerClock + '.next', time + '\n');
  await rename(issuerClock + '.next', issuerClock);
}
async function signInAtCutoff(identifier) {
  const callback = issuer + '/organization-invitations/hosted/callback';
  let redirects = 0;
  const observe = ({data}) => {
    const event = JSON.parse(data);
    if (event.sessionId !== session || event.method !== 'Network.requestWillBeSent') return;
    const response = event.params.redirectResponse;
    if (response?.url.split('?')[0] === callback && response.status === 303) redirects++;
  };
  await protocol.send('Network.enable', {}, session);
  protocol.socket.addEventListener('message', observe);
  try {
    await click(controls.resumeSaved);
    await loginAs(identifier, password);
    await click(controls.allow);
    await waitText(savedRecovery);
    await waitText(localized('sign in again with that account', '同じアカウントでもう一度サインインしてください'));
    assert.equal(redirects, 1, 'hosted recovery requires authentication after its own completion second');
    assert.deepEqual(await evaluate("Array.from(document.querySelectorAll('button'), b => b.textContent)"),
      [controls.resumeSaved[1], controls.leaveSaved[1]]);
  } finally {
    protocol.socket.removeEventListener('message', observe);
    await protocol.send('Network.disable', {}, session);
  }
}
// Wait for the top-level application document before reading its DOM across origins.
async function openApplicationPage(expected, navigate) {
  let frameId;
  let loaded = false;
  const observe = ({data}) => {
    const event = JSON.parse(data);
    if (event.sessionId !== session) return;
    if (event.method === 'Page.frameNavigated' && !event.params.frame.parentId) {
      const frame = event.params.frame;
      const url = new URL(frame.url || 'about:blank');
      frameId = url.origin === expected.origin && url.pathname === expected.pathname ? frame.id : undefined;
      loaded = false;
    } else if (event.method === 'Page.frameStoppedLoading' && frameId && event.params.frameId === frameId) {
      loaded = true;
    }
  };
  protocol.socket.addEventListener('message', observe);
  try {
    await navigate();
    await until(() => loaded, 'application document to finish loading');
  } finally {
    protocol.socket.removeEventListener('message', observe);
  }
}
async function checkSignOutLanguage() {
  const other = locale === 'ja' ? 'en' : 'ja';
  const heading = localized('Sign out of this browser?', 'このブラウザーからサインアウトしますか？');
  const guidance = localized('Other connected applications may ask you to sign in again. Choose “Cancel” to stay signed in.',
    'ほかの連携アプリでも、次に使うときにサインインを求められることがあります。サインアウトしない場合は「キャンセル」を選んでください。');
  const signedOutNotice = localized('There is no active sign-in in this browser.', 'このブラウザーではサインインしていません。');
  const confirm = ['button[value="confirm"]', localized('Confirm sign-out', 'サインアウトする')];
  const cancel = ['button[value="cancel"]', localized('Cancel', 'キャンセル')];
  const destination = localized('Application you will return to (client ID)', 'サインアウト後に戻るアプリ（クライアントID）');
  for (const target of [null, returnUrl, returnUrl + '/unregistered']) {
    const url = new URL('/logout', issuer);
    url.searchParams.set('client_id', returnClientId);
    url.searchParams.set('ui_locales', locale);
    if (target) url.searchParams.set('post_logout_redirect_uri', target);
    await protocol.send('Page.navigate', {url: url.href}, session);
    if (target && target !== returnUrl) {
      await waitText('invalid_request');
      assert.equal(await evaluate('location.origin'), new URL(issuer).origin);
      assert.equal(await evaluate('!!document.querySelector("button[value=confirm]")'), false);
      continue;
    }
    await waitText(heading);
    await waitText(guidance);
    const visible = await evaluate('document.body.innerText');
    assert.equal(visible.includes(localized('check or switch accounts', 'アカウントを確認したい場合や切り替えたい場合')), false);
    assert.equal(visible.includes(destination), target === returnUrl);
    assert.equal(visible.includes(returnClientId), target === returnUrl);
    await click(cancel);
    await waitText(localized('Sign-out cancelled', 'サインアウトをキャンセルしました'));
    await waitText(localized('You are still signed in to this browser.', 'このブラウザーではサインインしたままです。'));
  }
  const appSignOut = new URL('/sign-out/' + locale, returnUrl);
  const state = 'signed out / + done';
  await openApplicationPage(appSignOut, () => protocol.send('Page.navigate', {url: appSignOut.href}, session));
  await waitText('Sign out of the application');
  await click(['form button', 'Sign out of the application']);
  await waitText(heading);
  await waitText(guidance);
  await openApplicationPage(new URL(returnUrl), () => click(confirm));
  await waitText('Back at the application after sign-out');
  const landed = new URL(await evaluate('location.href'));
  assert.equal(landed.origin + landed.pathname, returnUrl);
  assert.deepEqual([...landed.searchParams], [['state', state]]);

  for (const decision of ['cancel', 'confirm']) {
    // First choose the language in the request, then exercise the browser-only fallback.
    const explicit = decision === 'cancel';
    await setBrowserLanguage(session, explicit ? other : locale);
    const url = new URL('/logout', issuer);
    if (explicit) url.searchParams.set('ui_locales', locale === 'ja' ? 'ja-JP' : 'en-US');
    await protocol.send('Page.navigate', {url: url.href}, session);
    await waitText(heading);
    assert.equal(await evaluate('document.documentElement.lang'), locale);
    await waitText(signedOutNotice);
    assert.equal((await evaluate('document.body.innerText')).includes(guidance), false);
    await setBrowserLanguage(session, other);
    await protocol.send('Page.reload', {}, session);
    await waitText(heading);
    await click(explicit ? cancel : confirm);
    await waitText(explicit ? localized('Sign-out cancelled', 'サインアウトをキャンセルしました')
      : localized('Signed out', 'このブラウザーからサインアウトしました'));
    await waitText(explicit ? signedOutNotice
      : localized('You are signed out of this browser.', 'この画面は閉じてかまいません。'));
    assert.equal(await evaluate('document.documentElement.lang'), locale);
  }
}
async function registerAndJoin() {
  const identifier = 'registration@example.test';
  const {browserContextId} = await protocol.send('Target.createBrowserContext');
  try {
    session = await tab(browserContextId);
    await openMail('Organization invitation', 1, 'registration');
    await waitText(entryHeading);
    await checkPrivateEntry();
    assert.equal(await evaluate('document.documentElement.lang'), locale);
    await expectNextTab(controls.join);
    await expectNextTab(controls.notNow);
    await click(controls.join);
    await expectNextTab(controls.registrationChoice);
    await expectNextTab(controls.existing);
    await expectNextTab(controls.notNow);
    await click(controls.registrationChoice);
    await click(controls.register);
    await waitText(localized('Check your email', 'メールを確認'));
    await openMail('Complete account registration', 1, 'registration');
    await inputValue('password', password);
    await inputValue('passwordConfirmation', password);
    await click(controls.save);
    await waitText(savedRegistration);
    assert.deepEqual(await evaluate("Array.from(document.querySelectorAll('button'), b => b.textContent)"),
      [controls.resumeSaved[1], controls.leaveSaved[1]]);
    const {cookies} = await protocol.send('Network.getCookies', {urls: [issuer + '/auth/authorize']}, session);
    assert.equal(cookies.some(cookie => cookie.name === 'aegaeon_auth_session'), false);
    const savedBy = Math.floor(Date.now() / 1000);
    await until(() => Math.floor(Date.now() / 1000) > savedBy, 'sign-in after registration');
    await click(controls.resumeSaved);
    await loginAs(identifier, password);
    await click(controls.allow);
    await waitText(signedInHeading);
    await click(controls.budget);
    await waitText(budget(5));
    await click(controls.send);
    await waitText(budget(4));
    await reviewDetails(1, identifier, 'Administrator', 'Registration school', 'registration');
    await click(controls.accept);
    await waitText(accepted);
    await click(controls.back);
    await waitText('Organization application');
    assert.equal(await evaluate('location.href'), returnUrl);
  } finally {
    await protocol.send('Target.disposeBrowserContext', {browserContextId});
  }
}
async function recoverAndJoinSecondOrganization() {
  const identifier = 'invitee@example.test';
  const {browserContextId} = await protocol.send('Target.createBrowserContext');
  session = await tab(browserContextId);
  await openMail('Organization invitation', 2);
  await waitText(entryHeading);
  await checkPrivateEntry();
  await enterAccountPath(false);
  await expectNextTab(controls.login);
  await expectNextTab(controls.recoveryChoice);
  await pressEnter();
  await click(controls.alternateChoice);
  assert.ok(recoveryIdentifier && recoveryIdentifier !== identifier);
  await inputValue('loginIdentifier', recoveryIdentifier);
  await click(controls.recover);
  await waitText(localized('Check your email', 'メールを確認'));
  await openMail('Recover your account', 3);
  const cutoff = Math.floor(Date.now() / 1000);
  if (issuerClock) await setIssuerClock(cutoff);
  await savePassword(password, savedRecovery, browserContextId);
  // The mail flow already selected a language. Change the browser preference
  // before authorization to exercise the saved ui_locales through sign-in and consent.
  await setBrowserLanguage(session, locale === 'ja' ? 'en' : 'ja');
  // The saved hosted recovery flow has its own strict authentication-time fence.
  // It does not require changing the account-wide reauthentication cutoff.
  if (issuerClock) {
    await signInAtCutoff(identifier);
    await setIssuerClock(cutoff + 1);
  }
  await click(controls.resumeSaved);
  await loginAs('person@example.test', previousPassword);
  await click(controls.allow);
  await waitText(savedRecovery);
  await click(controls.resumeSaved);
  await loginAs(identifier, password);
  await click(controls.allow);
  await waitText(signedInHeading);
  if (issuerClock) await setIssuerClock(null);
  await click(controls.budget);
  await waitText(budget(5));
  await click(controls.send);
  await waitText(budget(4));
  await reviewDetails(6, identifier, 'Administrator', 'Second school');
  await click(controls.accept);
  await waitText(accepted);
  await checkNoReturn();
  if (issuerClock) await writeFile(join(directory, 'hosted-cutoff.json'), JSON.stringify(cutoff));
  await checkExpiredMail('Organization invitation', 'expired', localized(
    'Ask the inviter for a new invitation.', '招待した方に新しい招待を依頼してください。'));
  await checkSignOutLanguage();
  assert.equal(inspectedPrimary.size, 4, 'painted sign-in, consent, join and sign-out actions');
  await protocol.send('Target.disposeBrowserContext', {browserContextId});
}
async function enterAccountPath(register) {
  await click(controls.join);
  if (register) await click(controls.registrationChoice);
  else if (await evaluate("!!document.querySelector('[data-route=signin]')")) await click(controls.existing);
}
async function checkPrivateEntry() {
  assert.equal(await evaluate('document.querySelector("#view").outerHTML.includes("@example.test")'), false);
  assert.equal(await evaluate('!!document.querySelector("[name=loginIdentifier]")'), false);
  assert.deepEqual(await evaluate("Array.from(document.querySelectorAll('#view button'), b => b.dataset.route || b.dataset.action)"), ['join', 'cancel']);
  assert.ok(await evaluate("document.querySelectorAll('#view dl dd').length >= 2"));
}
async function requestRecoveryToInvitationAddress() {
  await enterAccountPath(false);
  await click(controls.recoveryChoice);
  const target = session;
  const actions = issuer + '/organization-invitations/hosted/actions';
  let response;
  const observe = ({data}) => {
    const event = JSON.parse(data);
    if (event.sessionId === target && event.method === 'Network.responseReceived'
        && event.params.response.url === actions) response = event.params;
  };
  await protocol.send('Network.enable', {}, target);
  protocol.socket.addEventListener('message', observe);
  try {
    await click(controls.recoverBound);
    await waitText(localized('Check your email', 'メールを確認'));
    await until(() => response, 'recovery request received');
    assert.equal(response.response.status, 200);
    const {body} = await protocol.send('Network.getResponseBody', {requestId: response.requestId}, target);
    const state = JSON.parse(body);
    assert.deepEqual(Object.keys(state).sort(), ['csrfToken', 'flow', 'locale', 'step']);
    assert.equal(state.step, 'identityWaiting');
    assert.equal(state.locale, locale);
    return await evaluate('document.querySelector("#view").innerText');
  } finally {
    protocol.socket.removeEventListener('message', observe);
    await protocol.send('Network.disable', {}, target);
  }
}

async function acceptInvitation() {
  await openMail('Organization invitation');
  await waitText(entryHeading);
  assert.equal(await evaluate('document.documentElement.lang'), locale);
  assert.equal(await evaluate("document.querySelector('.brand-name').textContent"),
    localized('Aegaeon', '利用者ポータル'));
  await checkPrivateEntry();
  const identifier = delegated ? 'person@example.test' : 'invitee@example.test';
  if (!delegated) {
    // The recipient has no account yet. Use a separate profile for this request
    // so the original browser can continue the ordinary registration journey.
    const registrationTab = session;
    const context = await protocol.send('Target.createBrowserContext');
    session = await tab(context.browserContextId);
    await openMail('Organization invitation');
    const beforeRegistration = await requestRecoveryToInvitationAddress();
    await waitForMail('Recover your account', 1);
    await protocol.send('Target.disposeBrowserContext', context);
    session = registrationTab;
    await enterAccountPath(true);
    await click(controls.register);
    await waitText(localized('Check your email', 'メールを確認'));
    await openMail('Complete account registration');
    await savePassword(password, savedRegistration);
    await click(controls.resumeSaved);
    await until(() => evaluate("Boolean(document.querySelector('[name=identifier]'))"), 'registration resumption reached the issuer');
    // Start a separate recovery journey explicitly. No second proof may be
    // requested from the completed registration.
    await openMail('Organization invitation');
    await waitText(savedRegistration);
    await click(controls.leaveSaved);
    await expectClosedInvitation();
    await openMail('Organization invitation');
    await waitText(localized('Restart this invitation', '招待を最初からやり直す'));
    await click(controls.restart);
    assert.equal(await requestRecoveryToInvitationAddress(), beforeRegistration);
    const bound = session;
    const other = await protocol.send('Target.createBrowserContext');
    session = await tab(other.browserContextId);
    await openMail('Recover your account', 2);
    await waitText(localized('Unable to open this invitation', '招待を開けませんでした'));
    assert.equal(await evaluate('location.search'), '');
    await protocol.send('Target.disposeBrowserContext', other);
    session = bound;
    await openMail('Recover your account', 2);
    await savePassword(password + '2', savedRecovery);
  }
  const anonymousHandle = await evaluate('location.href');
  const pending = delegated ? await openPendingInvitation() : null;
  if (pending) await verifyInvitationAdmission(pending);
  if (delegated) await startSignInWithPendingIdentityChecks(identifier);
  else {
    await click(controls.resumeSaved);
    await checkFailedLogin(identifier);
  }
  await loginAs(identifier, delegated ? password : password + '2');
  const disclosure = await evaluate(`(() => {
    const details = document.querySelector('section details');
    return {label: details.querySelector('summary').textContent, open: details.open,
            exposesSubject: document.body.innerText.includes(details.querySelector('dd').textContent)};
  })()`);
  assert.deepEqual(disclosure, {label: localized('Technical details', '技術情報'), open: false, exposesSubject: false});
  assert.equal(await evaluate("document.body.innerText.includes('Example school')"), false);
  if (delegated) {
    // Denial returns without a recipient exchange or mail allocation.
    await returnManually(controls.deny);
    await waitText(entryHeading);
    await enterAccountPath(false);
    await click(controls.login);
    // Start as the previous browser account, then explicitly switch before
    // requesting a challenge. An old BFF handle cannot resume that session.
    await loginAs('invitee@example.test', previousPassword);
    await click(controls.allow);
    await waitText(localized('Continue as this account', 'このアカウントで手続きを続ける'));
    await waitText(localized('This browser is signed in to another account.', 'このブラウザーでは別のアカウントを使用中です。'));
    await applicationCheck('start', 'Application observed administrator');
    const oldHandle = await evaluate('location.href');
    await click(controls.switchAccount);
    await loginAs(identifier, password);
    const newTab = session;
    session = await tab();
    await protocol.send('Page.navigate', {url: oldHandle}, session);
    await waitText(localized('Unable to confirm this step', 'この手順の結果を確認できませんでした'));
    session = newTab;
  }
  await returnManually(controls.allow);
  if (!delegated) {
    let step;
    await until(async () => {
      step = await evaluate("document.querySelector('#view h2')?.textContent");
      return step === signedInHeading || step === savedRecovery;
    }, 'fresh sign-in result');
    if (step === savedRecovery) {
      // The issuer accepts a fresh sign-in strictly after the password was saved.
      const observedSecond = Math.floor(Date.now() / 1000);
      await until(() => Math.floor(Date.now() / 1000) > observedSecond, 'next issuer clock second');
      await click(controls.resumeSaved);
      await loginAs(identifier, password + '2');
      await click(controls.allow);
    }
  }
  await until(() => evaluate(`document.querySelector('#view h2')?.textContent === ${JSON.stringify(signedInHeading)}`), 'verification step after sign-in');
  if (!delegated) {
    const authenticated = session;
    session = await tab();
    await protocol.send('Page.navigate', {url: anonymousHandle}, session);
    await waitText(localized('Unable to confirm this step', 'この手順の結果を確認できませんでした'));
    session = authenticated;
  }
  if (delegated) {
    assert.ok(await evaluate('location.href') !== anonymousHandle, 'callback rotated the flow handle');
    await resumePendingInvitation(pending);
    await applicationCheck('session', 'Original application session');
    await applicationCheck('start', 'Application observed member');
    await click(controls.cancel);
    await expectClosedInvitation();
    await openMail('Organization invitation');
    await waitText(localized('Restart this invitation', '招待を最初からやり直す'));
    await click(controls.restart);
    await enterAccountPath(false);
    await click(controls.login);
    await loginAs(identifier, password);
    await click(controls.allow);
    await waitText(localized('Continue as this account', 'このアカウントで手続きを続ける'));
  }
  await click(controls.budget);
  await waitText(budget(5));
  await click(controls.send);
  if (!delegated) {
    await waitText(localized('Check the pending send', '送信状況を確認'));
    await concurrentResume(localized('Check the pending send', '送信状況を確認'));
    await openMail('Organization invitation');
    await waitText(localized('Check the pending send', '送信状況を確認'));
    await click(controls.retrySend);
  }
  await waitText(budget(4));
  if (!delegated) {
    // Let the actual configured parent and first challenge expire. Asking
    // to review a replacement must not send it during reauthorization.
    await delay((parentLifetimeSeconds + 1) * 1000);
    await checkExpiredMail('Confirm your invitation', '', localized(
      'Reopen the original invitation email in the browser where you started.',
      '手続きを始めたブラウザーで、元の招待メールを開き直してください。'));
    await click(controls.replacement);
    if (await evaluate('document.body.innerText.includes(' + JSON.stringify(localized('The verification link has expired', '確認メールのリンクは期限切れです')) + ')')) {
      await click(controls.remaining);
    }
    await waitText(entryHeading);
    await enterAccountPath(false);
    await click(controls.login);
    await loginAs(identifier, password + '2');
    await click(controls.deny);
    await waitText(entryHeading);
    await enterAccountPath(false);
    await click(controls.login);
    await loginAs(identifier, password + '2');
    await click(controls.allow);
    await waitText(localized('Continue as this account', 'このアカウントで手続きを続ける'));
    await click(controls.budget);
    // Denying re-consent and signing in again sent no email or allocation.
    await waitText(budget(4));
    await click(controls.send);
    await waitText(budget(3));
  }
  let original = session;
  await concurrentResume(budget(delegated ? 4 : 3));
  session = await tab();
  await openMail('Organization invitation');
  await waitText(budget(delegated ? 4 : 3));
  // Following a child link from an independent browser cannot attach that
  // challenge. The only way forward there is to start from the original mail.
  const signedInTab = session;
  const { browserContextId } = await protocol.send('Target.createBrowserContext');
  session = await tab(browserContextId);
  let challengeEmails = delegated ? 1 : 2;
  await openMail('Confirm your invitation', challengeEmails);
  await waitText(localized('Unable to open this invitation', '招待を開けませんでした'));
  if (delegated) {
    await protocol.send('Target.disposeBrowserContext', {browserContextId});
    session = signedInTab;
  } else {
    await restartFromInvitation(identifier, password + '2');
    await waitText(budget(3));
    const requester = session;
    const mailboxTab = await tab(browserContextId);
    session = requester;
    // Each delivery on this device requires its own current status and Send.
    for (let remaining = 3; remaining > 0; remaining--) {
      if (remaining < 3) await click(controls.replacement);
      await waitText(localized('Send a verification email', '確認メールを送信'));
      await waitText(budget(remaining));
      await click(controls.send);
      await waitText(budget(remaining - 1));
      challengeEmails++;
      // The outbox can deliver equally ready messages in a different order.
      // Observe each arrival before superseding it with another request.
      session = mailboxTab;
      await waitForMail('Confirm your invitation', challengeEmails);
      session = requester;
    }
    original = session;
    const third = await protocol.send('Target.createBrowserContext');
    session = await tab(third.browserContextId);
    await restartFromInvitation(identifier, password + '2');
    await waitText(localized('You have used all five verification email requests', '確認メールの依頼が5回に達しました'));
    await waitText(localized('contact the inviter for a new invitation', '招待した方に新しい招待を依頼してください。'));
    assert.equal(await evaluate('!!document.querySelector(' + JSON.stringify(controls.send[0]) + ')'), false);
    await protocol.send('Target.disposeBrowserContext', {browserContextId: third.browserContextId});
    // The issuing device can still use its fifth live challenge from another tab.
    session = await tab(browserContextId);
    await openMail('Organization invitation');
    await waitText(budget(0));
  }
  await reviewDetails(challengeEmails, identifier, delegated ? 'Member' : 'Administrator');
  if (delegated) {
    const priorConfirmation = session;
    session = await tab();
    await openMail('Organization invitation');
    await waitText(localized('Confirm organization membership', '組織への参加を確認'));
    await click(controls.switchAccount);
    await loginAs('invitee@example.test', previousPassword);
    await click(controls.allow);
    await waitText(localized('Continue as this account', 'このアカウントで手続きを続ける'));
    const switched = session;
    session = priorConfirmation;
    await click(controls.accept);
    await waitText(localized('Unable to confirm this step', 'この手順の結果を確認できませんでした'));
    session = switched;
    await click(controls.switchAccount);
    // This member signed in by email earlier. Select the same account by its other accepted ID.
    assert.ok(memberSignInId && !memberSignInId.includes('@'));
    await loginAs(memberSignInId, password, identifier);
    assert.equal(await evaluate('document.body.innerText.includes(' + JSON.stringify(memberSignInId) + ')'), false);
    await evaluate('document.querySelector("section details > summary").click()');
    await waitText(memberSignInId);
    await click(controls.allow);
    await waitText(localized('Continue as this account', 'このアカウントで手続きを続ける'));
    await click(controls.budget);
    await waitText(budget(4));
    await click(controls.send);
    await waitText(budget(3));
    await reviewDetails(challengeEmails + 1, identifier, 'Member');
    await applicationCheck('before-accept', 'Existing application grant checked');
  }
  await click(controls.accept);
  if (!delegated) {
    await waitText(localized('Check acceptance', '参加できたか確認'));
    await click(controls.retryAccept);
  }
  await waitText(accepted);
  session = original;
  await openMail('Organization invitation');
  await waitText(accepted);
  if (!delegated) {
    await expectNextTab(controls.back);
    assert.equal(await evaluate("document.activeElement.classList.contains('secondary')"), false);
    await pressEnter();
    await waitText('Organization application');
    assert.equal(await evaluate('location.href'), returnUrl);
    // The operator changed the domain configuration after this first use.
    // The prior completion may still display its snapshotted return button.
    await openMail('Organization invitation');
    await waitText(accepted);
    await click(controls.back);
  }
  await checkNoReturn();
  if (pending) await forgetPromotedSession(pending);
}

async function leaveForwardedInvitation() {
  await waitForMail('Organization invitation', 1, 'ordinary');
  const link = await evaluate(`Array.from(document.querySelectorAll('a'))
    .find(a => a.textContent === 'Organization invitation').href`);
  // The separate browser receives only the link, with no mailbox or account session.
  const context = await protocol.send('Target.createBrowserContext');
  session = await tab(context.browserContextId);
  await protocol.send('Page.navigate', { url: link }, session);
  await waitText(entryHeading);
  await checkPrivateEntry();
  await click(controls.notNow);
  await expectClosedInvitation();
}

async function ordinaryMemberJourney() {
  const address = 'new-member@example.test';
  const registering = ordinaryMember === 'new-member';
  const context = await protocol.send('Target.createBrowserContext');
  session = await tab(context.browserContextId);
  await openMail('Organization invitation', registering ? 1 : 2, 'ordinary');
  await waitText(entryHeading);
  await checkPrivateEntry();
  await enterAccountPath(registering);
  if (registering) {
    await click(controls.register);
    await waitText(localized('Check your email', 'メールを確認'));
    await openMail('Complete account registration', 1, 'ordinary');
    await inputValue('password', password);
    await inputValue('passwordConfirmation', password);
    await click(controls.save);
    await waitText(savedRegistration);
    const savedAt = Math.floor(Date.now() / 1000);
    await until(() => Math.floor(Date.now() / 1000) > savedAt, 'fresh sign-in after password setup');
    await click(controls.resumeSaved);
  } else {
    await click(controls.login);
  }
  await loginAs(address, password);
  await click(controls.allow);
  await waitText(signedInHeading);
  await click(controls.budget);
  await waitText(localized('Confirm organization membership', '組織への参加を確認'));
  await waitText(registering ? 'Example school' : 'Second school');
  await waitText(address);
  await waitText('Member');
  await click(controls.accept);
  if (ordinaryMember === 'withdrawn-member') {
    // Renewing the same address invalidates the first confirmation.
    await waitText(localized('Review the invitation', '招待を確認'));
    await click(controls.preview);
    const confirm = localized('Confirm organization membership', '組織への参加を確認');
    await waitText(confirm);
    await click(controls.accept);
    // The changed address and the legacy invitation each require a new decision.
    for (let retry = 0; retry < 2; retry++) {
      await waitText(signedInHeading);
      await click(controls.budget);
      await waitText(confirm);
      await click(controls.accept);
    }
    await waitText(signedInHeading);
    await openMail('Organization invitation', 2, 'ordinary');
    await waitText(signedInHeading);
    await click(controls.budget);
    await click(controls.send);
    await openMail('Confirm your invitation', 1, 'ordinary');
    await waitText(localized('Review the invitation', '招待を確認'));
    await click(controls.preview);
    for (const text of ['Second school', address, 'Member']) await waitText(text);
    await protocol.send('Target.disposeBrowserContext', context);
    return;
  }
  await click(controls.retryAccept);
  await waitText(accepted);
  await protocol.send('Target.disposeBrowserContext', context);
  if (registering) {
    const fresh = await protocol.send('Target.createBrowserContext');
    session = await tab(fresh.browserContextId);
    const hasSession = async () => (await protocol.send('Network.getCookies', {urls: [issuer]}, session))
      .cookies.some(c => c.name === 'aegaeon_auth_session');
    assert.equal(await hasSession(), false);
    await protocol.send('Page.navigate', {url: issuer + '/auth/login'}, session);
    await submitLogin(address, password);
    await until(hasSession, 'ordinary sign-in by the invited email in a fresh browser');
    await protocol.send('Target.disposeBrowserContext', fresh);
  }
}

try {
  await until(() => {
    assert.equal(child.exitCode, null, 'Chromium exited before reporting its debug socket');
    assert.equal(child.signalCode, null, 'Chromium was signalled during startup');
    return Boolean(devtools);
  }, 'Chromium startup', 45000);
  protocol = new BrowserProtocol(new WebSocket(devtools));
  await protocol.ready();
  session = await tab();
  if (importStoreBusy) {
    await openMail('Organization invitation');
    await waitText(localized('Invitation temporarily unavailable', '現在、招待を開けません'));
    await waitText(localized('Reopen the link from your email to try again later.',
      '時間をおいて、招待メールのリンクをもう一度開いてください。'));
    assert.equal(await evaluate('document.documentElement.lang'), locale);
    assert.equal(await evaluate('location.search + location.hash'), '');
    assert.equal(await evaluate('document.querySelectorAll("#view button, #view form").length'), 0);
  } else if (ordinaryMember === 'forwarded-entry') await leaveForwardedInvitation();
  else if (ordinaryMember) await ordinaryMemberJourney();
  else if (directRegistration) await registerAndJoin();
  else if (secondOrganization) await recoverAndJoinSecondOrganization();
  else await acceptInvitation();
  if (!importStoreBusy && !delegated && !secondOrganization && !ordinaryMember && !directRegistration) {
    assert.ok(credentialLayout.signIn && credentialLayout.passwordSetup);
    await writeFile(join(directory, 'hosted-form-layout.json'), JSON.stringify(credentialLayout));
  }
} finally {
  if (issuerClock) await setIssuerClock(null);
  protocol?.close();
  if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
  await exit;
}
