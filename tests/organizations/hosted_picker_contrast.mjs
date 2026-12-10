// Verifies computed organization picker colors, focus/hover combinations,
// forced-colors legibility, and pointer/keyboard selection in Chromium.
import assert from 'node:assert/strict';

function hexToRgb(hex) {
  assert.match(hex, /^#[0-9a-f]{6}$/);
  return `rgb(${parseInt(hex.slice(1, 3), 16)}, ${parseInt(hex.slice(3, 5), 16)}, ${parseInt(hex.slice(5, 7), 16)})`;
}

function channels(color) {
  assert.match(color, /^rgb\(\d+, \d+, \d+\)$/);
  return color.match(/\d+/g).map(Number);
}

function luminance(rgb) {
  const linear = rgb.map(channel => {
    const s = channel / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return linear[0] * 0.2126 + linear[1] * 0.7152 + linear[2] * 0.0722;
}

function contrast(a, b) {
  const [x, y] = [luminance(a), luminance(b)].sort((u, v) => v - u);
  return (x + 0.05) / (y + 0.05);
}

async function dispatchKey(protocol, session, key, code, windowsVirtualKeyCode, text) {
  const base = text ? { key, code, windowsVirtualKeyCode, text } : { key, code, windowsVirtualKeyCode };
  await protocol.send('Input.dispatchKeyEvent', { ...base, type: 'keyDown' }, session);
  await protocol.send('Input.dispatchKeyEvent', { ...base, type: 'keyUp' }, session);
}

async function resetFocusToTop(evaluate) {
  await evaluate(`(() => {
    const root = document.documentElement;
    root.tabIndex = -1;
    root.focus({ preventScroll: true });
    root.removeAttribute('tabindex');
  })()`);
}

async function readChoice(evaluate, index = 0) {
  return evaluate(`(() => {
    const buttons = document.querySelectorAll('ul.choices button');
    const button = buttons[${index}];
    const strong = button.querySelector('strong');
    const card = button.closest('main.card');
    const style = getComputedStyle(button);
    const strongStyle = getComputedStyle(strong);
    const rect = button.getBoundingClientRect();
    return {
      lang: document.documentElement.lang,
      heading: document.querySelector('h1')?.textContent ?? '',
      text: button.textContent ?? '',
      focused: document.activeElement === button,
      focusVisible: button.matches(':focus-visible'),
      hovered: button.matches(':hover'),
      background: style.backgroundColor,
      identifierColor: style.color,
      nameColor: strongStyle.color,
      borderColor: style.borderTopColor,
      borderStyle: style.borderTopStyle,
      borderWidth: parseFloat(style.borderTopWidth),
      outlineColor: style.outlineColor,
      outlineStyle: style.outlineStyle,
      outlineWidth: parseFloat(style.outlineWidth),
      cardBackground: getComputedStyle(card).backgroundColor,
      centerX: rect.left + rect.width / 2,
      centerY: rect.top + rect.height / 2,
    };
  })()`);
}

function expectedState(schemeSpec, state) {
  const entry = schemeSpec[state];
  return {
    background: hexToRgb(entry.background),
    nameColor: hexToRgb(entry.foreground),
    identifierColor: hexToRgb(entry.identifierForeground ?? entry.foreground),
    borderColor: hexToRgb(entry.border),
  };
}

export async function checkPickerPages({
  protocol,
  session,
  evaluate,
  until,
  issuer,
  pickerPages,
  pickerSubmissions,
}) {
  await protocol.send('DOM.enable', {}, session);
  await protocol.send('CSS.enable', {}, session);

  for (const [path, spec] of Object.entries(pickerPages)) {
    await protocol.send('Emulation.setEmulatedMedia', { features: [] }, session);
    await protocol.send('Page.navigate', { url: issuer + path }, session);
    await until(
      () => evaluate('location.pathname === ' + JSON.stringify(path)
        + ' && document.readyState === "complete" && document.querySelectorAll("ul.choices button").length >= 2'),
      'picker page ' + path,
    );

    const { root } = await protocol.send('DOM.getDocument', {}, session);
    const { nodeId } = await protocol.send('DOM.querySelector', {
      nodeId: root.nodeId,
      selector: 'ul.choices button[value="select:0"]',
    }, session);
    assert.ok(nodeId, 'first picker choice ' + path);

    for (const scheme of ['light', 'dark']) {
      const ctx = `${path} (${spec.locale}, ${scheme})`;
      await protocol.send('Emulation.setEmulatedMedia', {
        features: [{ name: 'prefers-color-scheme', value: scheme }],
      }, session);
      await protocol.send('CSS.forcePseudoState', { nodeId, forcedPseudoClasses: [] }, session);
      await evaluate('document.activeElement?.blur()');
      await protocol.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: 1, y: 1 }, session);

      const rest = await readChoice(evaluate, 0);
      assert.equal(rest.lang, spec.locale, ctx + ' lang');
      assert.equal(
        rest.heading,
        spec.locale === 'ja' ? '組織を選択' : 'Select organization',
        ctx + ' heading',
      );
      assert.ok(
        rest.text.includes(spec.locale === 'ja' ? '組織 ID' : 'Organization ID'),
        ctx + ' identifier label',
      );

      const expectedRest = expectedState(spec.expected[scheme], 'normal');
      const expectedHover = expectedState(spec.expected[scheme], 'hover');
      const expectedFocus = hexToRgb(spec.expected[scheme].focus);

      assert.equal(rest.background, expectedRest.background, ctx + ' rest background');
      assert.equal(rest.nameColor, expectedRest.nameColor, ctx + ' rest name');
      assert.equal(rest.identifierColor, expectedRest.identifierColor, ctx + ' rest identifier');
      assert.equal(rest.borderColor, expectedRest.borderColor, ctx + ' rest border');

      // Pointer hover state.
      await protocol.send('Input.dispatchMouseEvent', {
        type: 'mouseMoved',
        x: rest.centerX,
        y: rest.centerY,
      }, session);
      await protocol.send('CSS.forcePseudoState', { nodeId, forcedPseudoClasses: ['hover'] }, session);
      const hover = await readChoice(evaluate, 0);
      assert.equal(hover.background, expectedHover.background, ctx + ' hover background');
      assert.equal(hover.nameColor, expectedHover.nameColor, ctx + ' hover name');
      assert.equal(hover.identifierColor, expectedHover.identifierColor, ctx + ' hover identifier');
      assert.equal(hover.borderColor, expectedHover.borderColor, ctx + ' hover border');

      // Keyboard focus state (rest colors + focus ring).
      await protocol.send('CSS.forcePseudoState', { nodeId, forcedPseudoClasses: [] }, session);
      await protocol.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: 1, y: 1 }, session);
      await resetFocusToTop(evaluate);
      await dispatchKey(protocol, session, 'Tab', 'Tab', 9);
      const focused = await readChoice(evaluate, 0);
      assert.equal(focused.focused, true, ctx + ' keyboard focus activeElement');
      assert.equal(focused.focusVisible, true, ctx + ' keyboard :focus-visible');
      assert.equal(focused.background, expectedRest.background, ctx + ' focus rest background');
      assert.equal(focused.nameColor, expectedRest.nameColor, ctx + ' focus rest name');
      assert.equal(focused.identifierColor, expectedRest.identifierColor, ctx + ' focus rest identifier');
      assert.equal(focused.borderColor, expectedRest.borderColor, ctx + ' focus rest border');
      assert.equal(focused.outlineStyle, 'solid', ctx + ' focus outline style');
      assert.ok(focused.outlineWidth > 0, ctx + ' focus outline width');
      assert.equal(focused.outlineColor, expectedFocus, ctx + ' focus ring color');

      // Simultaneous hover and keyboard focus (hover colors + focus ring).
      await protocol.send('CSS.forcePseudoState', {
        nodeId,
        forcedPseudoClasses: ['hover', 'focus-visible'],
      }, session);
      const hoverFocus = await readChoice(evaluate, 0);
      assert.equal(hoverFocus.background, expectedHover.background, ctx + ' hover+focus background');
      assert.equal(hoverFocus.nameColor, expectedHover.nameColor, ctx + ' hover+focus name');
      assert.equal(hoverFocus.identifierColor, expectedHover.identifierColor, ctx + ' hover+focus identifier');
      assert.equal(hoverFocus.borderColor, expectedHover.borderColor, ctx + ' hover+focus border');
      assert.equal(hoverFocus.outlineStyle, 'solid', ctx + ' hover+focus outline style');
      assert.ok(hoverFocus.outlineWidth > 0, ctx + ' hover+focus outline width');
      assert.equal(hoverFocus.outlineColor, expectedFocus, ctx + ' hover+focus ring color');

      // Forced-colors mode: readable system text, visible button boundary, visible focus outline.
      await protocol.send('Emulation.setEmulatedMedia', {
        features: [
          { name: 'prefers-color-scheme', value: scheme },
          { name: 'forced-colors', value: 'active' },
        ],
      }, session);
      await protocol.send('CSS.forcePseudoState', {
        nodeId,
        forcedPseudoClasses: ['focus-visible'],
      }, session);
      const forced = await readChoice(evaluate, 0);
      assert.equal(forced.nameColor, forced.identifierColor, ctx + ' forced-colors system text matches');
      assert.ok(
        contrast(channels(forced.nameColor), channels(forced.background)) >= 4.5,
        ctx + ' forced-colors readable system text',
      );
      assert.equal(forced.borderStyle, 'solid', ctx + ' forced-colors border style');
      assert.ok(forced.borderWidth > 0, ctx + ' forced-colors border width');
      assert.ok(
        contrast(channels(forced.borderColor), channels(forced.cardBackground)) >= 3.0,
        ctx + ' forced-colors visible boundary',
      );
      assert.equal(forced.outlineStyle, 'solid', ctx + ' forced-colors focus outline style');
      assert.ok(forced.outlineWidth > 0, ctx + ' forced-colors focus outline width');

      await protocol.send('CSS.forcePseudoState', { nodeId, forcedPseudoClasses: [] }, session);
    }

    // Exercise actual pointer and keyboard selection on the real picker form.
    await protocol.send('Emulation.setEmulatedMedia', { features: [] }, session);
    if (spec.interaction === 'pointer' || spec.interaction === 'keyboard') {
      const before = pickerSubmissions.length;
      if (spec.interaction === 'pointer') {
        const target = await readChoice(evaluate, 0);
        for (const type of ['mousePressed', 'mouseReleased']) {
          await protocol.send('Input.dispatchMouseEvent', {
            type,
            x: target.centerX,
            y: target.centerY,
            button: 'left',
            clickCount: 1,
          }, session);
        }
      } else {
        await resetFocusToTop(evaluate);
        await dispatchKey(protocol, session, 'Tab', 'Tab', 9);
        await dispatchKey(protocol, session, 'Tab', 'Tab', 9);
        const focusedSecond = await readChoice(evaluate, 1);
        assert.equal(focusedSecond.focused, true, path + ' keyboard focus on second choice');
        await dispatchKey(protocol, session, 'Enter', 'Enter', 13, '\r');
      }
      await until(
        () => pickerSubmissions.length === before + 1,
        path + ' ' + spec.interaction + ' selection submission',
      );
      const submitted = Object.fromEntries(pickerSubmissions[before]);
      assert.equal(submitted.transaction, spec.token, path + ' submitted transaction');
      assert.equal(
        submitted.decision,
        spec.interaction === 'pointer' ? 'select:0' : 'select:1',
        path + ' submitted decision',
      );
    }
  }

  await protocol.send('Emulation.setEmulatedMedia', { features: [] }, session);
}
