import assert from 'node:assert/strict';

function luminance(channels) {
  const linear = channels.map(channel => {
    const v = channel / 255;
    return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  });
  return linear[0] * 0.2126 + linear[1] * 0.7152 + linear[2] * 0.0722;
}

function contrast(rgb, background) {
  const [a, b] = [luminance(rgb), luminance(background)].sort((x, y) => y - x);
  return (a + 0.05) / (b + 0.05);
}

function channels(color) {
  assert.match(color, /^rgb\(\d+, \d+, \d+\)$/);
  return color.match(/\d+/g).map(Number);
}

// Sample the field interior. The password mask and synthetic identifier are
// painted by Chromium. Only aggregate counts leave the browser.
async function paintedField(protocol, session, clip, surface) {
  const {data} = await protocol.send('Page.captureScreenshot', {format: 'png', clip}, session);
  const {result, exceptionDetails} = await protocol.send('Runtime.evaluate', {
    expression: `(async () => {
      const bytes = Uint8Array.from(atob(${JSON.stringify(data)}), c => c.charCodeAt(0));
      const bitmap = await createImageBitmap(new Blob([bytes], {type: 'image/png'}));
      const ctx = new OffscreenCanvas(bitmap.width, bitmap.height).getContext('2d');
      ctx.drawImage(bitmap, 0, 0);
      const pixels = ctx.getImageData(0, 0, bitmap.width, bitmap.height).data;
      const luminance = ${luminance.toString()};
      const contrast = ${contrast.toString()};
      const surface = ${JSON.stringify(surface)};
      const columns = new Set();
      let backgroundPixels = 0;
      for (let i = 0; i < pixels.length; i += 4) {
        const rgb = [pixels[i], pixels[i + 1], pixels[i + 2]];
        if (rgb.every((channel, index) => channel === surface[index])) {
          backgroundPixels++;
        } else if (contrast(rgb, surface) >= 4.5) {
          columns.add((i / 4) % bitmap.width);
        }
      }
      bitmap.close();
      return {backgroundFraction: backgroundPixels / (pixels.length / 4), glyphColumns: columns.size};
    })()`,
    awaitPromise: true, returnByValue: true,
  }, session);
  assert.equal(exceptionDetails, undefined, 'read rendered field pixels');
  return result.value;
}

export async function checkReviewedSignIn(protocol, session, evaluate, locale) {
  await protocol.send('Page.bringToFront', {}, session);
  await protocol.send('DOM.enable', {}, session);
  await protocol.send('CSS.enable', {}, session);
  const {root} = await protocol.send('DOM.getDocument', {}, session);
  for (const scheme of ['light', 'dark']) {
    await protocol.send('Emulation.setEmulatedMedia', {
      features: [{name: 'prefers-color-scheme', value: scheme}],
    }, session);
    const surface = scheme === 'light' ? [245, 245, 245] : [34, 34, 34];
    for (const id of ['identifier', 'password']) {
      const {nodeId} = await protocol.send('DOM.querySelector', {nodeId: root.nodeId, selector: '#' + id}, session);
      await evaluate(`(() => {const field = document.getElementById('${id}'); field.value = ''; field.focus();})()`);
      await protocol.send('Input.insertText', {text: 'Sample1234'}, session);
      for (const state of ['blurred', 'focused', 'autofill']) {
        await evaluate(`document.getElementById('${id}').${state === 'focused' ? 'focus' : 'blur'}()`);
        await protocol.send('CSS.forcePseudoState', {nodeId, forcedPseudoClasses: state === 'autofill' ? ['autofill'] : []}, session);
        const info = await evaluate(`(() => {
          const field = document.getElementById('${id}');
          const box = field.getBoundingClientRect();
          const style = getComputedStyle(field);
          return {ink: style.webkitTextFillColor, background: style.backgroundColor,
            shadow: style.boxShadow, mask: style.webkitTextSecurity, type: field.type,
            label: getComputedStyle(field.labels[0]).color, card: getComputedStyle(field.closest('.card')).backgroundColor,
            clip: {x: box.left + scrollX + 6, y: box.top + scrollY + 4,
              width: Math.min(130, box.width - 12), height: box.height - 8, scale: 1}};
        })()`);
        const context = [locale, scheme, id, state].join(' ');
        if (state === 'autofill') {
          assert.ok(info.shadow.includes('inset') && info.shadow.includes('rgb(' + surface.join(', ') + ')'), context);
        } else {
          assert.deepEqual(channels(info.background), surface, context);
        }
        assert.ok(contrast(channels(info.label), channels(info.card)) >= 4.5, context + ' label');
        assert.ok(contrast(channels(info.ink), surface) >= 4.5, context + ' text');
        if (id === 'password') {
          assert.equal(info.type, 'password');
          assert.equal(info.mask, 'disc');
        }
        const paint = await paintedField(protocol, session, info.clip, surface);
        assert.ok(paint.backgroundFraction >= 0.75, context + ' painted background');
        assert.ok(paint.glyphColumns >= 12, context + ' painted glyphs');
      }
      await protocol.send('CSS.forcePseudoState', {nodeId, forcedPseudoClasses: []}, session);
    }
  }
}
