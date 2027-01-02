"use strict";
document.addEventListener("DOMContentLoaded", () => {
  const panel = document.querySelector("#wa");
  const error = document.querySelector("#failed");
  if (window.top !== window || !window.isSecureContext || !window.PublicKeyCredential ||
      typeof PublicKeyCredential.parseCreationOptionsFromJSON !== "function" ||
      typeof PublicKeyCredential.parseRequestOptionsFromJSON !== "function" ||
      typeof PublicKeyCredential.prototype?.toJSON !== "function") {
    error.hidden = false;
    return;
  }
  panel.hidden = false;
  const button = panel.querySelector("#continue");
  if (!button) return;
  const create = button.dataset.create === "true";
  const form = panel.querySelector("form");
  const abort = new AbortController();
  let explicit = false;
  async function run(conditional) {
    try {
      const data = JSON.parse(button.dataset.options);
      const credential = create
        ? await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(data) })
        : await navigator.credentials.get({
            publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(data),
            mediation: conditional ? "conditional" : "required",
            ...(conditional ? { signal: abort.signal } : {}),
          });
      if (!credential || (conditional && explicit)) return;
      const result = credential.toJSON();
      const response = result.response;
      const fields = {
        id: result.rawId,
        client: response.clientDataJSON,
        attestation: response.attestationObject,
        authenticator: response.authenticatorData,
        signature: response.signature,
        handle: response.userHandle,
      };
      for (const [name, value] of Object.entries(fields)) {
        if (value == null) continue;
        const input = document.createElement("input");
        input.type = "hidden";
        input.name = name;
        input.value = value;
        form.append(input);
      }
      form.submit();
    } catch {
      if (!conditional) error.hidden = false;
    }
  }
  button.addEventListener("click", () => {
    explicit = true;
    abort.abort();
    button.disabled = true;
    void run(false);
  }, { once: true });
  if (panel.querySelector("#autofill") && PublicKeyCredential.isConditionalMediationAvailable) {
    void PublicKeyCredential.isConditionalMediationAvailable().then(available => {
      if (available && !explicit) void run(true);
    });
  }
}, { once: true });
