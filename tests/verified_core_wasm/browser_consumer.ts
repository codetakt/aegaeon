import { initCore, createInMemoryReplayStore } from "@aegaeon/runtime-web";
import { initCore as initBrowserCore } from "@aegaeon/runtime-web/browser-smoke";

const options = { wasmBytes: new Uint8Array(0), fetchImpl: fetch, replayStore: createInMemoryReplayStore() };
const core = await initCore(options);
const challenge: string | null = (await core.handle.pkceGenerate({ verifier: "verifier" })).challenge;
await initBrowserCore(options);
void challenge;
