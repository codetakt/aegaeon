#!/usr/bin/env node
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cp, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../", import.meta.url));
const pnpm = path.join(root, "node_modules/pnpm/bin/pnpm.cjs");
const temp = await mkdtemp(path.join(os.tmpdir(), "aegaeon-generated-sdk-"));
const workspace = path.join(temp, "sdk");
const run = (args, cwd = workspace) => execFileSync(process.execPath, args, { cwd, stdio: "inherit" });
const readJson = async (file) => JSON.parse(await readFile(file, "utf8"));
const digest = (data) => createHash("sha256").update(data).digest("hex");

try {
  run(["scripts/sdk/scaffold_sdk_repo_workspace.ts", "--dist-dir", "tests/fixtures/verified-core", "--out-dir", workspace], root);
  const lock = await readFile(path.join(workspace, "pnpm-lock.yaml"));
  assert.deepEqual(lock, await readFile(path.join(root, "scripts/sdk/pnpm-lock.yaml")));
  run([pnpm, "install", "--frozen-lockfile", "--ignore-scripts"]);
  const tsc = path.join(workspace, "node_modules/typescript/bin/tsc");
  const policy = await readJson(path.join(root, "spec/strict-types.current.json"));
  const declared = await readJson(path.join(workspace, "tsconfig.json"));
  const projects = ["tsconfig.tools.json", ...policy.package_tsconfig_paths];
  assert.deepEqual(declared.references.map(({ path: ref }) => path.normalize(ref)).sort(), [...projects].sort());
  const packages = await readdir(path.join(workspace, "packages"), { withFileTypes: true });
  assert.deepEqual(packages.filter((entry) => entry.isDirectory()).map(({ name }) => `packages/${name}/tsconfig.json`).sort(),
    [...policy.package_tsconfig_paths].sort());

  for (const project of [...projects, "packages/management-client/tsconfig.test.json"]) {
    const effective = JSON.parse(execFileSync(process.execPath, [tsc, "--project", project, "--showConfig"], { cwd: workspace }));
    for (const [flag, required] of Object.entries(policy.required_base_flags)) {
      assert.equal(effective.compilerOptions[flag], required, `${project}: ${flag}`);
    }
    if (project === "packages/runtime-web/tsconfig.json") assert.deepEqual(effective.compilerOptions.types, []);
  }
  run([tsc, "--build", "--force", "--pretty", "false"]);
  run(["dist-tools/check-strict-types.js"]);
  run([tsc, "--project", "packages/management-client/tsconfig.test.json", "--noEmit"]);
  // Pass the packager's signed manifest as a literal to both public runtimes.
  // Importing JSON as a variable would miss excess-property errors in nested fields.
  const signed = path.join(temp, "signed");
  const privateKey = path.join(temp, "signing.pem");
  run(["scripts/sdk/sign_core_artifact.js", "--generate-keys", "--out-private", privateKey,
    "--out-public", path.join(temp, "verify.pem")], root);
  run(["scripts/sdk/package_verified_core_dist.js", "--out", signed, "--private-key", privateKey,
    "--wasm", "tests/fixtures/verified-core/verified_core.wasm",
    "--abi", "tests/fixtures/verified-core/verified_core.abi.json"], root);
  const manifest = await readJson(path.join(signed, "manifest.json"));
  assert.equal(manifest.signature.algorithm, "Ed25519");
  const literal = JSON.stringify(manifest);
  await writeFile(path.join(workspace, "runtime-consumer.mts"), [
    'import { initCore as initNode, createInMemoryReplayStore as nodeStore } from "./packages/runtime-node/dist/index.js";',
    'import { initCore as initWeb, createInMemoryReplayStore as webStore } from "./packages/runtime-web/dist/index.js";',
    'nodeStore().clear();',
    'webStore().clear();',
    'const injected = { checkAndStore: () => false };',
    `void initNode({ manifest: ${literal}, replayStore: injected });`,
    `void initWeb({ manifest: ${literal}, replayStore: injected });`,
  ].join("\n"));
  await writeFile(path.join(workspace, "tsconfig.consumer.json"), JSON.stringify({
    extends: "./tsconfig.base.json", compilerOptions: { noEmit: true }, files: ["runtime-consumer.mts"],
  }));
  run([tsc, "--project", "tsconfig.consumer.json"]);
  const compiler = execFileSync(process.execPath, [tsc, "--version"], { encoding: "utf8" }).trim();
  const outputs = {};
  for (const folder of ["dist-tools", ...packages.map(({ name }) => `packages/${name}/dist`)]) {
    const files = await readdir(path.join(workspace, folder), { recursive: true, withFileTypes: true });
    for (const file of files.filter((entry) => entry.isFile())) {
      const output = path.join(file.parentPath, file.name);
      outputs[path.relative(workspace, output)] = digest(await readFile(output));
    }
  }
  const outputDigest = digest(JSON.stringify(Object.entries(outputs).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)));
  console.log(JSON.stringify({
    source: execFileSync("git", ["rev-parse", "HEAD"], { cwd: root, encoding: "utf8" }).trim(),
    node: process.version, compiler, packageManager: (await readJson(path.join(workspace, "package.json"))).packageManager,
    lockSha256: digest(lock), projects, outputCount: Object.keys(outputs).length, outputSha256: outputDigest,
  }));

  // Only the packed public declaration surface is visible to this browser consumer.
  const consumer = path.join(temp, "consumer");
  const modules = path.join(consumer, "node_modules/@aegaeon/runtime-web");
  await mkdir(modules, { recursive: true });
  const runtime = path.join(workspace, "packages/runtime-web");
  run([pnpm, "pack", "--pack-destination", consumer], runtime);
  const tarballs = (await readdir(consumer)).filter((name) => name.endsWith(".tgz"));
  assert.equal(tarballs.length, 1);
  execFileSync("tar", ["-xzf", path.join(consumer, tarballs[0]), "--strip-components=1", "-C", modules]);
  await cp(path.join(root, "tests/verified_core_wasm/browser_consumer.ts"), path.join(consumer, "index.mts"));
  await writeFile(path.join(consumer, "tsconfig.json"), JSON.stringify({
    compilerOptions: {
      ...policy.required_base_flags, module: "NodeNext", target: "ES2022", lib: ["ES2022", "DOM", "DOM.Iterable"], types: [], noEmit: true,
    },
    files: ["index.mts"],
  }));
  run([tsc, "--project", "tsconfig.json"], consumer);
} finally {
  await rm(temp, { recursive: true, force: true });
}
