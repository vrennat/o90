import { afterEach, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { inspectCommand, readProject } from "../src/core";
import { Redactor } from "../src/redact";
import { buildContext, parseVerifier, providerOrder, qualityGate } from "../src/verifier";

let root: string | undefined;

function setup() {
  root = mkdtempSync(join(import.meta.dir, "../.test-verifier-"));
  mkdirSync(join(root, "src"));
  writeFileSync(join(root, "src/worker.ts"), "// public header\nexport const save = (store) => store.put('state', data);\n");
  return root;
}

afterEach(() => {
  if (root) rmSync(root, { recursive: true, force: true });
  root = undefined;
});

const candidate = {
  severity: "P1",
  title: "Storage failure is omitted",
  file: "src/worker.ts",
  line: 2,
  evidence: "The save function initiates a put on the storage binding.",
  whyItMatters: "When the storage binding rejects the write, the handler returns success and loses the pending state.",
  fix: "Await the storage operation and propagate rejected writes.",
  verifyCommand: inspectCommand("src/worker.ts", 2),
};

test("parses only full structured JSON with optional JSON fencing", () => {
  const payload = JSON.stringify({ findings: [candidate] });
  expect(parseVerifier(payload)).toEqual([candidate]);
  expect(parseVerifier("```json\n" + payload + "\n```")).toEqual([candidate]);
  expect(parseVerifier("Here is the result: " + payload)).toBeUndefined();
  expect(parseVerifier('{"findings":{}}')).toBeUndefined();
  expect(parseVerifier('{"findings":[]}')).toEqual([]);
});

test("evidence gate checks paths, line bounds, concrete impacts and read-only verification", () => {
  const cwd = setup();
  symlinkSync(join(cwd, "src/worker.ts"), join(cwd, "src/alias.ts"));
  const accepted = qualityGate(cwd, [
    candidate,
    { ...candidate, file: "src/alias.ts", verifyCommand: inspectCommand("src/alias.ts", 2) },
    { ...candidate, file: "../worker.ts", verifyCommand: inspectCommand("../worker.ts", 2) },
    { ...candidate, file: "src/missing.ts", verifyCommand: inspectCommand("src/missing.ts", 2) },
    { ...candidate, line: 36, verifyCommand: inspectCommand(candidate.file, 36) },
    { ...candidate, line: 1, verifyCommand: inspectCommand(candidate.file, 1) },
    { ...candidate, verifyCommand: "" },
    { ...candidate, verifyCommand: "echo candidate" },
    { ...candidate, title: "Use a clearer naming convention" },
    { ...candidate, whyItMatters: "Potential issue in this part of the application that should be tested." },
    candidate,
  ], new Map([[candidate.file, new Set([2])]]));
  expect(accepted).toHaveLength(1);
  expect(accepted[0].ruleId).toBe("VER-01");
  expect(qualityGate(cwd, [candidate], new Map([[candidate.file, new Set([1])]]))).toHaveLength(0);
});

test("provider ordering counts author trailers and ignores ordinary prose", () => {
  expect(providerOrder("Created by Codex\nCo-Authored-By: Claude <bot@anthropic.com>")).toEqual(["codex", "claude"]);
  expect(providerOrder("Mention Claude\nCo-Authored-By: Codex <bot@openai.com>")).toEqual(["claude", "codex"]);
  expect(providerOrder("Codex and Claude")).toEqual(["codex", "claude"]);
});

test("verifier context keeps known credential values and sensitive files out of the bundle", () => {
  const cwd = setup();
  const secret = ["sk", "live", "SUPER", "SECRET", "123456"].join("_");
  writeFileSync(join(cwd, ".env"), "TOKEN=must-not-read-env");
  writeFileSync(join(cwd, ".dev.vars.example"), "KEY=must-not-send-example");
  writeFileSync(join(cwd, "wrangler.toml"), '[vars]\nWEBHOOK_SECRET = "' + secret + '"\n');
  const redactor = new Redactor();
  redactor.add(secret);
  const { bundle, included } = buildContext(cwd, readProject(cwd), undefined, [], redactor);
  expect(bundle.includes(secret)).toBe(false);
  expect(bundle.includes("must-not-read-env")).toBe(false);
  expect(bundle.includes("must-not-send-example")).toBe(false);
  expect(bundle.includes("[REDACTED len=" + secret.length + "]")).toBe(true);
  expect(included.get("src/worker.ts")).toEqual(new Set([1, 2, 3]));
});

test("verifier context includes relevant lines beyond the beginning of a file", () => {
  const cwd = setup();
  writeFileSync(join(cwd, candidate.file), "// Unchanged header line\n".repeat(220) + "export const save = (store) => store.put('state', data);\n");
  const location = { ...candidate, severity: "P1" as const, line: 221, id: "sample", ruleId: "PLT-01",
    verifyCommand: inspectCommand(candidate.file, 221) };
  const { bundle, included } = buildContext(cwd, readProject(cwd), undefined, [location], new Redactor());
  expect(bundle.includes("221 | export const save")).toBe(true);
  expect(included.get(candidate.file)?.has(221)).toBe(true);
  expect(qualityGate(cwd, [location], included)).toHaveLength(1);
});
