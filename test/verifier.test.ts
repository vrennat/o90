import { afterEach, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { getBase, inspectCommand, readProject } from "../src/core";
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

test("verifier diff maps full-file redaction onto middle-line edits", () => {
  const cwd = setup();
  const config = [
    "[vars]", '"SIGNING_KEY" = """', "toml-start-sample", "line-one",
    "line-two", "toml-middle-before", "line-three", "line-four", 'toml-end-sample"""',
    'PAYLOAD = "whsec_previous-sample"',
  ].join("\n") + "\n";
  const source = [
    "const sample = `-----BEGIN PRIVATE KEY-----",
    "pem-start-sample", "line-one", "line-two", "pem-middle-before",
    "line-three", "line-four", "pem-end-sample", "-----END PRIVATE KEY-----`;",
    "export const count = 1;",
  ].join("\n") + "\n";
  writeFileSync(join(cwd, "wrangler.toml"), config);
  writeFileSync(join(cwd, candidate.file), source);
  for (const args of [["init", "-b", "main"], ["add", "."], ["-c", "user.name=Sample", "-c", "user.email=sample@example.invalid", "commit", "-m", "test: add sample"]]) {
    expect(spawnSync("git", args, { cwd, stdio: "ignore" }).status).toBe(0);
  }
  writeFileSync(join(cwd, "wrangler.toml"), config.replace("toml-middle-before", "toml-middle-after")
    .replace("whsec_previous-sample", "whsec_current-sample"));
  writeFileSync(join(cwd, candidate.file), source.replace("pem-middle-before", "pem-middle-after").replace("count = 1", "count = 2"));
  const base = getBase(cwd, "HEAD");
  expect(base).toBeDefined();
  const { bundle } = buildContext(cwd, readProject(cwd), base, [], new Redactor());
  expect(bundle).toContain("@@ -");
  expect(bundle).toContain("+export const count = 2;");
  expect(bundle).toContain("10 | export const count = 2;");
  expect(bundle).not.toMatch(/(?:pem|toml)-middle-(?:before|after)|whsec_(?:previous|current)-sample/);
});

test("redacts credential assignments, known multiline excerpts, and authorization values", () => {
  const redactor = new Redactor();
  redactor.add("  sample-segment  \n\nshort\nreplace-me");
  const secrets = [
    '"SIGNING_KEY": `sample-backtick`',
    "'COOKIE_SECRET': 'sample-cookie'",
    'const API_TOKEN: string = "sample-typed"',
    "PASSWD=sample!part#hash:colon?query&tail",
    'const source = "clickhouse://:sample-url@example.invalid"',
    String.raw`const escaped = "amqps:\/\/:sample-escaped@example.invalid"`,
    "Authorization: Basic c2FtcGxlOnZhbHVl",
    "Basic dXNlcjpwYXNz",
    "Authorization: Bearer sample:value:tail",
    "Authorization: Bearer v1:colon",
    "whsec_sample-violet",
    "whsec_12345678+abcdef/gh=",
    "whsec_ab+cd1234567890ef==",
    "sk-ant-sample-indigo",
    "sample-segment",
    'private SIGNING_KEY: string = "class-field-sample"',
    'readonly GITHUB_TOKEN: string | undefined = "class-gh-sample"',
    'constructor(private API_KEY: string = "ctor-param-sample") {}',
  ];
  const hookFull = "whsec_12345678+abcdef/gh=";
  redactor.add(hookFull);
  for (const input of secrets) expect(redactor.text(input)).toContain("[REDACTED len=");
  expect(redactor.text(secrets.join("\n"))).not.toMatch(/sample-backtick|sample-cookie|sample-typed|sample!part|hash:colon|query&tail|sample-url|sample-escaped|c2FtcGxlOnZhbHVl|dXNlcjpwYXNz|sample:value:tail|v1:colon|sample-violet|\+abcdef\/gh=|ab\+cd1234567890ef==|sample-indigo|sample-segment|class-field-sample|class-gh-sample|ctor-param-sample/);
  expect(redactor.text('HOOK_A = "' + hookFull + '"')).toBe('HOOK_A = "[REDACTED len=' + hookFull.length + ']"');
  const prose = "MAX_TOKENS=4096\nTOKEN_LIMIT=default\nshort\nreplace-me\n// Basic authentication for Basic tier and Basic plan users";
  expect(redactor.text(prose)).toBe(prose);
});
