import { spawn, spawnSync } from "node:child_process";
import { lstatSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { basename, delimiter, isAbsolute, join, relative, sep } from "node:path";
import { parse } from "@babel/parser";
import type { Redactor } from "./redact";

export type Severity = "P0" | "P1" | "P2";
export interface Finding {
  id: string;
  ruleId: string;
  severity: Severity;
  title: string;
  file: string;
  line: number;
  evidence: string;
  whyItMatters: string;
  fix: string;
  verifyCommand: string;
}

export interface File {
  path: string;
  text: string;
}

export const sourcePath = /\.(?:[cm]?[jt]s|[jt]sx)$/i;
export const testPath = /(?:^|\/)(?:tests?(?:-workers)?|__tests__|__mocks__)(?:\/|$)|\.(?:test|spec)\.[^.]+$/i;
export const migrationPath = /(?:^|\/)(?:migrations|drizzle)\/.*\.sql$/i;
export const configPath = /^wrangler(?:\.[\w-]+)?\.(?:jsonc?|toml)$/i;
const skipped = /^(?:\.(?:git|wrangler|svelte-kit|o90|next|turbo|vercel|cache|build|bun|pnpm|yarn|venv|pytest_cache|dogfood-.*)|node_modules|dist|coverage|vendor|build|target|DerivedData|.*-worktrees)$/;
export function sensitivePath(path: string): boolean {
  return path.split("/").some(part =>
    /^(?:\.env(?:\..*)?|\.dev\.vars(?:\..*)?|\.npmrc|\.netrc|\.pypirc|\.git-credentials|\.wrangler|\.ssh|\.aws|\.codex|\.claude|secrets?|credentials?|auth\.json|id_(?:rsa|ed25519)|.*\.(?:pem|key|p12|pfx))$/i.test(part)
    && part !== ".dev.vars.example",
  );
}

export function readProject(root: string): File[] {
  const paths: string[] = [];
  function walk(dir: string) {
    let entries;
    try { entries = readdirSync(join(root, dir), { withFileTypes: true }); }
    catch { return; }
    for (const entry of entries) {
      const path = dir ? dir + "/" + entry.name : entry.name;
      if (sensitivePath(path)) continue;
      if (entry.isDirectory() && !skipped.test(entry.name)) walk(path);
      if (entry.isFile() && (sourcePath.test(path) || migrationPath.test(path)
        || configPath.test(entry.name) || entry.name === ".dev.vars.example" || /(?:^|\/)drizzle\/meta\/_journal\.json$/.test(path))) {
        paths.push(path);
      }
    }
  }
  walk("");
  return paths.sort().flatMap(path => {
    const text = readWithin(root, path, 800_000);
    return text === undefined ? [] : [{ path, text }];
  });
}

export function readWithin(root: string, path: string, max = 800_000): string | undefined {
  if (!path || isAbsolute(path) || path.includes("\\") || path.includes("\0")
    || path.split("/").some(part => !part || part === "." || part === "..") || sensitivePath(path)) return;
  const absolute = join(root, path);
  try {
    const real = realpathSync(absolute);
    const stat = lstatSync(absolute);
    if (!stat.isFile() || relative(root, real).split(sep).join("/") !== path || stat.size > max) return;
    const text = readFileSync(real, "utf8");
    if (!text.includes("\0")) return text;
  } catch { /* An unreadable file is unavailable. */ }
}

export function lineAt(text: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

export function shellQuote(value: string): string {
  return "'" + value.replaceAll("'", "'\\''") + "'";
}

export function inspectCommand(file: string, line: number): string {
  return "sed -n " + shellQuote(line + "p") + " " + shellQuote("./" + file);
}

export function finding(ruleId: string, severity: Severity, file: string, line: number, title: string,
  evidence: string, whyItMatters: string, fix: string, verifyCommand = inspectCommand(file, line)): Finding {
  return { id: [ruleId, file, line].join(":"), ruleId, severity, title, file, line, evidence, whyItMatters, fix, verifyCommand };
}

export function redactFinding(item: Finding, redactor: Redactor): Finding {
  const file = redactor.text(item.file);
  return {
    ...item, file, id: redactor.text(item.id), title: redactor.text(item.title),
    evidence: redactor.text(item.evidence), whyItMatters: redactor.text(item.whyItMatters), fix: redactor.text(item.fix),
    verifyCommand: file === item.file && !/[\p{Cc}\u202a-\u202e\u2066-\u2069]/u.test(file) ? item.verifyCommand : "",
  };
}

function absolutePath(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const path = env.PATH?.split(delimiter).filter(isAbsolute).join(delimiter);
  return { ...env, PATH: path };
}

function gitEnv(): NodeJS.ProcessEnv {
  const env = { ...absolutePath(process.env), GIT_OPTIONAL_LOCKS: "0", GIT_TERMINAL_PROMPT: "0" };
  for (const key of Object.keys(env)) if (key.startsWith("GIT_") && !["GIT_OPTIONAL_LOCKS", "GIT_TERMINAL_PROMPT"].includes(key)) {
    delete (env as NodeJS.ProcessEnv)[key];
  }
  return env;
}

export function git(root: string, args: string[], maxBuffer = 4_000_000): string | undefined {
  const r = spawnSync("git", ["--no-pager", "--literal-pathspecs", "-c", "core.fsmonitor=false", "-c", "core.quotePath=false", "-c", "log.showSignature=false", ...args], {
    cwd: root, env: gitEnv(), encoding: "utf8", maxBuffer, timeout: 3_000, stdio: ["ignore", "pipe", "ignore"],
  });
  if (r.status === 0) return r.stdout;
}

export interface GitBase { ref: string; commit: string; comparison: string }
export function getBase(root: string, requested?: string): GitBase | undefined {
  for (const ref of requested ? [requested] : ["origin/main", "main", "HEAD~1"]) {
    const commit = git(root, ["rev-parse", "--verify", "--end-of-options", ref + "^{commit}"])?.trim();
    if (!commit) continue;
    const comparison = git(root, ["merge-base", commit, "HEAD"])?.trim() ?? commit;
    return { ref, commit, comparison };
  }
}

export function gitDiff(root: string, comparison: string, args: string[]): string | undefined {
  return git(root, ["diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--relative", "--no-color", ...args, comparison, "--", "."]);
}

/** Files whose exact contents now live at another path, as old path to new path. */
export function movedFiles(root: string, comparison: string): Map<string, string> {
  // Git's last rename option wins. 100% pairs only byte-identical files, one to one.
  const fields = (gitDiff(root, comparison, ["--find-renames=100%", "--name-status", "-z", "--diff-filter=R"]) ?? "").split("\0");
  const moved = new Map<string, string>();
  for (let i = 0; i + 2 < fields.length; i += 3) if (fields[i] === "R100") moved.set(fields[i + 1], fields[i + 2]);
  return moved;
}

export function parentOf(path: string): string {
  return path.slice(0, Math.max(0, path.length - basename(path).length - 1));
}

export interface JsNode {
  type: string;
  start: number;
  end: number;
  loc?: { start: { line: number } };
  [key: string]: unknown;
}

export function asNode(value: unknown): JsNode | undefined {
  if (value && typeof value === "object" && "type" in value && typeof value.type === "string"
    && "start" in value && typeof value.start === "number" && "end" in value && typeof value.end === "number") return value as JsNode;
}

export function nodes(value: unknown): JsNode[] {
  return Array.isArray(value) ? value.flatMap(item => asNode(item) ?? []) : [];
}

export function visit(node: JsNode, callback: (node: JsNode, ancestors: JsNode[]) => void, ancestors: JsNode[] = []) {
  callback(node, ancestors);
  ancestors.push(node);
  for (const [key, value] of Object.entries(node)) {
    if (key === "loc" || key.endsWith("Comments")) continue;
    const child = asNode(value);
    if (child) visit(child, callback, ancestors);
    else for (const item of nodes(value)) visit(item, callback, ancestors);
  }
  ancestors.pop();
}

export function parseSource(file: File): JsNode | undefined {
  try {
    return asNode(parse(file.text, {
      sourceType: "unambiguous",
      plugins: [/\.tsx?$|\.[cm]ts$/.test(file.path) ? "typescript" : "jsx",
        ...(/\.tsx$/.test(file.path) ? ["jsx" as const] : [])],
      errorRecovery: true,
      attachComment: false,
    }));
  } catch { /* Unsupported or incomplete source is skipped. */ }
}

export function code(file: File, value: unknown): string {
  const node = asNode(value);
  return node ? file.text.slice(node.start, node.end) : "";
}

export interface ProcessResult { ok: boolean; stdout: string }
export function runProcess(executable: string, args: string[], cwd: string, timeout: number, input?: string,
  env = process.env, max = 1_000_000): Promise<ProcessResult> {
  return new Promise(resolveResult => {
    const child = spawn(executable, args, { cwd, env: absolutePath(env), detached: process.platform !== "win32", stdio: ["pipe", "pipe", "ignore"] });
    const chunks: Buffer[] = [];
    let size = 0;
    let cancelled = false;
    function terminate() {
      cancelled = true;
      try {
        if (child.pid && process.platform !== "win32") process.kill(-child.pid, "SIGKILL");
        else child.kill("SIGKILL");
      } catch { /* Already exited. */ }
    }
    const timer = setTimeout(terminate, timeout);
    child.stdout.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > max) terminate();
      else chunks.push(chunk);
    });
    child.stdin.on("error", () => {});
    child.stdin.end(input);
    child.on("error", () => {
      clearTimeout(timer);
      resolveResult({ ok: false, stdout: "" });
    });
    child.on("close", code => {
      clearTimeout(timer);
      const ok = code === 0 && !cancelled;
      resolveResult({ ok, stdout: ok ? Buffer.concat(chunks).toString("utf8") : "" });
    });
  });
}
