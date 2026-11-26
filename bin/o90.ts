#!/usr/bin/env node
import { realpathSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { getBase, parseSource, readProject, sourcePath, type Finding, type JsNode, type Severity } from "../src/core";
import { scanCloudflare } from "../src/packs/cloudflare";
import { scanSqlite } from "../src/packs/sqlite";
import { scanTestHonesty } from "../src/packs/test-honesty";
import { scanPlatform } from "../src/packs/platform";
import { Redactor } from "../src/redact";
import { terminal, writeHtml, type Report } from "../src/report";
import { verify, type Provider } from "../src/verifier";

const version = "0.1.0";
const help = `Usage: o90 [target-dir] [flags]

  --fast                         Run deterministic collectors only
  --live                         Query Wrangler deployment metadata and secret names
  --provider auto|codex|claude|none
                                 Select the optional verifier (default auto)
  --base <ref>                   Set the Git comparison base
  --json                         Print a JSON report
  --html [path]                  Write HTML (default <target-dir>/.o90/report.html)
  --no-html                      Skip writing HTML
  --report-dir <dir>             Write report.html outside the target directory
  --fail-on p0|p1|p2|never       Set the failure threshold (default p0)
  -h, --help                     Show help
  -v, --version                  Show version
`;

interface Options {
  target: string;
  fast: boolean;
  live: boolean;
  provider: Provider;
  base?: string;
  json: boolean;
  html: boolean;
  htmlPath?: string;
  reportDir?: string;
  failOn: "p0" | "p1" | "p2" | "never";
}

function flags(args: string[]): Options {
  const options: Options = { target: ".", fast: false, live: false, provider: "auto", json: false, html: true, failOn: "p0" };
  let positioned = false;
  let literal = false;
  const value = (index: number) => {
    const next = args[index + 1];
    if (!next || next.startsWith("-")) throw new Error("A flag requires a value. Run o90 --help.");
    return next;
  };
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (!literal && arg === "--") { literal = true; continue; }
    if (literal || !arg.startsWith("-")) {
      if (positioned) throw new Error("Provide one target directory.");
      options.target = arg;
      positioned = true;
      continue;
    }
    switch (arg) {
      case "--fast": options.fast = true; break;
      case "--live": options.live = true; break;
      case "--json": options.json = true; break;
      case "--no-html": options.html = false; break;
      case "--html":
        options.html = true;
        options.htmlPath = args[i + 1] && !args[i + 1].startsWith("-") ? args[++i] : undefined;
        break;
      case "--report-dir": options.reportDir = value(i++); break;
      case "--base": options.base = value(i++); break;
      case "--provider": {
        const provider = value(i++);
        if (provider !== "auto" && provider !== "codex" && provider !== "claude" && provider !== "none") throw new Error("Invalid verifier provider.");
        options.provider = provider;
        break;
      }
      case "--fail-on": {
        const level = value(i++);
        if (level !== "p0" && level !== "p1" && level !== "p2" && level !== "never") throw new Error("Invalid failure threshold.");
        options.failOn = level;
        break;
      }
      default: throw new Error("Unknown flag. Run o90 --help.");
    }
  }
  if (options.html && options.htmlPath && options.reportDir) throw new Error("Choose --html <path> or --report-dir <dir>.");
  return options;
}

const ordering = { P0: 0, P1: 1, P2: 2 } as const;
function sorted(items: Finding[]): Finding[] {
  const seen = new Set<string>();
  return items.sort((a, b) => ordering[a.severity] - ordering[b.severity] ||
    a.ruleId.localeCompare(b.ruleId) || a.file.localeCompare(b.file) || a.line - b.line || a.evidence.localeCompare(b.evidence))
    .map(item => {
      const stem = item.id;
      let n = 2;
      // Multiple bindings or columns can be represented on the same source line.
      while (seen.has(item.id)) item.id = stem + ":" + n++;
      seen.add(item.id);
      return item;
    });
}

async function main(args: string[]) {
  const flagArgs = args.slice(0, args.indexOf("--") < 0 ? args.length : args.indexOf("--"));
  if (flagArgs.includes("--help") || flagArgs.includes("-h")) { process.stdout.write(help); return; }
  if (flagArgs.includes("--version") || flagArgs.includes("-v")) { process.stdout.write(version + "\n"); return; }
  let options: Options;
  try { options = flags(args); }
  catch (error) { process.stderr.write("o90: " + (error as Error).message + "\n"); process.exitCode = 2; return; }

  let root: string;
  try {
    root = realpathSync(options.target);
    if (!statSync(root).isDirectory()) throw new Error();
  } catch {
    process.stderr.write("o90: Target is not a readable directory.\n");
    process.exitCode = 2;
    return;
  }
  const base = getBase(root, options.base);
  if (options.base && !base) {
    process.stderr.write("o90: Git could not resolve the requested base.\n");
    process.exitCode = 2;
    return;
  }
  const redactor = new Redactor();
  const files = readProject(root);
  const ast = new Map<string, JsNode>();
  for (const file of files) {
    if (!sourcePath.test(file.path) || file.path.endsWith(".d.ts") ||
      !/\b(?:env|fetch|storage|WHERE|VALUES|mock|Date|Math)\b/i.test(file.text)) continue;
    const tree = parseSource(file);
    if (tree) ast.set(file.path, tree);
  }
  const cf = await scanCloudflare(root, files, ast, redactor, options.live);
  const sql = await scanSqlite(root, files, ast, cf.hasD1, base);
  const stageOne = sorted([...cf.findings, ...sql.findings, ...scanTestHonesty(root, files, ast, base), ...scanPlatform(files, ast, cf.workerFiles)]);
  const verifier = await verify(root, options.fast ? "none" : options.provider, files, base, stageOne, redactor,
    options.reportDir && options.html ? resolve(options.reportDir) : undefined);
  // Redact individual fields before serializing or HTML-escaping them.
  const findings = sorted([...stageOne, ...verifier.findings]).map(item => ({
    ...item,
    id: redactor.text(item.id), title: redactor.text(item.title), file: redactor.text(item.file),
    evidence: redactor.text(item.evidence), whyItMatters: redactor.text(item.whyItMatters), fix: redactor.text(item.fix),
    verifyCommand: redactor.text(item.verifyCommand),
  }));
  const counts = { P0: 0, P1: 0, P2: 0 };
  for (const item of findings) counts[item.severity]++;
  const report: Report = {
    version, target: redactor.text(root), base: base ? redactor.text(base.ref) : null,
    live: options.live, provider: verifier.provider, counts, findings,
    notes: [...new Set([...cf.notes, ...sql.notes, ...verifier.notes].map(note => redactor.text(note)))].sort(),
  };
  if (options.html) {
    const path = options.htmlPath ? resolve(options.htmlPath)
      : options.reportDir ? resolve(options.reportDir, "report.html") : join(root, ".o90", "report.html");
    try { writeHtml(path, report); }
    catch { report.notes.push("HTML report could not be written to the selected location."); }
  }
  process.stdout.write(options.json ? JSON.stringify(report, null, 2) + "\n" : terminal(report));
  if (!options.json && options.html && !report.notes.includes("HTML report could not be written to the selected location.")) {
    process.stdout.write("Report: " + redactor.text(options.htmlPath ? resolve(options.htmlPath)
      : options.reportDir ? resolve(options.reportDir, "report.html") : join(root, ".o90", "report.html")) + "\n");
  }
  const cutoff = options.failOn === "never" ? -1 : ordering[options.failOn.toUpperCase() as Severity];
  if (findings.some(item => ordering[item.severity] <= cutoff)) process.exitCode = 1;
}

main(process.argv.slice(2)).catch(() => {
  process.stderr.write("o90: The audit could not be completed.\n");
  process.exitCode = 2;
});
