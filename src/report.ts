import { lstatSync, mkdirSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, parse, relative, sep } from "node:path";
import { randomUUID } from "node:crypto";
import type { Finding, Severity } from "./core";

export interface Report {
  version: string;
  target: string;
  base: string | null;
  live: boolean;
  provider: "codex" | "claude" | "none";
  counts: Record<Severity, number>;
  findings: Finding[];
  notes: string[];
}

export function terminal(report: Report): string {
  return [
    "o90 " + report.version + " · " + report.target,
    (report.base ? "Base " + report.base + " · " : "") + "Verifier " + report.provider + " · " +
      [report.counts.P0 + " P0", report.counts.P1 + " P1", report.counts.P2 + " P2"].join(" / "),
    ...report.findings.flatMap(item => ["", item.severity + " " + item.ruleId + "  " + item.title,
      "  " + item.file + ":" + item.line + "  " + item.evidence,
      "  Impact: " + item.whyItMatters, "  Fix: " + item.fix, "  Verify: " + item.verifyCommand]),
    ...report.notes.map(note => "\nNote: " + note),
  ].join("\n") + "\n";
}

function escape(value: string): string {
  return value.replace(/[&<>"']/g, character => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[character]!);
}

export function html(report: Report): string {
  const contents = report.findings.map(item =>
    '<article class="' + item.severity + '"><p class="meta">' + item.severity + " · " + escape(item.ruleId) +
    '</p><h2>' + escape(item.title) + '</h2><p class="location"><code>' + escape(item.file) + ":" + item.line +
    '</code></p><p>' + escape(item.evidence) + '</p><dl><dt>Impact</dt><dd>' + escape(item.whyItMatters) +
    '</dd><dt>Fix</dt><dd>' + escape(item.fix) + '</dd><dt>Verify</dt><dd><code>' + escape(item.verifyCommand) + '</code></dd></dl></article>',
  ).join("");
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>o90 audit report</title>
<style>
  :root {color-scheme:light dark;--bg:#f4f3ef;--ink:#1b221f;--mute:#495650;--panel:#fff;--line:#bfc9c0;--p0:#a12b21;--p1:#8a4b00;--p2:#206471}
  @media (prefers-color-scheme:dark) {:root {--bg:#111816;--ink:#eef2ef;--mute:#b0c0b8;--panel:#1b2622;--line:#475851;--p0:#ff9788;--p1:#ecb86f;--p2:#7dd0df}}
  * {box-sizing:border-box} body {margin:0;background:var(--bg);color:var(--ink);font:1rem/1.55 system-ui,sans-serif}
  main {max-width:56rem;margin:auto;padding:clamp(1.1rem,4vw,3rem)} h1 {margin:0;font-size:clamp(2rem,6vw,3.65rem);letter-spacing:-.05em}
  h2 {margin:.1em 0;font-size:1.25rem;line-height:1.3} p {margin:.6em 0;overflow-wrap:anywhere}
  .metadata,.location {color:var(--mute)} .counts {display:flex;flex-wrap:wrap;gap:.75rem;margin:1.4rem 0;font-weight:700}
  .counts span {padding:.35rem .7rem;border:1px solid var(--line);border-radius:.35rem}
  article {margin:1rem 0;padding:1rem 1.2rem;background:var(--panel);border:1px solid var(--line);border-left:.25rem solid var(--accent);border-radius:.45rem}
  .P0 {--accent:var(--p0)} .P1 {--accent:var(--p1)} .P2 {--accent:var(--p2)} .meta,.counts span {color:var(--accent)}
  .meta {font:700 .82rem/1.3 ui-monospace,monospace} dt {font-weight:700} dd {margin:0 0 .5rem;overflow-wrap:anywhere}
  code {font: .9em ui-monospace,monospace;overflow-wrap:anywhere} ul {padding-left:1.25rem}
</style>
</head>
<body><main><header><h1>o90 audit report</h1><p><code>${escape(report.target)}</code></p>
<p class="metadata">${report.base ? "Base " + escape(report.base) + " · " : ""}Verifier ${escape(report.provider)}${report.live ? " · Live metadata requested" : ""}</p>
<div class="counts" aria-label="Findings by severity">${(["P0", "P1", "P2"] as const).map(level => '<span class="' + level + '">' + report.counts[level] + " " + level + "</span>").join("")}</div></header>
${contents || "<p>No findings.</p>"}
${report.notes.length ? "<section><h2>Coverage notes</h2><ul>" + report.notes.map(note => "<li>" + escape(note) + "</li>").join("") + "</ul></section>" : ""}
</main></body></html>\n`;
}

export class UnsafeHtmlPath extends Error {}

function inside(root: string, path: string): boolean {
  const delta = relative(root, path);
  return !isAbsolute(delta) && delta !== ".." && !delta.startsWith(".." + sep);
}

function entry(path: string) {
  try { return lstatSync(path); }
  catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
}

function validateHtmlPath(root: string, path: string) {
  const realRoot = realpathSync(root);
  const rootStat = lstatSync(root, { bigint: true });
  if (rootStat.isSymbolicLink() || realRoot !== root) throw new UnsafeHtmlPath("HTML report refused a symlink at the audit root.");
  if (!inside(root, path)) {
    // Explicit external paths are supported. Refuse a path alias that leads back into the audit root.
    let prefix = parse(path).root;
    for (const part of relative(prefix, dirname(path)).split(sep)) {
      prefix = join(prefix, part);
      const stat = entry(prefix);
      if (!stat) break;
      let resolved = realpathSync(prefix);
      for (;;) {
        const actual = statSync(resolved, { bigint: true });
        if (inside(realRoot, resolved) || actual.dev === rootStat.dev && actual.ino === rootStat.ino) {
          throw new UnsafeHtmlPath("HTML report refused a symlink or alias into the audit root.");
        }
        const ancestor = dirname(resolved);
        if (!stat.isSymbolicLink() || ancestor === resolved) break;
        resolved = ancestor;
      }
    }
    return;
  }
  if (path === root) throw new Error("Invalid report file.");
  const parts = relative(root, path).split(sep);
  let parent = root;
  for (const [index, part] of parts.entries()) {
    const component = join(parent, part);
    const stat = entry(component);
    if (!stat) break;
    if (stat.isSymbolicLink()) throw new UnsafeHtmlPath("HTML report refused a symlink in the output path.");
    if (index === parts.length - 1) {
      if (!stat.isFile()) throw new Error("Invalid report file.");
      break;
    }
    if (!stat.isDirectory()) throw new Error("Invalid report directory.");
    parent = component;
  }
  if (!inside(realRoot, realpathSync(parent))) throw new UnsafeHtmlPath("HTML report output path escaped the audit root.");
}

export function writeHtml(root: string, path: string, report: Report) {
  const parent = dirname(path);
  validateHtmlPath(root, path);
  mkdirSync(parent, { recursive: true });
  validateHtmlPath(root, path);
  const temporary = join(parent, ".o90-" + randomUUID() + ".tmp");
  try {
    writeFileSync(temporary, html(report), { mode: 0o600, flag: "wx" });
    renameSync(temporary, path);
  } finally { rmSync(temporary, { force: true }); }
}
