import { asNode, code, finding, git, gitDiff, lineAt, movedFiles, sensitivePath, shellQuote, sourcePath, testPath, visit,
  type File, type Finding, type GitBase, type JsNode } from "../core";

const seams = /(?:^|[\/._-])(?:db|store|sqlite|repositor(?:y|ies)|d1|storage)(?:[\/._-]|$)/i;
const kernelPath = /(?:^|\/)(?:kernel|sim|simulation|deterministic)(?:\/|$)/i;
const codePath = /\.(?:[cm]?[jt]sx?|svelte|vue|py|rb|go|rs|swift|kt|java|sql|cs|cpp|c|h|sh)$/i;
const lockfile = /(?:^|\/)(?:[^/]*\.lock(?:b)?|package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|bun\.lockb?|Podfile\.lock)$/i;

function importsRuntime(file: File) {
  return /(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\(\s*)['"](?:bun:sqlite|node:sqlite|better-sqlite3|workerd|cloudflare:test|@cloudflare\/vitest-pool-workers(?:\/[^'"]*)?)['"]/.test(file.text);
}

function realBoundary(file: File) {
  return importsRuntime(file) && /(?:\bnew\s+\w+\s*\(|\.(?:prepare|exec|run|query)\s*\(|\b(?:SELF|env|bindings)\.)/.test(file.text);
}

function exported(content: string): string[] {
  const names = new Set<string>();
  for (const match of content.matchAll(/^\s*export\s+(?:(?:declare|async|abstract)\s+)*(?:(?:const|let|var|class|function|interface|type|enum)\s+([\w$]+)|\{([^}]+)\}|(default)\b)/gm)) {
    if (match[1] || match[3]) names.add(match[1] ?? match[3]);
    else for (const part of match[2].split(",")) {
      const last = part.trim().split(/\s+as\s+/).at(-1);
      if (last && /^[\w$]+$/.test(last)) names.add(last);
    }
  }
  return [...names];
}

const routePath = /(?:^|\/)((?:routes|pages|app\/api)\/.*)$/i;

/** A move keeps its capability when a test stays the same test and a route keeps its address. */
function keepsRole(from: string, to: string): boolean {
  const fileName = (path: string) => path.slice(path.lastIndexOf("/") + 1);
  const extension = (path: string) => /\.[^./]+$/.exec(path)?.[0];
  if (testPath.test(from) || testPath.test(to)) return testPath.test(from) && testPath.test(to) && fileName(from) === fileName(to);
  return extension(from) === extension(to) && routePath.exec(from)?.[1] === routePath.exec(to)?.[1];
}

function deletionInventory(root: string, files: File[], base?: GitBase): Finding[] {
  if (!base) return [];
  const stat = gitDiff(root, base.comparison, ["--numstat", "-z"]);
  if (!stat) return [];
  const moved = movedFiles(root, base.comparison);
  const rows = stat.split("\0").flatMap(entry => {
    const row = /^(\d+)\t(\d+)\t([\s\S]+)$/.exec(entry);
    if (!row || !codePath.test(row[3]) || lockfile.test(row[3]) || sensitivePath(row[3])) return [];
    const destination = moved.get(row[3]);
    if (destination && keepsRole(row[3], destination)) return [];
    return [{ deleted: Number(row[2]), path: row[3] }];
  }).filter(row => row.deleted > 0);
  const total = rows.reduce((sum, row) => sum + row.deleted, 0);
  if (total <= 100) return [];
  const removed = new Set((gitDiff(root, base.comparison, ["--name-only", "-z", "--diff-filter=D"]) ?? "").split("\0"));
  const routes = rows.filter(row => removed.has(row.path) && routePath.test(row.path) && !testPath.test(row.path)).map(row => row.path);
  const tests = rows.filter(row => removed.has(row.path) && testPath.test(row.path)).map(row => row.path);
  const current = new Map(files.map(file => [file.path, file.text]));
  const symbols: string[] = [];
  for (const row of rows.filter(row => sourcePath.test(row.path))) {
    const before = git(root, ["show", base.comparison + ":./" + row.path], 800_000);
    if (!before || !removed.has(row.path) && !current.has(row.path)) continue;
    const after = new Set(exported(current.get(row.path) ?? ""));
    for (const symbol of exported(before)) if (!after.has(symbol)) symbols.push(row.path + "#" + symbol);
  }
  if (!routes.length && !tests.length && !symbols.length) return [];
  const inventory = (label: string, values: string[]) => values.length ? label + values.slice(0, 12).join(", ") +
    (values.length > 12 ? " (+" + (values.length - 12) + " more)." : ".") : "";
  const file = routes[0] ?? tests[0] ?? symbols[0].slice(0, symbols[0].lastIndexOf("#"));
  return [finding("TST-03", "P1", file, 1, "Large deletion removes routes, tests, or exports",
    total + " code lines deleted. " + [inventory("Routes: ", routes), inventory("Tests: ", tests), inventory("Exports: ", symbols)].filter(Boolean).join(" "),
    "The diff can remove reachable capabilities or their regression coverage along with the intended cleanup.",
    "Confirm each removed entry point and test is obsolete or has a replacement covered by a regression test.",
    "git diff --no-ext-diff --no-textconv --stat " + base.comparison + " -- " + shellQuote("."))];
}

export function scanTestHonesty(root: string, files: File[], ast: Map<string, JsNode>, base?: GitBase): Finding[] {
  const findings = deletionInventory(root, files, base);
  const tests = files.filter(file => sourcePath.test(file.path) && /\.(?:test|spec)\.[^.]+$/i.test(file.path));
  const mocks: { file: File; node: JsNode }[] = [];
  for (const file of files) {
    const tree = ast.get(file.path);
    if (!tree) continue;
    const testing = testPath.test(file.path);
    let firstMock: JsNode | undefined;
    if (!testing && !kernelPath.test(file.path)) continue;
    visit(tree, node => {
      if (node.type !== "CallExpression" && node.type !== "OptionalCallExpression") return;
      const callee = asNode(node.callee);
      const calleeName = code(file, callee).replace(/\s/g, "");
      if (testing) {
        const subject = asNode(Array.isArray(node.arguments) ? node.arguments[0] : undefined);
        const value = subject?.value;
        if (/^(?:vi|jest)\.mock$|^mock\.module$/.test(calleeName) && typeof value === "string" &&
          (value === "cloudflare:workers" || value.startsWith(".") && seams.test(value))) firstMock ??= node;
        return;
      }
      if (!/^(?:Math\.random|Date\.now)$/.test(calleeName)) return;
      const line = node.loc?.start.line ?? lineAt(file.text, node.start);
      findings.push(finding("TST-02", "P1", file.path, line, "Kernel uses an ambient clock or RNG",
        calleeName + " is called by source under a kernel or simulation path.",
        "Replays and tests can produce different outcomes from the same inputs.",
        "Pass time or a seeded random source into the kernel and include the seed in replay inputs."));
    });
    if (firstMock) mocks.push({ file, node: firstMock });
  }
  const runtimeHelpers = files.filter(file => testPath.test(file.path) && !file.path.endsWith(".d.ts") && realBoundary(file));
  const hasIntegration = runtimeHelpers.some(helper => tests.some(test => {
    if (mocks.some(mock => mock.file === test)) return false;
    if (test === helper) return true;
    const name = helper.path.split("/").at(-1)!.replace(/\.[^.]+$/, "");
    return [...test.text.matchAll(/(?:\bfrom\s*|\bimport\s*\(?\s*)['"](\.[^'"]+)['"]/g)]
      .some(match => match[1].split("/").at(-1)?.replace(/\.[^.]+$/, "") === name);
  }));
  if (mocks.length && !hasIntegration) {
    const { file, node } = mocks[0];
    findings.push(finding("TST-01", "P1", file.path, node.loc?.start.line ?? lineAt(file.text, node.start),
      "Storage or Worker runtime is mocked without integration coverage",
      mocks.length + "/" + Math.max(mocks.length, tests.length) + " test files mock an internal storage or Worker runtime seam. No unmocked runtime test was detected.",
      "Mocked tests can pass while the real schema, runtime bindings, or storage behavior break the exercised path.",
      "Keep the unit tests and add an integration case through the real SQLite or Worker boundary."));
  }
  return findings;
}
