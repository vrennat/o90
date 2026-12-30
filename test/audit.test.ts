import { afterEach, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import type { Report } from "../src/report";

const temporary: string[] = [];
const cli = join(import.meta.dir, "../bin/o90.ts");

function fixture(files: Record<string, string> = {}): string {
  const root = realpathSync(mkdtempSync(join(import.meta.dir, "../.test-")));
  temporary.push(root);
  for (const [path, text] of Object.entries(files)) write(root, path, text);
  return root;
}

function write(root: string, path: string, text: string) {
  const file = join(root, path);
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, text);
}

function repo(root: string) {
  command(root, "init", "-b", "main");
  command(root, "config", "user.email", "o90-fixture@example.invalid");
  command(root, "config", "user.name", "o90 fixture");
  commit(root);
}

function command(root: string, ...args: string[]) {
  const result = spawnSync("git", args, { cwd: root, stdio: "ignore" });
  if (result.status !== 0) throw new Error("Git fixture command failed: " + args[0]);
}

function commit(root: string) {
  command(root, "add", "-A");
  command(root, "commit", "-m", "test: seed audit fixture");
}

function run(root: string, args: string[], env = process.env) {
  return spawnSync(process.execPath, [cli, root, ...args], { encoding: "utf8", env });
}

function audit(root: string, args: string[] = [], env = process.env): Report {
  const result = run(root, ["--fast", "--json", "--no-html", "--fail-on", "never", ...args], env);
  expect(result.status).toBe(0);
  if (!result.stdout) throw new Error("Audit fixture did not produce JSON");
  return JSON.parse(result.stdout);
}

function rule(report: Report, id: string) {
  return report.findings.filter(item => item.ruleId === id);
}

const project = '{"main":"src/worker.ts","d1_databases":[{"binding":"DB","database_id":"production-d1"}]}';

afterEach(() => {
  for (const root of temporary.splice(0)) rmSync(root, { force: true, recursive: true });
});

test("CF-01 redacts a real-looking credential in terminal, JSON, and HTML", () => {
  const secret = ["sk", "live", "SUPER", "SECRET", "123456"].join("_");
  const marker = ["SUPER", "SECRET"].join("_");
  const root = fixture({
    "wrangler.toml": '[vars]\nPAYMENT_API_KEY = "' + secret + '"\nSAMPLE_PASSWORD = "replace-me"\nPLAN = "Basic tier"\nAUTH_MODE = "Basic auth"\n',
    "node_modules/sample/wrangler.toml": '[vars]\nSERVICE_SECRET = "never-scanned"\n',
    ".claude/worktrees/example/wrangler.toml": '[vars]\nSERVICE_SECRET = "never-scanned"\n',
  });
  const terminal = run(root, ["--fast"]);
  expect(terminal.status).toBe(1);
  const json = run(root, ["--fast", "--json", "--no-html"]);
  expect(json.status).toBe(1);
  const report = JSON.parse(json.stdout) as Report;
  expect(rule(report, "CF-01")).toHaveLength(1);
  expect(rule(report, "CF-01")[0].line).toBe(2);
  const html = readFileSync(join(root, ".o90", "report.html"), "utf8");
  for (const output of [terminal.stdout, json.stdout, html]) {
    expect(output.includes(marker)).toBe(false);
    expect(output.includes("[REDACTED len=" + secret.length + "]")).toBe(true);
  }
  expect(terminal.stderr.includes(marker) || json.stderr.includes(marker)).toBe(false);
});

test("CF-02 compares D1, KV and R2 resource identities across Wrangler formats", () => {
  const root = fixture({
    "wrangler.jsonc": `{
      // The slash characters inside these strings are data.
      "vars": {"PUBLIC_URL": "https://example.invalid/a/*b*/",},
      "d1_databases": [{"binding":"DB","database_id":"shared-d1"}],
      "kv_namespaces": [{"binding":"CACHE","id":"shared-kv"}],
      "r2_buckets": [{"binding":"ASSETS","bucket_name":"shared-r2"}],
      "env": {"dev": {"d1_databases":[{"binding":"DB","database_id":"isolated"}]}},
    }`,
    "wrangler.staging.toml": `[[d1_databases]]
binding = "DB"
database_id = "shared-d1"
[[kv_namespaces]]
binding = "CACHE"
id = "shared-kv"
[[r2_buckets]]
binding = "ASSETS"
bucket_name = "shared-r2"
`,
    "subproject/wrangler.preview.toml": '[[r2_buckets]]\nbinding="ASSETS"\nbucket_name="shared-r2"\n',
  });
  const checks = rule(audit(root), "CF-02");
  expect(checks).toHaveLength(3);
  expect(checks.every(item => item.file === "wrangler.staging.toml")).toBe(true);
});

test("CF-01 locates a quoted bracket key and recognizes credentials by value", () => {
  const root = fixture({
    "wrangler.toml": [
      '[vars]',
      '"TOKEN[" = "sample-violet"',
      'ENDPOINT = "nats://:sample-amber@example.invalid"',
      'PAYLOAD = "whsec_sample-forest"',
      'MAX_TOKENS = "4096"',
      'TOKEN_COUNT = "active"',
      'TOKEN_LIMIT = "default"',
      'PUBLIC_URL = "https://example.invalid"',
    ].join("\n"),
  });
  const report = audit(root);
  expect(rule(report, "CF-01").map(item => item.line)).toEqual([2, 3, 4]);
  expect(JSON.stringify(report)).not.toMatch(/sample-(?:violet|amber|forest)/);
});

test("CF-03 distinguishes missing bindings, documented secrets, and guarded comparisons", () => {
  const root = fixture({
    "wrangler.json": project,
    ".dev.vars.example": "KNOWN_SECRET=\n",
    "worker-configuration.d.ts": "interface Env {\n  GENERATED_BINDING: string;\n}\n",
    "src/worker.ts": [
      "export function unsafe(req, env) {",
      '  return req.headers.get("authorization") === ' + '`Bearer ${env.AUTH_TOKEN}`' + ';',
      "}",
      "export function guarded(req, env) {",
      "  if (!env.KNOWN_SECRET) return false;",
      '  return req.headers.get("authorization") === ' + '`Bearer ${env.KNOWN_SECRET}`' + ';',
      "}",
      "export function read(env) { return [env.MISSING_BINDING.get(), env.GENERATED_BINDING, env.FEATURE_FLAG ?? false]; }",
    ].join("\n"),
    "other/server.ts": "export const other = (env) => env.UNRELATED;",
  });
  const items = rule(audit(root), "CF-03");
  expect(items.map(item => item.severity)).toEqual(["P0", "P1"]);
  expect(items[0].line).toBe(2);
  expect(items[1].evidence.includes("MISSING_BINDING")).toBe(true);
});

test("CF-04 recognizes only every-minute cron schedules and identifies bound storage", () => {
  const root = fixture({
    "wrangler.toml": 'main="src/worker.ts"\n[triggers]\ncrons=["*/1 * * * *"]\n[[d1_databases]]\nbinding="DB"\ndatabase_id="prod"\n[env.dev.triggers]\ncrons=["*/5 * * * *"]\n',
    "src/worker.ts": 'export default { scheduled(event, env) { return env.DB.prepare("SELECT 1"); } };',
  });
  const items = rule(audit(root), "CF-04");
  expect(items).toHaveLength(1);
  expect(items[0].evidence.includes("43,200/mo")).toBe(true);
  expect(items[0].evidence.includes("directly uses D1 or R2")).toBe(true);
});

test("CF-05 uses only live metadata, handles unavailable CLIs, and honors secret names", () => {
  const root = fixture({ "wrangler.json": project, "src/worker.ts": "export const get = (env) => env.DEPLOY_TOKEN;" });
  repo(root);
  write(root, "tools/wrangler", `#!/bin/sh
case "$1 $2" in
  "secret list") echo '[{"name":"DEPLOY_TOKEN"}]' ;;
  "deployments list") echo '[{"created_on":"2020-01-01T00:00:00.000Z"}]' ;;
  *) exit 23 ;;
esac
`);
  const fake = join(root, "tools/wrangler");
  expect(spawnSync("chmod", ["+x", fake]).status).toBe(0);
  const env = { ...process.env, PATH: join(root, "tools") + ":" + process.env.PATH };
  expect(rule(audit(root, [], env), "CF-05")).toHaveLength(0);
  const report = audit(root, ["--live"], env);
  expect(rule(report, "CF-05")).toHaveLength(1);
  expect(rule(report, "CF-03")).toHaveLength(0);
  const offline = audit(root, ["--live"], { ...process.env, PATH: join(root, "missing") });
  expect(rule(offline, "CF-05")).toHaveLength(0);
  expect(offline.notes.some(note => note.includes("unavailable"))).toBe(true);
});

test("SQL-01 catches committed modifications and working-tree deletions of historical migrations", () => {
  const root = fixture({
    "migrations/0001.sql": "CREATE TABLE sample (id INTEGER);",
    "drizzle/0001.sql": "CREATE TABLE older (id INTEGER);",
  });
  repo(root);
  command(root, "checkout", "-b", "feature");
  write(root, "migrations/0001.sql", "CREATE TABLE sample (id INTEGER NOT NULL);");
  write(root, "migrations/0002.sql", "CREATE INDEX sample_id ON sample(id);");
  commit(root);
  rmSync(join(root, "drizzle/0001.sql"));
  const items = rule(audit(root, ["--base", "main"]), "SQL-01");
  expect(items.map(item => item.file)).toEqual(["drizzle/0001.sql", "migrations/0001.sql"]);
});

test("SQL-01 accepts only a whole migration history moved unchanged", () => {
  const first = "CREATE TABLE sample (id INTEGER);";
  const second = "CREATE INDEX sample_id ON sample(id);";
  const moves = (change: (root: string) => void, uncommitted?: (root: string) => void) => {
    const root = fixture({ "apps/old/migrations/0001.sql": first, "apps/old/migrations/0002.sql": second,
      "apps/other/migrations/0001.sql": "CREATE TABLE other (id INTEGER);" });
    repo(root);
    command(root, "checkout", "-b", "feature");
    change(root);
    commit(root);
    uncommitted?.(root);
    return rule(audit(root, ["--base", "main"]), "SQL-01").map(item => item.file);
  };
  const move = (root: string, from: string, to: string) => {
    write(root, to, readFileSync(join(root, from), "utf8"));
    rmSync(join(root, from));
  };
  const old = ["apps/old/migrations/0001.sql", "apps/old/migrations/0002.sql"];
  const whole = (root: string) => { for (const path of old) move(root, path, path.replace("old", "new")); };
  expect(moves(root => { whole(root); write(root, "apps/new/migrations/0003.sql", "SELECT 1;"); })).toEqual([]);
  // Edited in the same commit, or afterwards in the working tree.
  expect(moves(root => { whole(root); write(root, "apps/new/migrations/0002.sql", second + " SELECT 1;"); })).toEqual(old);
  expect(moves(whole, root => write(root, "apps/new/migrations/0002.sql", "SELECT 1;"))).toEqual(old);
  // A partial move, a new name, an archive folder, and a move into another history.
  expect(moves(root => move(root, old[0], "apps/new/migrations/0001.sql"))).toEqual([old[0]]);
  expect(moves(root => move(root, old[0], "apps/old/migrations/0003.sql"))).toEqual([old[0]]);
  expect(moves(root => { for (const path of old) move(root, path, path.replace("migrations", "archive")); })).toEqual(old);
  expect(moves(root => { move(root, old[0], "apps/other/migrations/0008.sql"); move(root, old[1], "apps/other/migrations/0002.sql"); })).toEqual(old);
});

test("SQL-02 flags integer affinity in range checks and conditional triggers", () => {
  const root = fixture({
    "migrations/0001.sql": `
      CREATE TABLE bad_check (n INTEGER CHECK (n BETWEEN 0 AND 8));
      CREATE TABLE good_check (n INTEGER CHECK (typeof(n) = 'integer' AND n >= 0));
      CREATE TABLE strict_check (n INTEGER CHECK (n >= 0)) STRICT;
      CREATE TABLE bad_trigger (n INTEGER);
      CREATE TRIGGER range_guard BEFORE INSERT ON bad_trigger WHEN NEW.n < 0 BEGIN
        SELECT RAISE(ABORT, 'outside range');
      END;
      CREATE TABLE good_trigger (n INTEGER);
      CREATE TRIGGER type_guard BEFORE UPDATE ON good_trigger WHEN
        typeof(NEW.n) <> 'integer' OR NEW.n < 0 BEGIN SELECT RAISE(ABORT, 'invalid'); END;
      CREATE TABLE replaced (n INTEGER CHECK (n > 0));
      CREATE TABLE replacement (n INTEGER CHECK (n > 0)) STRICT;
      DROP TABLE replaced;
      ALTER TABLE replacement RENAME TO replaced;
    `,
  });
  const items = rule(audit(root), "SQL-02");
  expect(items).toHaveLength(2);
  expect(items.map(item => item.evidence.split(" ")[0])).toEqual(["bad_check.n", "bad_trigger.n"]);
});

test("SQL-03 counts a bounded batch by parameters per row", () => {
  const root = fixture({
    "wrangler.json": project,
    "src/worker.ts": [
      'export const unbounded = rows => `INSERT INTO events (id, t) VALUES ${rows.map(() => "(?, ?)").join(",")}`;',
      'export const bounded = rows => `INSERT INTO events (id, t) VALUES ${rows.slice(0, 50).map(() => "(?, ?)").join(",")}`;',
      'export const stillTooLarge = rows => `INSERT INTO events (id, t) VALUES ${rows.slice(0, 51).map(() => "(?, ?)").join(",")}`;',
      'export const single = "INSERT INTO events (id, t) VALUES (?, ?)";',
    ].join("\n"),
  });
  expect(rule(audit(root), "SQL-03").map(item => item.line)).toEqual([1, 3]);
  rmSync(join(root, "wrangler.json"));
  expect(rule(audit(root), "SQL-03")).toHaveLength(0);
});

test("SQL-04 runs a real SQLite planner and catches column transforms", () => {
  const root = fixture({
    "migrations/0001.sql": "CREATE TABLE events (id INTEGER PRIMARY KEY, t INTEGER, ts INTEGER); CREATE TABLE settings (v TEXT);",
    "migrations/0002.sql": [
      "CREATE INDEX event_ts ON events(ts);",
      "CREATE TRIGGER external_schema_trigger BEFORE INSERT ON external_table BEGIN SELECT 1; END;",
    ].join("\n"),
    "src/queries.ts": [
      'export const scanned = "SELECT * FROM events WHERE t >= ?";',
      'export const indexed = "SELECT * FROM events WHERE ts >= ?";',
      'export const settings = "SELECT * FROM settings";',
      'export const date = "DELETE FROM events WHERE DATE(ts, \'unixepoch\') < ?";',
      'export const strftime = "SELECT * FROM events WHERE STRFTIME(\'%Y\', ts) = ?";',
      'export const constant = "SELECT * FROM events WHERE ts < DATE(\'now\')";',
    ].join("\n"),
  });
  const items = rule(audit(root), "SQL-04");
  expect(items.map(item => item.line)).toEqual([1, 4, 5]);
  expect(items[0].evidence.includes("EXPLAIN QUERY PLAN reports SCAN events")).toBe(true);
  write(root, "migrations/0003.sql", "CREATE INDEX event_t ON events(t);");
  expect(rule(audit(root), "SQL-04").map(item => item.line)).toEqual([4, 5]);
});

test("SQLite replays triggers with keyword identifiers and CASE expressions", () => {
  const root = fixture({
    "migrations/0001.sql": `
      CREATE TABLE begin (begin INTEGER, end INTEGER);
      CREATE TRIGGER IF NOT EXISTS begin BEFORE UPDATE OF end, begin ON begin
        WHEN NEW.end < 0 BEGIN
        SELECT CASE WHEN OLD.end = 0 THEN NEW.begin ELSE 0 END;
        SELECT RAISE(ABORT, 'outside range');
      END;
      CREATE TRIGGER end BEFORE UPDATE ON begin WHEN NEW.begin = 0 BEGIN
        SELECT 'quoted END; ATTACH';
        SELECT NEW.end;
        SELECT NEW.begin + OLD.begin;
      END;
      CREATE TRIGGER nested BEFORE UPDATE ON begin
        WHEN EXISTS(SELECT begin FROM begin) AND NEW.begin < 0 BEGIN
        SELECT RAISE(ABORT, 'outside range');
      END;
      DROP TRIGGER nested;
      CREATE TABLE events (n INTEGER CHECK (n >= 0));
    `,
    "src/queries.ts": 'export const scanned = "SELECT * FROM events WHERE n >= ?";',
  });
  const report = audit(root);
  expect(rule(report, "SQL-02").map(item => item.evidence.split(" ")[0])).toEqual(["begin.end", "events.n"]);
  expect(rule(report, "SQL-04")).toHaveLength(1);
  expect(report.notes).not.toContainEqual(expect.stringContaining("could not be replayed"));
});

test("SQLite replays FTS5 and skips unsupported schema statements", () => {
  const root = fixture({
    "migrations/0001.sql": `
      ATTACH ':memory:' AS sample;
      CREATE VIRTUAL TABLE IF NOT EXISTS events_search USING fts5(body);
      CREATE TABLE events_from_values AS VALUES (1);
      CREATE TABLE events (n INTEGER);
      ALTER TABLE events ADD COLUMN grade INTEGER CHECK (grade >= 0);
      CREATE TRIGGER ignored AFTER INSERT ON events BEGIN
        ATTACH ':memory:' AS secondary;
      END;
      CREATE TRIGGER unsupported AFTER INSERT ON events BEGIN
        REPLACE INTO events(n) VALUES (1);
      END;
    `,
    "src/queries.ts": [
      'export const scanned = "SELECT * FROM events_search_content WHERE c0 = ?";',
      'export const unattached = "SELECT * FROM sample.events WHERE n >= ?";',
      'export const fromValues = "SELECT * FROM events_from_values WHERE column1 >= ?";',
    ].join("\n"),
  });
  const report = audit(root);
  expect(rule(report, "SQL-04").map(item => item.line)).toEqual([1]);
  expect(report.notes).not.toContainEqual(expect.stringContaining("could not be replayed"));
});

test("TST-01 counts mocked seam files and recognizes actual integration fixtures", () => {
  const root = fixture({
    "src/clock.test.ts": 'vi.mock("date-library");',
    "src/routes.test.ts": 'vi.mock("./db"); jest.mock("cloudflare:workers");',
    "src/adapter.test.ts": 'mock.module("./storage/client", () => ({}));',
  });
  const items = rule(audit(root), "TST-01");
  expect(items).toHaveLength(1);
  expect(items[0].evidence.startsWith("2/3 ")).toBe(true);
  write(root, "test/actual.test.ts", 'import { Database } from "bun:sqlite"; const db = new Database(":memory:"); db.run("SELECT 1");');
  expect(rule(audit(root), "TST-01")).toHaveLength(0);
});

test("TST-02 flags ambient nondeterminism only in kernel or simulation source", () => {
  const root = fixture({
    "packages/kernel/src/play.ts": "export const time = () => Date.now();",
    "src/simulation/seed.ts": "export const rng = () => Math.random();",
    "src/sim/play.test.ts": "export const mockTime = () => Date.now();",
    "src/utility.ts": "export const time = () => Date.now();",
    "src/kernel/quiet.ts": '// Date.now()\nexport const fixed = "Math.random()";',
  });
  expect(rule(audit(root), "TST-02").map(item => item.file)).toEqual(["packages/kernel/src/play.ts", "src/simulation/seed.ts"]);
});

test("TST-03 inventories only meaningful large code deletions", () => {
  const padding = "// Deleted implementation line\n".repeat(103);
  const root = fixture({
    "src/routes/game/+server.ts": "export function POST() {}\n" + padding,
    "src/engine.test.ts": "test('case', () => {});\n",
    "src/public.ts": "export const obsolete = 1;\nexport const kept = 2;",
    "bun.lock": padding,
  });
  repo(root);
  rmSync(join(root, "bun.lock"));
  expect(rule(audit(root), "TST-03")).toHaveLength(0);
  rmSync(join(root, "src/routes/game/+server.ts"));
  rmSync(join(root, "src/engine.test.ts"));
  write(root, "src/public.ts", "export const kept = 2;");
  const items = rule(audit(root), "TST-03");
  expect(items).toHaveLength(1);
  for (const part of ["src/routes/game/+server.ts", "src/engine.test.ts", "src/public.ts#obsolete"]) {
    expect(items[0].evidence.includes(part)).toBe(true);
  }
});

test("TST-03 ignores exact moves that keep their role", () => {
  const padding = "// Implementation line\n".repeat(103);
  const contents = {
    "apps/old/src/routes/game/+server.ts": "export function POST() {}\n" + padding,
    "apps/old/src/engine.test.ts": "test('case', () => {});\n" + padding,
    "apps/old/src/public.ts": "export const kept = 1;\n" + padding,
  };
  const moved = (rename: (path: string) => string, edit = "") => {
    const root = fixture(contents);
    repo(root);
    for (const [path, text] of Object.entries(contents)) {
      rmSync(join(root, path));
      write(root, rename(path), text + edit);
    }
    command(root, "add", "-A");
    return rule(audit(root), "TST-03").map(item => item.evidence).join();
  };
  expect(moved(path => path.replace("old", "new"))).toBe("");
  expect(moved(path => path.replace("old", "new"), "// edited\n")).toContain("engine.test.ts");
  expect(moved(path => path.replace("old", "new").replace("game", "play"))).toContain("routes/game/+server.ts");
  expect(moved(path => path.replace("old", "new").replace(".test.ts", ".ts"))).toContain("engine.test.ts");
  expect(moved(path => path.replace("old", "new") + ".bak")).toContain("public.ts#kept");
});

test("PLT-01 distinguishes swallowed writes from propagated storage errors", () => {
  const root = fixture({
    "workers/handler.ts": [
      'async function silent() { await this.ctx.storage.put("a", 1).catch(() => {}); }',
      'async function swallowed() { try { await this.storage.put("a", 1); } catch (e) { console.log(e); } }',
      'async function rethrow() { try { await this.storage.put("a", 1); } catch (e) { throw e; } }',
      'async function status() { try { await this.storage.put("a", 1); } catch { return new Response("", { status: 500 }); } }',
    ].join("\n"),
  });
  expect(rule(audit(root), "PLT-01").map(item => item.line)).toEqual([1, 2]);
});

test("PLT-02 distinguishes unbounded external fetch calls from bounded and local calls", () => {
  const root = fixture({
    "workers/handler.ts": [
      "const url = 'https://example.invalid/health';",
      "export const missing = () => fetch(url);",
      "const options = { signal: AbortSignal.timeout(500) };",
      "export const bounded = () => fetch(url, options);",
      "export const direct = () => fetch('https://example.invalid', { signal: AbortSignal.timeout(500) });",
      "export const internal = () => fetch('/api/state');",
    ].join("\n"),
    "src/client.ts": "export const browser = () => fetch('https://example.invalid/');",
  });
  expect(rule(audit(root), "PLT-02").map(item => item.line)).toEqual([2]);
});

test("report paths and failure thresholds do not write to the audited root", () => {
  const root = fixture({ "workers/handler.ts": "export const outbound = () => fetch('https://example.invalid');" });
  const reportDir = fixture();
  expect(run(root, ["--fast", "--no-html", "--fail-on", "p1"]).status).toBe(0);
  expect(run(root, ["--fast", "--report-dir", reportDir, "--fail-on", "p2"]).status).toBe(1);
  expect(existsSync(join(root, ".o90"))).toBe(false);
  expect(existsSync(join(reportDir, "report.html"))).toBe(true);
});

test("HTML refuses symlinks in default and explicit output paths", () => {
  const root = fixture();
  const outside = fixture({ "original.html": "original" });
  symlinkSync(outside, join(root, ".o90"), "dir");
  symlinkSync(root, join(outside, "alias"), "dir");
  expect(audit(root, ["--html"]).notes).toContainEqual(expect.stringContaining("symlink"));
  expect(audit(root, ["--html", join(root, ".o90", "nested", "report.html")]).notes)
    .toContainEqual(expect.stringContaining("symlink"));
  expect(audit(root, ["--html", join(outside, "alias", ".o90", "report.html")]).notes)
    .toContainEqual(expect.stringContaining("symlink"));
  const alternateCase = join(dirname(root), basename(root).toUpperCase());
  if (existsSync(alternateCase)) {
    expect(audit(root, ["--html", join(alternateCase, ".o90", "report.html")]).notes)
      .toContainEqual(expect.stringContaining("symlink"));
  }
  expect(existsSync(join(outside, "nested"))).toBe(false);
  expect(existsSync(join(outside, "report.html"))).toBe(false);
  rmSync(join(root, ".o90"));
  mkdirSync(join(root, ".o90"));
  symlinkSync(join(outside, "original.html"), join(root, ".o90", "report.html"));
  expect(audit(root, ["--html"]).notes).toContainEqual(expect.stringContaining("symlink"));
  expect(readFileSync(join(outside, "original.html"), "utf8")).toBe("original");
  expect(realpathSync(join(root, ".o90", "report.html"))).toBe(join(outside, "original.html"));
});

test("verification commands preserve quoted paths and omit unsafe file arguments", () => {
  const quoted = "workers/it's.ts";
  const secretPath = "workers/sample-indigo.ts";
  const controlPath = "workers/tab\tname.ts";
  const handler = "export const outbound = () => fetch('https://example.invalid');";
  const root = fixture({
    [quoted]: handler,
    [secretPath]: handler,
    [controlPath]: handler,
    "wrangler.json": JSON.stringify({ vars: { TOKEN: "sample-indigo", LEGACY_SECRET: "it'\\''s" } }),
  });
  const items = rule(audit(root), "PLT-02");
  const command = items.find(item => item.file === quoted)!.verifyCommand;
  expect(command).toBe("sed -n '1p' './workers/it'\\''s.ts'");
  expect(spawnSync("/bin/sh", ["-c", command], { cwd: root, encoding: "utf8" }).stdout.trim()).toBe(handler);
  for (const file of ["workers/[REDACTED len=13].ts", controlPath]) {
    expect(items.find(item => item.file === file)?.verifyCommand).toBe("");
  }
});

test("verifier passes only allowlisted environment and disables non-text features", () => {
  const root = fixture({
    "tools/codex": `#!/bin/sh
test "$CODEX_HOME" = sample-config || exit 1
test "$NO_COLOR" = 1 || exit 1
test "${"$"}{O90_SAMPLE_PRIVATE+x}" != x || exit 1
test "${"$"}{CLOUDFLARE_API_TOKEN+x}" != x || exit 1
test "${"$"}{SSL_CERT_FILE+x}" != x || exit 1
args=" $* "
for feature in view_image multi_agent multi_agent_v2 code_mode_host image_generation goals plugins apps hooks browser_use computer_use memories shell_tool skill_search; do
  case "$args" in *" --disable $feature "*) ;; *) exit 1 ;; esac
done
/bin/cat >/dev/null
echo '{"findings":[]}'
`,
  });
  chmodSync(join(root, "tools/codex"), 0o700);
  const result = run(root, ["--provider", "codex", "--json", "--no-html"], {
    ...process.env, PATH: join(root, "tools"), CODEX_HOME: "sample-config", NO_COLOR: "0",
    O90_SAMPLE_PRIVATE: "sample-private", CLOUDFLARE_API_TOKEN: "sample-token", SSL_CERT_FILE: "sample-cert",
  });
  expect(result.status).toBe(0);
  expect(JSON.parse(result.stdout).provider).toBe("codex");
});
