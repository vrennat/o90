import { asNode, code, finding, git, gitDiff, lineAt, migrationPath, nodes, parentOf, shellQuote, testPath, visit,
  type File, type Finding, type GitBase, type JsNode } from "../core";

interface Token { value: string; start: number; end: number; kind: "word" | "string" | "identifier" | "parameter" | "symbol" }
interface Statement { sql: string; tokens: Token[]; offset: number }
interface Table { name: string; strict: boolean; integer: string[]; statement: Statement; file: File }
interface Query { file: File; line: number; sql: string; tokens: Token[] }
interface Database {
  exec(sql: string): void;
  rows(sql: string): Record<string, unknown>[];
  close(): void;
}

const namePattern = /(?:"[^"]+"|`[^`]+`|\[[^\]]+\]|[a-z_][\w$]*)/.source;
const large = /(?:^|_)(?:events?|logs?|snapshots?|telemetry|games?|messages?|sessions?|stories|story)(?:_|$)/i;

function tokenize(sql: string): Token[] {
  const pattern = /--[^\n]*|\/\*[\s\S]*?(?:\*\/|$)|'(?:''|[^'])*'|"(?:""|[^"])*"|`(?:``|[^`])*`|\[[^\]]*\]|\?\d*|[:@$][a-zA-Z_][\w$]*|[a-zA-Z_][\w$]*|\d+(?:\.\d+)?|<>|!=|<=|>=|[^\s]/g;
  const tokens: Token[] = [];
  for (const match of sql.matchAll(pattern)) {
    const value = match[0];
    if (value.startsWith("--") || value.startsWith("/*")) continue;
    const first = value[0];
    const kind = first === "'" ? "string" : ['"', "`", "["].includes(first) ? "identifier" :
      /[?:@$]/.test(first) && (first === "?" || value.length > 1) ? "parameter" :
      /[a-z_]/i.test(first) ? "word" : "symbol";
    tokens.push({ value, start: match.index, end: match.index + value.length, kind });
  }
  return tokens;
}

function sqlStatements(sql: string): Statement[] {
  const all = tokenize(sql);
  const result: Statement[] = [];
  let start = 0;
  let depth = 0;
  let trigger = false;
  function flush(end: number) {
    const slice = all.slice(start, end);
    if (slice.length) result.push({ sql: sql.slice(slice[0].start, slice.at(-1)!.end), tokens: slice, offset: slice[0].start });
    start = end + 1;
    depth = 0;
    trigger = false;
  }
  for (const [i, token] of all.entries()) {
    if (token.kind === "word") {
      const word = token.value.toUpperCase();
      if (word === "TRIGGER" && i - start <= 2 && all[start].value.toUpperCase() === "CREATE") trigger = true;
      if (trigger && (word === "BEGIN" || word === "CASE")) depth++;
      if (trigger && word === "END") depth--;
    }
    if (token.value === ";" && depth <= 0) flush(i);
  }
  flush(all.length);
  return result;
}

function name(value: string): string {
  return value.replace(/^["`\[]|["`\]]$/g, "").toLowerCase();
}

function identifier(value: string): string {
  return '"' + value.replaceAll('"', '""') + '"';
}

function structural(sql: string): string {
  return tokenize(sql).map(token => token.kind === "string" && token.value.toLowerCase() !== "'integer'" ? "?" : token.value).join(" ");
}

function columns(statement: Statement): Token[][] {
  const start = statement.tokens.findIndex(token => token.value === "(");
  if (start < 0) return [];
  const parts: Token[][] = [[]];
  let depth = 0;
  for (const token of statement.tokens.slice(start + 1)) {
    if (token.value === ")" && depth === 0) break;
    if (token.value === "(") depth++;
    if (token.value === ")") depth--;
    if (token.value === "," && depth === 0) parts.push([]);
    else parts.at(-1)!.push(token);
  }
  return parts;
}

function createTable(file: File, statement: Statement): Table | undefined {
  const declaration = new RegExp("^CREATE\\s+TABLE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?(" + namePattern + ")\\s*\\(", "i").exec(structural(statement.sql));
  if (!declaration) return;
  const integer = columns(statement).flatMap(part => part[1]?.value.toUpperCase() === "INTEGER" &&
    !/^INTEGER PRIMARY KEY\b/i.test(part.slice(1).map(token => token.value).join(" ")) ? [name(part[0].value)] : []);
  const strict = /\)\s*(?:WITHOUT\s+ROWID\s*,\s*)?STRICT\b/i.test(structural(statement.sql));
  return { name: name(declaration[1]), strict, integer, statement, file };
}

function checkExpressions(tokens: Token[]): string[] {
  const expressions: string[] = [];
  for (const [i, token] of tokens.entries()) {
    if (token.value.toUpperCase() !== "CHECK" || tokens[i + 1]?.value !== "(") continue;
    let depth = 1;
    let end = i + 2;
    for (; end < tokens.length && depth > 0; end++) {
      if (tokens[end].value === "(") depth++;
      if (tokens[end].value === ")") depth--;
    }
    expressions.push(tokens.slice(i + 2, end - 1).map(item => item.value).join(" "));
  }
  return expressions;
}

function regexEscape(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function columnPattern(column: string): string {
  const escaped = regexEscape(column);
  return "(?:[a-z_]\\w*\\s*\\.\\s*)?(?:\\b" + escaped + "\\b|\"" + escaped + "\"|`" + escaped + "`|\\[" + escaped + "\\])";
}

function hasTypeof(sql: string, col: string, trigger: boolean): boolean {
  const target = "typeof\\s*\\(\\s*" + columnPattern(col) + "\\s*\\)";
  return trigger ? new RegExp(target + "\\s*(?:<>|!=|IS NOT)\\s*'integer'", "i").test(sql)
    : new RegExp(target + "\\s*(?:==?|IS)\\s*'integer'|'integer'\\s*(?:==?|IS)\\s*" + target, "i").test(sql);
}

function rangesColumn(sql: string, col: string): boolean {
  const target = columnPattern(col);
  const comparison = "(?:<=|>=|<|>|BETWEEN\\b)";
  return new RegExp(target + "\\s*" + comparison + "|" + comparison + "\\s*" + target, "i").test(sql);
}

function affinityFindings(schema: { file: File; statements: Statement[] }[]): Finding[] {
  const tables = new Map<string, Table>();
  const triggers = new Map<string, { file: File; statement: Statement; table: string; body: string }>();
  for (const { file, statements } of schema) for (const statement of statements) {
    const table = createTable(file, statement);
    if (table) tables.set(table.name, table);
    const body = structural(statement.sql);
    const drop = new RegExp("^DROP\\s+(TABLE|TRIGGER)\\s+(?:IF\\s+EXISTS\\s+)?(" + namePattern + ")", "i").exec(body);
    if (drop) {
      const dropped = name(drop[2]);
      if (drop[1].toUpperCase() === "TABLE") {
        tables.delete(dropped);
        for (const [key, trigger] of triggers) if (trigger.table === dropped) triggers.delete(key);
      } else triggers.delete(dropped);
    }
    const rename = new RegExp("^ALTER\\s+TABLE\\s+(" + namePattern + ")\\s+RENAME\\s+TO\\s+(" + namePattern + ")", "i").exec(body);
    if (rename) {
      const before = name(rename[1]);
      const after = name(rename[2]);
      const previous = tables.get(before);
      if (previous) {
        tables.delete(before);
        tables.set(after, { ...previous, name: after });
      }
      for (const trigger of triggers.values()) if (trigger.table === before) trigger.table = after;
    }
    const match = new RegExp("^CREATE\\s+(?:TEMP(?:ORARY)?\\s+)?TRIGGER\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?(" +
      namePattern + ")\\s+BEFORE\\s+(?:INSERT|UPDATE)\\b[\\s\\S]*?\\bON\\s+(" + namePattern + ")", "i").exec(body);
    if (match && /\bRAISE\s*\(/i.test(body)) triggers.set(name(match[1]), { file, statement, table: name(match[2]), body });
  }
  const result: Finding[] = [];
  for (const table of tables.values()) {
    if (table.strict) continue;
    const checks = checkExpressions(table.statement.tokens);
    for (const column of table.integer) {
      const tableChecksType = checks.some(check => hasTypeof(check, column, false));
      const related = [...triggers.values()].filter(trigger => trigger.table === table.name);
      const triggerChecksType = related.some(trigger => hasTypeof(trigger.body, column, true));
      if (tableChecksType || triggerChecksType) continue;
      const check = checks.some(expression => rangesColumn(expression, column));
      const trigger = related.find(item => rangesColumn(item.body, column));
      if (!check && !trigger) continue;
      const location = check ? table : trigger!;
      result.push(finding("SQL-02", "P1", location.file.path, lineAt(location.file.text, location.statement.offset),
        "SQLite range invariant permits fractional values", table.name + "." + column + " is INTEGER in a non-STRICT table with a range or ordering check.",
        "SQLite INTEGER affinity can store a fractional REAL such as 0.5, which can pass an otherwise valid range check.",
        "Use a STRICT table or enforce integer storage in the same CHECK or trigger as the invariant."));
    }
  }
  return result;
}

function historical(root: string, base?: GitBase): Finding[] {
  if (!base) return [];
  const change = (comparison: string) => (gitDiff(root, comparison, ["--name-only", "-z", "--diff-filter=MDT"]) ?? "").split("\0");
  const committed = git(root, ["diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--relative", "--name-only", "-z", "--diff-filter=MDT", base.comparison + "...HEAD", "--", "."])?.split("\0") ?? [];
  const files = [...new Set([...committed, ...change(base.comparison)])].filter(file => migrationPath.test(file));
  return files.filter(file => git(root, ["cat-file", "-t", base.commit + ":./" + file])?.trim() === "blob").map(file =>
    finding("SQL-01", "P0", file, 1, "Historical migration was changed",
      "This migration already exists in " + base.ref + " and has a committed or working-tree change.",
      "Environments that already ran the migration retain the old schema, so clean installs and upgrades can diverge.",
      "Restore the historical file and put the schema change in a new migration.",
      "git diff --no-ext-diff --no-textconv --name-status " + base.comparison + " -- " + shellQuote("./" + file)));
}

function sqlTemplates(file: File, tree: JsNode): { queries: Query[]; inserts: JsNode[] } {
  const queries: Query[] = [];
  const inserts: JsNode[] = [];
  visit(tree, node => {
    let sql: string;
    if (node.type === "TemplateLiteral") {
      const quasis = nodes(node.quasis).map(quasi => (quasi.value as { cooked?: string }).cooked ?? "");
      if (/\bINSERT\s+(?:OR\s+\w+\s+)?INTO\b[\s\S]*\bVALUES\s*$/i.test(quasis[0] ?? "") && quasis.length > 1) inserts.push(node);
      sql = quasis.join("?");
    } else if (node.type === "StringLiteral" && typeof node.value === "string") sql = node.value;
    else return;
    if (!/^\s*(?:WITH|SELECT|UPDATE|DELETE)\b/i.test(sql) || !/\bWHERE\b/i.test(sql)) return;
    const statements = sqlStatements(sql);
    if (statements.length !== 1 || !statements[0].tokens.some(token => token.kind === "word" && token.value.toUpperCase() === "WHERE")) return;
    queries.push({ file, line: node.loc?.start.line ?? lineAt(file.text, node.start), sql, tokens: tokenize(sql) });
  });
  return { queries, inserts };
}

function unbounded(file: File, tree: JsNode, inserts: JsNode[]): Finding[] {
  const constants = new Map<string, string>();
  visit(tree, node => {
    const id = asNode(node.id)?.name;
    if (node.type === "VariableDeclarator" && typeof id === "string") constants.set(id, code(file, node.init));
  });
  const limit = (raw: string) => Number(/^\d+$/.test(raw) ? raw : constants.get(raw) ?? NaN);
  return inserts.flatMap(insert => {
    const values = nodes(insert.expressions)[0];
    const valueCode = code(file, values);
    const resolved = constants.get(valueCode) ?? valueCode;
    const mapped = /\b([\w$]+)\s*(?:\.(?:slice|chunk)\s*\([^)]*\))?\s*\.map\s*\([\s\S]*?\.join\s*\(/.exec(resolved);
    if (!mapped) return [];
    const prefix = file.text.slice(insert.start, values.start);
    const params = (resolved.match(/\?/g) ?? []).length ||
      (prefix.match(/\(([^()]+)\)\s*VALUES\s*\$/i)?.[1].split(",").length ?? 1);
    const rows = mapped[1];
    const iterable = constants.get(rows) ?? "";
    const directSlice = /\.slice\s*\(\s*0\s*,\s*(\w+)\s*\)/.exec(resolved + "\n" + iterable);
    const chunkCall = /\b(?:chunk|batch)(?:Array|Rows)?\(\s*\w+\s*,\s*(\w+)\s*\)/i.exec(iterable);
    const chunkIteration = [...file.text.slice(0, insert.start).matchAll(/\b(?:const|let)\s+(\w+)\s+of\s+(?:chunk|batch)(?:Array|Rows)?\(\s*\w+\s*,\s*(\w+)\s*\)/gi)]
      .find(match => match[1] === rows);
    const indexedSlice = /\.slice\s*\(\s*(\w+)\s*,\s*\1\s*\+\s*(\w+)\s*\)/.exec(iterable);
    const batch = limit(directSlice?.[1] ?? chunkCall?.[1] ?? chunkIteration?.[2] ?? indexedSlice?.[2] ?? "");
    if (batch > 0 && batch * params <= 100) return [];
    return [finding("SQL-03", "P1", file.path, insert.loc?.start.line ?? lineAt(file.text, insert.start),
      "Dynamic D1 insert can exceed the bind limit", "This VALUES clause expands a row collection without a demonstrated bound of 100 parameters per statement.",
      "D1 rejects the statement once the collection creates more than 100 bound parameters.",
      "Derive a safe batch size from the number of bound columns and prepare one statement per batch.")];
  });
}

async function memoryDb(): Promise<Database | undefined> {
  try {
    if (process.versions.bun) {
      const { Database } = await import("bun:sqlite");
      const db = new Database(":memory:");
      return { exec: sql => db.run(sql), rows: sql => db.query(sql).all() as Record<string, unknown>[], close: () => db.close() };
    }
    const { DatabaseSync } = await import("node:sqlite");
    const db = new DatabaseSync(":memory:", { allowExtension: false, enableForeignKeyConstraints: false });
    return { exec: sql => db.exec(sql), rows: sql => db.prepare(sql).all(), close: () => db.close() };
  } catch { /* SQLite is unavailable on this runtime. */ }
}

function migrationScope(path: string): string {
  return /^(.*?)(?:\/|^)(?:migrations|drizzle)\//i.exec(path)?.[1] ?? "";
}

function ordered(files: File[], root: string, all: File[]): File[] {
  const journal = all.find(file => file.path === [root, "drizzle/meta/_journal.json"].filter(Boolean).join("/"));
  if (journal) {
    try {
      const entries: unknown = JSON.parse(journal.text).entries;
      if (Array.isArray(entries)) {
        const order = entries.map(entry => String(entry.tag) + ".sql");
        return [...files].sort((a, b) => {
          const get = (file: File) => { const index = order.indexOf(file.path.split("/").at(-1)!); return index < 0 ? Infinity : index; };
          return get(a) - get(b) || a.path.localeCompare(b.path, "en", { numeric: true });
        });
      }
    } catch { /* Fall back to ordered migration filenames. */ }
  }
  return [...files].sort((a, b) => a.path.localeCompare(b.path, "en", { numeric: true }));
}

function schemaStatement(statement: Statement): boolean {
  const query = structural(statement.sql);
  if (/\b(?:load_extension|writefile|readfile|fts3_tokenizer)\s*\(/i.test(query)) return false;
  if (/^CREATE\s+TABLE\b/i.test(query) && /\bAS\s+(?:WITH|SELECT)\b/i.test(query)) return false;
  return /^(?:CREATE\s+(?:UNIQUE\s+)?(?:TABLE|INDEX|VIEW|TRIGGER)|DROP\s+(?:TABLE|INDEX|VIEW|TRIGGER)|ALTER\s+TABLE)\b/i.test(query);
}

function queryPlanInput(query: Query): string {
  let output = "";
  let cursor = 0;
  for (const token of query.tokens) {
    if (token.kind !== "parameter") continue;
    output += query.sql.slice(cursor, token.start) + "NULL";
    cursor = token.end;
  }
  return output + query.sql.slice(cursor);
}

function planFindings(db: Database, query: Query): Finding[] {
  const where = /\bWHERE\b([\s\S]*?)(?:\b(?:GROUP\s+BY|ORDER\s+BY|RETURNING|LIMIT|UNION)\b|$)/i.exec(structural(query.sql))?.[1] ?? "";
  if (!where) return [];
  const querySql = structural(query.sql);
  const refs = [...querySql.matchAll(new RegExp("\\b(?:FROM|JOIN|UPDATE)\\s+(" + namePattern + ")(?:\\s+(?:AS\\s+)?(" + namePattern + "))?", "gi"))];
  const alias = new Map(refs.map(ref => [ref[2] && !/^(?:WHERE|JOIN|INNER|LEFT|RIGHT|CROSS|SET|ON|ORDER|GROUP|LIMIT)$/i.test(ref[2]) ? name(ref[2]) : name(ref[1]), name(ref[1])]));
  const result: Finding[] = [];
  for (const row of db.rows("EXPLAIN QUERY PLAN " + queryPlanInput(query))) {
    const scan = /^SCAN\s+(?:TABLE\s+)?([\w$]+)$/i.exec(String(row.detail));
    if (!scan) continue;
    const table = alias.get(name(scan[1])) ?? name(scan[1]);
    const indexes = db.rows("PRAGMA index_list(" + identifier(table) + ")");
    if (!large.test(table) && !indexes.length) continue;
    const fields = db.rows("PRAGMA table_info(" + identifier(table) + ")");
    const hasFilter = fields.some(field => {
      const col = regexEscape(String(field.name));
      const qualifier = "[:\\w.\"]";
      const qualified = new RegExp("\\b" + regexEscape(scan[1]) + "\\s*\\.\\s*\"?" + col + "\"?\\b", "i").test(where);
      const unqualified = new RegExp("(?:^|[^" + qualifier.slice(1, -1) + "])\"?" + col + "\"?(?=\\W|$)", "i").test(where);
      return qualified || alias.size <= 1 && unqualified;
    });
    if (!hasFilter) continue;
    result.push(finding("SQL-04", "P1", query.file.path, query.line, "SQLite query plan scans a filtered table",
      "EXPLAIN QUERY PLAN reports SCAN " + table + " against the replayed migration schema.",
      "SQLite can visit every row to return matching records, and work grows with the table.",
      "Align the filter and index leading columns, then re-check the query plan on the migrated schema."));
  }
  return result;
}

function nonSargable(query: Query): Finding | undefined {
  const sql = structural(query.sql);
  const where = /\bWHERE\b([\s\S]*?)(?:\b(?:GROUP\s+BY|ORDER\s+BY|RETURNING|LIMIT)\b|$)/i.exec(sql)?.[1] ?? "";
  const col = "(?!(?:CURRENT_DATE|CURRENT_TIMESTAMP|NULL|TRUE|FALSE)\\b)(?:" + namePattern + "\\s*\\.\\s*)?" + namePattern;
  const fn = new RegExp("\\b(?:DATE\\s*\\(\\s*" + col + "|STRFTIME\\s*\\(\\s*\\?\\s*,\\s*" + col + ")\\s*(?=[,)])", "i").exec(where);
  if (fn) return finding("SQL-04", "P1", query.file.path, query.line, "Date function wraps a filter column",
    "A WHERE predicate passes a column to " + (/^DATE/i.test(fn[0]) ? "DATE" : "STRFTIME") + ".",
    "An ordinary index on the column cannot serve the transformation as a range lookup.",
    "Calculate the temporal bounds before the query and compare the raw indexed column, or use a matching expression index.");
}

export async function scanSqlite(root: string, files: File[], ast: Map<string, JsNode>, hasD1: boolean, base?: GitBase) {
  const findings = historical(root, base);
  const notes: string[] = [];
  const groups = new Map<string, File[]>();
  for (const file of files.filter(file => migrationPath.test(file.path))) {
    const group = migrationScope(file.path);
    if (!groups.has(group)) groups.set(group, []);
    groups.get(group)!.push(file);
  }
  const queries: Query[] = [];
  for (const file of files) {
    const tree = ast.get(file.path);
    if (!tree || testPath.test(file.path) || !/\b(?:WHERE|VALUES)\b/i.test(file.text)) continue;
    const extracted = sqlTemplates(file, tree);
    queries.push(...extracted.queries);
    if (hasD1) findings.push(...unbounded(file, tree, extracted.inserts));
  }

  const staticallyFlagged = new Set<Query>();
  for (const query of queries) {
    const item = nonSargable(query);
    if (item) {
      findings.push(item);
      staticallyFlagged.add(query);
    }
  }
  const ancestors = [...groups.keys()].sort((a, b) => b.length - a.length);
  for (const [group, migrations] of groups) {
    const schema = ordered(migrations, group, files).map(file => ({ file, statements: sqlStatements(file.text) }));
    findings.push(...affinityFindings(schema));
    const scope = group.replace(/(?:^|\/)Store$/i, "");
    const local = queries.filter(query => !staticallyFlagged.has(query) && (ancestors.find(candidate => {
      const prefix = candidate.replace(/(?:^|\/)Store$/i, "");
      return !prefix || query.file.path.startsWith(prefix + "/");
    }) ?? (groups.size === 1 ? group : undefined)) === group);
    if (!local.length) continue;
    const db = await memoryDb();
    if (!db) {
      notes.push("SQLite query-plan checks are unavailable on this runtime.");
      break;
    }
    try {
      db.exec("PRAGMA foreign_keys=OFF; PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;");
      let failures = 0;
      let triggerFailures = 0;
      for (const migration of schema) for (const statement of migration.statements) {
        if (!schemaStatement(statement)) continue;
        try { db.exec(statement.sql); }
        catch {
          if (/^CREATE\s+TRIGGER\b/i.test(structural(statement.sql))) triggerFailures++;
          else failures++;
        }
      }
      if (triggerFailures) {
        notes.push("Query plans for " + (scope || "repository root") + " exclude " + triggerFailures + " trigger definitions that could not be replayed.");
      }
      if (failures) {
        notes.push("Skipped query plans for " + (scope || "repository root") + " because " + failures + " schema statements could not be replayed.");
        continue;
      }
      for (const query of local) {
        try { findings.push(...planFindings(db, query)); }
        catch { /* Dynamic SQL and unsupported functions may not prepare against the snapshot. */ }
      }
    } finally { db.close(); }
  }
  return { findings, notes };
}
