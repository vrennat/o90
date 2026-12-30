import { asNode, code, finding, git, gitDiff, lineAt, migrationPath, movedFiles, nodes, parentOf, shellQuote, testPath, visit,
  type File, type Finding, type GitBase, type JsNode } from "../core";

interface Token { value: string; start: number; end: number; kind: "word" | "string" | "identifier" | "parameter" | "symbol" }
interface Statement { sql: string; tokens: Token[]; offset: number; triggerBody?: number }
interface Table { name: string; strict: boolean; integer: string[]; statement: Statement; file: File }
interface Query { file: File; line: number; sql: string; tokens: Token[] }
interface Database {
  run(sql: string): void;
  rows(sql: string, metadata?: boolean): Record<string, unknown>[];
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

function keyword(token: Token | undefined): string {
  return token?.kind === "word" ? token.value.toUpperCase() : "";
}

function triggerNameIndex(tokens: Token[], start: number): number | undefined {
  if (keyword(tokens[start]) !== "CREATE") return;
  let index = start + 1;
  if (["TEMP", "TEMPORARY"].includes(keyword(tokens[index]))) index++;
  if (keyword(tokens[index++]) !== "TRIGGER") return;
  if (keyword(tokens[index]) === "IF" && keyword(tokens[index + 1]) === "NOT"
    && keyword(tokens[index + 2]) === "EXISTS") index += 3;
  return index;
}

function triggerBodyStart(tokens: Token[], start: number): number | undefined {
  const triggerName = triggerNameIndex(tokens, start);
  if (triggerName === undefined || !tokens[triggerName]) return;
  // The trigger name and UPDATE OF columns precede ON. The table name follows it.
  let index = triggerName + (tokens[triggerName + 1]?.value === "." ? 3 : 1);
  for (; tokens[index] && tokens[index].value !== ";"; index++) {
    if (keyword(tokens[index]) === "ON") break;
  }
  if (keyword(tokens[index]) !== "ON") return;
  index += tokens[index + 2]?.value === "." ? 4 : 2;
  if (keyword(tokens[index]) === "FOR" && keyword(tokens[index + 1]) === "EACH"
    && keyword(tokens[index + 2]) === "ROW") index += 3;
  if (keyword(tokens[index]) === "BEGIN") return index;
  if (keyword(tokens[index]) !== "WHEN") return;
  let depth = 0;
  for (index++; tokens[index] && tokens[index].value !== ";"; index++) {
    if (tokens[index].value === "(") depth++;
    if (tokens[index].value === ")") depth--;
    if (depth === 0 && keyword(tokens[index]) === "BEGIN" && tokens[index - 1]?.value !== "."
      && tokens[index + 1]?.value !== ".") return index;
  }
}

function sqlStatements(sql: string): Statement[] {
  const all = tokenize(sql);
  const result: Statement[] = [];
  let start = 0;
  while (start < all.length) {
    const body = triggerBodyStart(all, start);
    let inBody = false;
    let end = start;
    for (; end < all.length; end++) {
      if (end === body) inBody = true;
      // A trigger's END follows the last step terminator. CASE ends and identifiers occur within steps.
      if (inBody && keyword(all[end]) === "END" && all[end - 1]?.value === ";") inBody = false;
      if (!inBody && all[end].value === ";") break;
    }
    if (end > start) {
      const offset = all[start].start;
      result.push({ sql: sql.slice(offset, all[end - 1].end), tokens: all.slice(start, end), offset,
        triggerBody: body === undefined ? undefined : body - start });
    }
    start = end + 1;
  }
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

function migrationHome(path: string): { directory: string; name: string } | undefined {
  const match = /^((?:.*\/)?(?:migrations|drizzle))\/(.*\.sql)$/i.exec(path);
  return match ? { directory: match[1], name: match[2] } : undefined;
}

/**
 * Migrations are applied by name and order, so only a whole directory moving
 * unchanged to a new location keeps history. A partial move, a new file name,
 * or a move into another history still counts as a change.
 */
function relocated(root: string, base: GitBase, comparison: string): Set<string> {
  const homes = new Map<string, Map<string, string | undefined>>();
  const tracked = (git(root, ["ls-tree", "-r", "-z", "--name-only", base.comparison, "--", "."]) ?? "").split("\0");
  const moved = movedFiles(root, comparison);
  for (const path of tracked) {
    const from = migrationHome(path);
    if (!from) continue;
    const to = migrationHome(moved.get(path) ?? "");
    const targets = homes.get(from.directory) ?? new Map<string, string | undefined>();
    targets.set(path, to?.name === from.name ? to.directory : undefined);
    homes.set(from.directory, targets);
  }
  const result = new Set<string>();
  const claims = [...homes.values()].map(targets => new Set(targets.values()));
  for (const targets of homes.values()) {
    const destinations = new Set(targets.values());
    const [destination] = destinations;
    if (destinations.size !== 1 || !destination || homes.has(destination)) continue;
    if (claims.filter(claim => claim.has(destination)).length > 1) continue;
    for (const path of targets.keys()) result.add(path);
  }
  return result;
}

function historical(root: string, base?: GitBase): Finding[] {
  if (!base) return [];
  // Check the commits and the working tree separately: neither may hide a change in the other.
  const change = (comparison: string) => {
    const files = (gitDiff(root, comparison, ["--name-only", "-z", "--diff-filter=MDT"]) ?? "").split("\0").filter(file => migrationPath.test(file));
    if (!files.length) return files;
    const kept = relocated(root, base, comparison);
    return files.filter(file => !kept.has(file));
  };
  const files = [...new Set([...change(base.comparison + "...HEAD"), ...change(base.comparison)])];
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
    const settings = ["PRAGMA foreign_keys=OFF", "PRAGMA trusted_schema=OFF", "PRAGMA temp_store=MEMORY"];
    if (process.versions.bun) {
      const { Database } = await import("bun:sqlite");
      const db = new Database(":memory:");
      for (const sql of settings) db.prepare(sql).run();
      return { run: sql => db.prepare(sql).run(), rows: sql => db.prepare(sql).all() as Record<string, unknown>[], close: () => db.close() };
    }
    const { DatabaseSync, constants } = await import("node:sqlite");
    // Node 22 lacks the authorizer API present on newer supported runtimes.
    const db = new DatabaseSync(":memory:", { allowExtension: false }) as InstanceType<typeof DatabaseSync> & {
      setAuthorizer?: (callback: (action: number, arg1: string | null, arg2: string | null, database: string | null) => number) => void;
    };
    for (const sql of settings) db.prepare(sql).run();
    const codes = constants as Record<string, number>;
    let allowMetadata = false;
    const access = [codes.SQLITE_READ, codes.SQLITE_INSERT, codes.SQLITE_UPDATE, codes.SQLITE_DELETE];
    db.setAuthorizer?.((action, arg1, _arg2, database) => {
      const inMemory = database === "main" || database === "temp";
      // SQLite uses quick_check internally when ALTER TABLE adds a CHECK constraint.
      const safePragma = allowMetadata || inMemory && arg1 === "quick_check";
      if (action === codes.SQLITE_ATTACH || action === codes.SQLITE_DETACH ||
        action === codes.SQLITE_PRAGMA && !safePragma || access.includes(action) && !inMemory) return codes.SQLITE_DENY;
      return codes.SQLITE_OK;
    });
    return {
      run: sql => db.prepare(sql).run(),
      rows(sql, metadata = false) {
        allowMetadata = metadata;
        try { return db.prepare(sql).all(); }
        finally { allowMetadata = false; }
      },
      close: () => db.close(),
    };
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
  const { tokens, triggerBody } = statement;
  const words = tokens.map(keyword);
  const forbidden = /^(?:ATTACH|DETACH|VACUUM|PRAGMA|LOAD_EXTENSION|SAVEPOINT)$/;
  const sideEffect = /^(?:load_extension|writefile|readfile|fts3_tokenizer)$/i;
  if (tokens.some((token, index) => forbidden.test(words[index]) ||
    tokens[index + 1]?.value === "(" && sideEffect.test(name(token.value)))) return false;

  if (triggerNameIndex(tokens, 0) !== undefined) {
    if (triggerBody === undefined) return false;
    let nextStep = true;
    for (let index = triggerBody + 1; index < tokens.length; index++) {
      if (nextStep) {
        if (words[index] === "END") return index > triggerBody + 1 && index === tokens.length - 1;
        if (!/^(?:SELECT|INSERT|UPDATE|DELETE)$/.test(words[index])) return false;
      }
      nextStep = tokens[index].value === ";";
    }
    return false;
  }

  if (tokens.some(token => token.value === ";")) return false;
  if (words[0] === "CREATE" && words[1] === "TABLE") {
    const definition = tokens.findIndex(token => token.value === "(");
    return definition >= 0 && !words.slice(0, definition).includes("AS");
  }
  const prefix = words.slice(0, 3).join(" ");
  if (prefix === "CREATE VIRTUAL TABLE") {
    const table = words.slice(3, 6).join(" ") === "IF NOT EXISTS" ? 6 : 3;
    const using = table + (tokens[table + 1]?.value === "." ? 3 : 1);
    return words[using] === "USING" && words[using + 1] === "FTS5" && tokens[using + 2]?.value === "(";
  }
  return /^(?:CREATE (?:UNIQUE INDEX|INDEX|VIEW)|DROP (?:TABLE|INDEX|VIEW|TRIGGER)|ALTER TABLE)\b/.test(prefix);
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
    const indexes = db.rows("PRAGMA index_list(" + identifier(table) + ")", true);
    if (!large.test(table) && !indexes.length) continue;
    const fields = db.rows("PRAGMA table_info(" + identifier(table) + ")", true);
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
      let failures = 0;
      let triggerFailures = 0;
      for (const migration of schema) for (const statement of migration.statements) {
        if (!schemaStatement(statement)) continue;
        try { db.run(statement.sql); }
        catch {
          if (statement.triggerBody !== undefined) triggerFailures++;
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
