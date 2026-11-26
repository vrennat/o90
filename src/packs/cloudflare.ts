import { posix } from "node:path";
import { parse as parseJsonc, parseTree, findNodeAtLocation, type ParseError } from "jsonc-parser/lib/esm/main.js";
import { parse as parseToml } from "smol-toml";
import { asNode, code, configPath, finding, git, lineAt, nodes, parentOf, runProcess, sourcePath, testPath, visit,
  type File, type Finding, type JsNode } from "../core";
import { isCredentialKey, isCredentialValue, isPlaceholder, mask, type Redactor } from "../redact";

type RecordValue = Record<string, unknown>;
interface Config { file: File; value: RecordValue; directory: string; flavor?: string }
interface Environment { config: Config; name?: string; value: RecordValue; nonProd: boolean; liveSecrets: Set<string> }
interface AuthRef { file: File; name: string; line: number; unguarded: boolean; optional: boolean }

const nonProd = /^(?:preview|staging|stage|dev|development|test|qa)(?:[-_].*)?$/i;
const resources = [["d1_databases", "database_id", "D1"], ["kv_namespaces", "id", "KV"], ["r2_buckets", "bucket_name", "R2"]] as const;
const validName = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*$/;

function record(value: unknown): RecordValue | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value as RecordValue : undefined;
}

function items(value: unknown): RecordValue[] {
  return Array.isArray(value) ? value.map(record).filter((entry): entry is RecordValue => !!entry) : [];
}

function locate(config: Config, keys: (string | number)[]): number {
  const source = config.file.text;
  if (!config.file.path.endsWith(".toml")) {
    const tree = parseTree(source, [], { allowTrailingComma: true });
    const entry = tree && findNodeAtLocation(tree, keys);
    if (entry) return lineAt(source, entry.offset);
  }
  const lastString = [...keys].reverse().find((value): value is string => typeof value === "string") ?? "";
  const escaped = lastString.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  let scope = source;
  let start = 0;
  if (keys[0] === "env") {
    const section = [...source.matchAll(/^\s*\[\[?env\.([^\].]+)(?:[.\]])/gm)].find(match => match[1] === keys[1]);
    if (section) {
      start = section.index;
      scope = source.slice(start);
    }
  }
  const line = new RegExp("^[ \\t]*(?:['\"]?" + escaped + "['\"]?\\s*=|\\[\\[?(?:[\\w.-]+\\.)?" + escaped + "\\])", "m").exec(scope);
  return line ? lineAt(source, start + line.index) : 1;
}

export function discoverCloudflare(files: File[], redactor: Redactor) {
  const configs: Config[] = [];
  const environments: Environment[] = [];
  const findings: Finding[] = [];
  const notes: string[] = [];
  for (const file of files) {
    const base = posix.basename(file.path);
    if (!configPath.test(base)) continue;
    try {
      const errors: ParseError[] = [];
      const value = record(file.path.endsWith(".toml") ? parseToml(file.text) : parseJsonc(file.text, errors, { allowTrailingComma: true }));
      if (!value || errors.length) throw new Error();
      const flavor = /^wrangler\.([\w-]+)\./i.exec(base)?.[1];
      const config: Config = { file, value, directory: parentOf(file.path), flavor };
      configs.push(config);
      environments.push({ config, value, nonProd: !!flavor && nonProd.test(flavor), liveSecrets: new Set() });
      for (const [name, data] of Object.entries(record(value.env) ?? {})) {
        if (record(data)) environments.push({ config, name, value: record(data)!, nonProd: nonProd.test(name), liveSecrets: new Set() });
      }
    } catch {
      notes.push("Could not parse " + file.path + ".");
    }
  }

  for (const env of environments) {
    const prefix = env.name ? ["env", env.name] : [];
    for (const [key, value] of Object.entries(record(env.value.vars) ?? {})) {
      if (typeof value !== "string" || isPlaceholder(value)) continue;
      const knownCredential = isCredentialValue(value);
      if (!isCredentialKey(key) && !knownCredential) continue;
      redactor.add(value);
      if (!knownCredential && testOnly(env.config) && /(?:^|[-_])(?:test|fixture|dummy|fake|example)(?:[-_]|$)/i.test(value)) continue;
      const line = locate(env.config, [...prefix, "vars", key]);
      findings.push(finding("CF-01", "P0", env.config.file.path, line, "Credential in Wrangler vars",
        key + " = " + mask(value), "Plaintext Worker variables expose credentials to readers of the configuration and its Git history.",
        "Rotate the credential and set the replacement as a Wrangler secret.", "o90 --fast --no-html --json ."));
    }

    if (!env.nonProd) continue;
    const production = environments.filter(candidate => !candidate.nonProd && /^(?:prod|production)$/i.test(candidate.name ?? candidate.config.flavor ?? "prod") &&
      (candidate.config === env.config || candidate.config.directory === env.config.directory && /^(?:prod|production)$/i.test(candidate.config.flavor ?? "prod")));
    for (const [key, id, kind] of resources) {
      const productionIds = new Set(production.flatMap(candidate => items(candidate.value[key]).map(binding => binding[id])));
      for (const [index, binding] of items(env.value[key]).entries()) {
        const value = binding[id];
        if (typeof value !== "string" || isPlaceholder(value) || !productionIds.has(value)) continue;
        const line = locate(env.config, [...prefix, key, index, id]);
        const name = label(env);
        findings.push(finding("CF-02", "P0", env.config.file.path, line, "Non-production binding points at production",
          name + " shares the production " + kind + " resource for " + String(binding.binding ?? key) + ".",
          "A preview or staging deployment can read or overwrite production data through this binding.",
          "Assign a dedicated non-production " + kind + " resource and update the non-production configuration."));
      }
    }
  }
  return { configs, environments, findings, notes };
}

function label(env: Environment): string {
  return env.config.file.path + (env.name ? " [" + env.name + "]" : "");
}

function testOnly(config: Config): boolean {
  return testPath.test(config.file.path) && !config.value.routes && !config.value.route && !config.value.env;
}

function workerScope(config: Config, configs: Config[], byPath: Map<string, File>): File[] {
  const main = typeof config.value.main === "string" ? posix.join(config.directory, config.value.main) : "";
  if (byPath.has(main)) {
    const reached = new Set<string>();
    const queue = [main];
    for (let i = 0; i < queue.length; i++) {
      const path = queue[i];
      if (reached.has(path)) continue;
      reached.add(path);
      const file = byPath.get(path)!;
      for (const match of file.text.matchAll(/(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\(\s*)['"](\.[^'"]+)['"]/g)) {
        const full = posix.join(parentOf(path), match[1]);
        const noExtension = full.replace(/\.[cm]?jsx?$/, "");
        const candidate = [full, ...[".ts", ".tsx", ".js", ".mjs", ".mts", ".jsx"].flatMap(ext => [noExtension + ext, full + "/index" + ext])].find(file => byPath.has(file));
        if (candidate) queue.push(candidate);
      }
    }
    return [...reached].map(path => byPath.get(path)!);
  }

  // Adapter stubs can point at generated code while a separate config owns the actual source.
  if (/^(?:.*\/)?\.(?:svelte-kit|wrangler|output|next)\//.test(main) ||
    !main && (config.value.assets || config.value.pages_build_output_dir)) return [];
  const nested = configs.filter(other => other.directory !== config.directory &&
    (!config.directory || other.directory.startsWith(config.directory + "/"))).map(other => other.directory + "/");
  return [...byPath.values()].filter(file => (!config.directory || file.path.startsWith(config.directory + "/")) &&
    !nested.some(directory => file.path.startsWith(directory)) &&
    !/(?:^|\/)(?:scripts?|fixtures?|examples?|e2e)(?:\/|$)|\.config\./i.test(file.path));
}

function configuredNames(env: Environment, files: File[]): Set<string> {
  const names = new Set([...Object.keys(record(env.value.vars) ?? {}), ...env.liveSecrets]);
  const inherited = ["durable_objects", "queues", "d1_databases", "kv_namespaces", "r2_buckets", "services", "hyperdrive",
    "analytics_engine_datasets", "workflows", "vectorize", "assets", "ai", "images", "browser", "version_metadata", "send_email",
    "unsafe", "mtls_certificates", "dispatch_namespaces", "pipelines", "secrets_store_secrets", "ratelimits"];
  for (const key of inherited) {
    const value = env.value[key] ?? (key === "assets" ? env.config.value.assets : undefined);
    const objects = record(value);
    const entries = objects
      ? [objects, ...Object.values(objects).flatMap(items)]
      : items(value);
    for (const entry of entries) {
      if (typeof entry.binding === "string") names.add(entry.binding);
      if (["durable_objects", "ratelimits", "unsafe"].includes(key) && typeof entry.name === "string") names.add(entry.name);
    }
  }
  const required = record(env.value.secrets)?.required;
  if (Array.isArray(required)) for (const name of required) if (typeof name === "string") names.add(name);
  for (const file of files) {
    if (![".dev.vars.example", "worker-configuration.d.ts"].includes(posix.basename(file.path))) continue;
    const dir = parentOf(file.path);
    if (dir !== env.config.directory) continue;
    for (const match of file.text.matchAll(/(?:^|[;{])\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\??\s*[:=]/gm)) names.add(match[1]);
  }
  return names;
}

function property(node: JsNode): string {
  const value = asNode(node.property);
  const result = !node.computed ? value?.name : value?.value;
  return typeof result === "string" ? result : "";
}

function envRef(node: JsNode | undefined): string {
  if (!node || !["MemberExpression", "OptionalMemberExpression"].includes(node.type)) return "";
  const object = asNode(node.object);
  if (object?.name === "env" || object && property(object) === "env" && asNode(object.object)?.name !== "process") {
    const key = property(node);
    if (validName.test(key)) return key;
  }
  return "";
}

function exits(node: JsNode | undefined): boolean {
  if (node?.type === "BlockStatement") return nodes(node.body).some(child => ["ReturnStatement", "ThrowStatement"].includes(child.type));
  return !!node && ["ReturnStatement", "ThrowStatement"].includes(node.type);
}

function hasGuard(file: File, name: string, node: JsNode, ancestors: JsNode[]): boolean {
  const ref = "(?:[\\w?.]+\\.)?env(?:\\?\\.)?(?:\\." + name + "|\\[['\"]" + name + "['\"]\\])";
  const negated = new RegExp("!\\s*" + ref + "\\b");
  const simplePositive = new RegExp("^\\s*" + ref + "(?:\\s*&&|\\s*$)");
  for (const ancestor of ancestors) {
    if (ancestor.type === "IfStatement" && simplePositive.test(code(file, ancestor.test))) {
      const branch = asNode(ancestor.consequent);
      if (branch && branch.start <= node.start && branch.end >= node.end) return true;
    }
    if (ancestor.type !== "BlockStatement") continue;
    for (const statement of nodes(ancestor.body)) {
      if (statement.end > node.start) break;
      if (statement.type !== "IfStatement") continue;
      const condition = code(file, statement.test);
      if (negated.test(condition) && !condition.includes("&&") && exits(asNode(statement.consequent))) return true;
    }
  }
  return false;
}

function references(file: File, ast: JsNode): AuthRef[] {
  const refs: AuthRef[] = [];
  const frontendEnv = /\bimport\s*\{[^}]*\benv\b[^}]*\}\s*from\s*['"]\$env\/dynamic\/public['"]/.test(file.text);
  visit(ast, (node, ancestors) => {
    const name = envRef(node);
    if (!name) return;
    const object = asNode(node.object);
    if (object?.name === "env" && frontendEnv || object && code(file, object) === "import.meta.env") return;
    const template = ancestors.at(-1);
    const templateText = template?.type === "TemplateLiteral" ? code(file, template) : "";
    const comparison = ancestors.slice(-5).some(parent => parent.type === "BinaryExpression" && ["===", "!==", "==", "!="].includes(String(parent.operator)));
    const unguarded = comparison && /^\x60Bearer\s+\$\{[^}]+\}\x60$/i.test(templateText) && !hasGuard(file, name, node, ancestors);
    const optional = !/^\x60Bearer\s/i.test(templateText) && (ancestors.slice(-4).some(parent =>
      parent.type === "OptionalMemberExpression" && parent.optional ||
      parent.type === "LogicalExpression" && asNode(parent.left)?.start === node.start && ["??", "||"].includes(String(parent.operator)) ||
      parent.type === "UnaryExpression" && parent.operator === "!" && ancestors.some(ancestor => ancestor.type === "IfStatement") ||
      parent.type === "IfStatement" && asNode(parent.test)?.start === node.start) || hasGuard(file, name, node, ancestors));
    refs.push({ file, name, line: node.loc?.start.line ?? lineAt(file.text, node.start), unguarded, optional });
  });
  return refs;
}

function jsonArray(stdout: string, collection: "deployments" | "secrets"): RecordValue[] | undefined {
  try {
    const parsed: unknown = JSON.parse(stdout);
    if (Array.isArray(parsed)) return items(parsed);
    const wrapped = record(parsed)?.[collection];
    if (Array.isArray(wrapped)) return items(wrapped);
  } catch { /* Ignore CLI errors and non-JSON banners. */ }
}

async function live(env: Environment, root: string, findings: Finding[], notes: string[]) {
  const args = ["--config", "./" + env.config.file.path, ...(env.name ? ["--env", env.name] : [])];
  const processEnv = { ...process.env, CI: "true", WRANGLER_SEND_METRICS: "false", WRANGLER_LOG: "error",
    CLOUDFLARE_LOAD_DEV_VARS_FROM_DOT_ENV: "false", CLOUDFLARE_INCLUDE_PROCESS_ENV: "false" };
  const [secrets, deployments] = await Promise.all([
    runProcess("wrangler", ["secret", "list", "--format", "json", ...args], root, 5_000, undefined, processEnv),
    runProcess("wrangler", ["deployments", "list", "--json", ...args], root, 5_000, undefined, processEnv),
  ]);
  const names = secrets.ok ? jsonArray(secrets.stdout, "secrets") : undefined;
  if (names) for (const item of names) if (typeof item.name === "string") env.liveSecrets.add(item.name);
  const deployed = deployments.ok ? jsonArray(deployments.stdout, "deployments") : undefined;
  if (!names || !deployed) notes.push("Some live Wrangler metadata was unavailable for " + label(env) + ".");
  const latest = Math.max(0, ...(deployed ?? []).map(item => Date.parse(String(item.created_on ?? item.created_at ?? ""))).filter(Number.isFinite));
  if (!latest) return;
  const main = env.config.value.main;
  const scope = typeof main === "string" ? parentOf(posix.join(env.config.directory, main)) : env.config.directory;
  const committed = Number(git(root, ["log", "-1", "--format=%ct", "--", scope || ".", "./" + env.config.file.path])?.trim()) * 1000;
  if (committed > latest + 1000) {
    findings.push(finding("CF-05", "P1", env.config.file.path, 1, "Worker deployment predates local commits",
      label(env) + " last deployed " + new Date(latest).toISOString() + ". Latest scoped commit is " + new Date(committed).toISOString() + ".",
      "Changes in this checkout may rely on behavior the named Worker deployment does not yet have.",
      "Compare the deployment version with the intended release commit and deploy if the scoped changes should be live."));
  }
}

export async function scanCloudflare(root: string, files: File[], ast: Map<string, JsNode>, redactor: Redactor, checkLive: boolean) {
  const { configs, environments, findings, notes } = discoverCloudflare(files, redactor);
  const deployed = environments.filter(env => !testOnly(env.config));
  if (checkLive) for (let i = 0; i < deployed.length; i += 4) {
    await Promise.all(deployed.slice(i, i + 4).map(env => live(env, root, findings, notes)));
  }
  const byPath = new Map(files.filter(file => sourcePath.test(file.path) && !testPath.test(file.path) && !file.path.endsWith(".d.ts")).map(file => [file.path, file]));
  const workerFiles = new Set<string>();
  const refsByFile = new Map<string, AuthRef[]>();
  for (const config of configs) {
    if (testOnly(config)) continue;
    const scope = workerScope(config, configs, byPath);
    const refs = scope.flatMap(file => {
      workerFiles.add(file.path);
      const tree = ast.get(file.path);
      if (!tree || !file.text.includes("env")) return [];
      if (!refsByFile.has(file.path)) refsByFile.set(file.path, references(file, tree));
      return refsByFile.get(file.path)!;
    });
    const known = new Map(environments.filter(env => env.config === config).map(env => [env, configuredNames(env, files)]));
    const unique = new Map<string, AuthRef>();
    for (const ref of refs) {
      if (ref.optional && !ref.unguarded) continue;
      const key = ref.name;
      if (!unique.has(key) || ref.unguarded) unique.set(key, ref);
    }
    for (const ref of unique.values()) {
      const missing = [...known].filter(([, names]) => !names.has(ref.name)).map(([env]) => label(env));
      if (!missing.length && !ref.unguarded) continue;
      findings.push(finding("CF-03", ref.unguarded ? "P0" : "P1", ref.file.path, ref.line,
        ref.unguarded ? "Bearer comparison does not fail closed" : "Worker environment reference has no declaration",
        ref.name + (missing.length ? " is undeclared in " + missing.join(", ") + "." : " is interpolated before checking its value."),
        ref.unguarded ? "A missing secret can become part of an accepted authorization string." : "The reference can evaluate to undefined at runtime when the binding or secret is missing.",
        ref.unguarded ? "Reject requests when the secret is absent before constructing or comparing the authorization value." :
          "Declare the binding for the affected environment or document and provision the Worker secret."));
    }
    for (const env of known.keys()) {
      const crons = record(env.value.triggers)?.crons;
      if (!Array.isArray(crons) || !crons.some(cron => typeof cron === "string" && /^(?:\*|\*\/1)(?:\s+\*){4}$/.test(cron.trim()))) continue;
      const bindings = ["d1_databases", "r2_buckets"].flatMap(key => items(env.value[key]))
        .map(binding => binding.binding).filter((name): name is string => typeof name === "string" && validName.test(name));
      const storage = bindings.length > 0 && scope.some(file => {
        const tree = ast.get(file.path);
        if (!tree || !file.text.includes("scheduled")) return false;
        const accessesStorage = new RegExp("\\benv\\.(?:" + bindings.join("|") + ")\\.(?:prepare|batch|get|put|head|list|delete)\\s*\\(");
        let direct = false;
        visit(tree, node => {
          const key = asNode(node.key);
          if ((key?.name === "scheduled" || key?.value === "scheduled" || asNode(node.id)?.name === "scheduled") &&
            accessesStorage.test(code(file, node))) direct = true;
        });
        return direct;
      });
      const line = locate(config, [...(env.name ? ["env", env.name] : []), "triggers", "crons"]);
      findings.push(finding("CF-04", "P2", config.file.path, line, "Cron invokes the Worker every minute",
        label(env) + " schedules 43,200/mo in a 30-day month." + (storage ? " The scheduled handler directly uses D1 or R2." : ""),
        "An every-minute schedule can consume Worker and storage quotas even when there is no new work.",
        "Choose a cadence based on observed work and add an early exit for idle runs."));
    }
  }
  return { findings, notes, workerFiles, hasD1: environments.some(env => items(env.value.d1_databases).length > 0) };
}
