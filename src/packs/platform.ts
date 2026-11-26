import { asNode, code, finding, lineAt, nodes, testPath, visit, type File, type Finding, type JsNode } from "../core";

function functions(type: string): boolean {
  return /Function|Method/.test(type);
}

function reportsError(file: File, body: JsNode | undefined): boolean {
  if (!body) return false;
  const escaping = (node: JsNode) => {
    if (node.type === "ThrowStatement") return true;
    if (node.type !== "ReturnStatement" && body.type === "BlockStatement") return false;
    const returned = code(file, node.type === "ReturnStatement" ? node.argument : node);
    return /\b(?:status\s*:\s*[45]\d\d|(?:json|error|text|fail)\s*\(\s*[45]\d\d\b|ok\s*:\s*false|success\s*:\s*false|error\s*:|Response\.error\s*\()/.test(returned);
  };
  return body.type === "BlockStatement" ? nodes(body.body).some(escaping) : escaping(body);
}

function swallow(file: File, node: JsNode, ancestors: JsNode[]): boolean {
  const last = ancestors.at(-1);
  const chain = ancestors.at(-2);
  if (last?.type === "MemberExpression" && asNode(last.property)?.name === "catch" && chain?.type === "CallExpression") {
    const cb = nodes(chain.arguments)[0];
    return !!cb && functions(cb.type) && !reportsError(file, asNode(cb.body));
  }
  let awaited = false;
  for (const parent of [...ancestors].reverse()) {
    if (functions(parent.type)) break;
    if (parent.type === "AwaitExpression") awaited = true;
    if (parent.type !== "TryStatement" || !awaited) continue;
    const attempt = asNode(parent.block);
    const handler = asNode(parent.handler);
    if (attempt && handler && attempt.start <= node.start && attempt.end >= node.end) {
      return !reportsError(file, asNode(handler.body));
    }
  }
  return false;
}

function usesStorage(node: JsNode | undefined): boolean {
  return node?.type === "MemberExpression" && asNode(node.property)?.name === "put" &&
    asNode(asNode(node.object)?.property)?.name === "storage";
}

export function scanPlatform(files: File[], ast: Map<string, JsNode>, workerFiles: Set<string>): Finding[] {
  const result: Finding[] = [];
  for (const file of files) {
    const tree = ast.get(file.path);
    if (!tree || testPath.test(file.path) || !/\b(?:put|fetch)\s*\(/.test(file.text)) continue;
    const worker = workerFiles.has(file.path) || /(?:^|\/)(?:workers?|crons?)(?:\/|[.-])/i.test(file.path);
    const constants = new Map<string, string>();
    if (worker) visit(tree, node => {
      const id = asNode(node.id)?.name;
      if (node.type === "VariableDeclarator" && typeof id === "string") constants.set(id, code(file, node.init));
    });
    visit(tree, (node, ancestors) => {
      if (node.type !== "CallExpression" && node.type !== "OptionalCallExpression") return;
      const callee = asNode(node.callee);
      const line = node.loc?.start.line ?? lineAt(file.text, node.start);
      if (usesStorage(callee) && swallow(file, node, ancestors)) {
        result.push(finding("PLT-01", "P1", file.path, line, "Durable Object storage write can fail silently",
          "The handler catches a storage.put rejection without propagating a failure.",
          "The caller can observe success even though the persisted state is missing, including when an entry exceeds the platform size cap.",
          "Propagate or return a failure status and validate large values before persisting them."));
      }
      if (!worker || !/^(?:globalThis\.)?fetch$/.test(code(file, callee))) return;
      const [url, options] = nodes(node.arguments);
      const urlCode = code(file, url);
      if (!/^['"`]https?:\/\//i.test(constants.get(urlCode) ?? urlCode)) return;
      const optionCode = code(file, options);
      const effective = constants.get(optionCode) ?? optionCode;
      if (/\b(?:signal\s*[:,}]|AbortSignal\.timeout\s*\()/.test(effective)) return;
      result.push(finding("PLT-02", "P2", file.path, line, "Worker fetch has no explicit deadline",
        "An external HTTP fetch has no signal in its options.",
        "A slow upstream can keep a request or scheduled task open beyond its useful window.",
        "Set a deadline with AbortSignal.timeout or pass a signal tied to the caller's deadline."));
    });
  }
  return result;
}
