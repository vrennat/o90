const credential = /PASSWORD|PASSWD|SECRET|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|SIGNING_?KEY|ENCRYPTION_?KEY|MASTER_?KEY|AUTH_?TOKEN|API_?TOKEN|CREDENTIAL|DATABASE_?URL|REDIS_?URL|DSN/i;
const tokenCounter = /(?:^|[^a-z0-9])(?:(?:MIN|MAX)[_.-]?TOKENS?|TOKENS?[_.-]?(?:COUNT|LIMIT|BUDGET))(?:$|[^a-z0-9])/i;
const dummy = /^(?:\s*|<[^>]*>|\$\{[^}]*\}|\{\{[^}]*\}\}|\$[A-Z_][\w]*|(?:your|example|replace[-_ ]?me|change[-_ ]?me|insert[-_ ]?here|placeholder|dummy|fake|todo|xxx+)(?:[-_ .].*)?|null|undefined|\*+)$/i;
const keyPart = "(?:" + credential.source + "|TOKEN|WEBHOOK_?URL)";
const assignmentKey = String.raw`("[^"\r\n]*` + keyPart + String.raw`[^"\r\n]*"|'[^'\r\n]*` + keyPart +
  String.raw`[^'\r\n]*'|\b[\w.-]*` + keyPart + String.raw`[\w.-]*)`;
const multilineAssignment = new RegExp("(" + assignmentKey + String.raw`[ \t]*=[ \t]*)(?:"""([\s\S]*?)"""|'''([\s\S]*?)''')`, "gi");
const assigned = new RegExp(String.raw`(\b(?:const|let|var)[ \t]+` + assignmentKey +
  String.raw`[ \t]*:[ \t]*(?:=>|[^=;\r\n])+=[ \t]*|` + assignmentKey + String.raw`[ \t]*[:=][ \t]*)` +
  String.raw`(?:"((?:\\.|[^"\\\r\n])*)"|'((?:\\.|[^'\\\r\n])*)'|\x60((?:\\[\s\S]|[^\x60\\])*)\x60|(?!\[REDACTED len=)([^\s"'\x60,;)}\]]+))`, "gi");
const privateKey = /-----BEGIN [^-\r\n]*PRIVATE KEY-----[\s\S]*?-----END [^-\r\n]*PRIVATE KEY-----/g;
const knownToken = /\b(?:sk_(?:live|test)_[\w-]{8,}|sk-(?:proj-)?[\w-]{16,}|(?:whsec_|sk-ant-)[\w-]{8,}|github_pat_[\w_]{20,}|gh[pousr]_[\w]{16,}|xox[baprs]-[\w-]{10,}|AKIA[A-Z0-9]{16}|AIza[\w-]{30,}|eyJ[\w-]+\.[\w-]+\.[\w-]+)(?![\w-])/g;
const credentialUrl = /\b((?:https?|postgres(?:ql)?|mysql|redis(?:s)?|mongodb(?:\+srv)?|amqps?|smtps?|libsql|nats|clickhouse):(?:\\?\/){2}[^\s/:@"'\x60\\]*:)([^\s/@"'\x60\\]+)(@)/gi;
const webhookUrl = /https?:\/\/(?:hooks\.slack\.com\/services|(?:discord(?:app)?\.com)\/api\/webhooks)\/[^\s"'\x60\\]+/gi;
const bearer = /\b(Bearer[ \t]+)([\w./+=:-]{12,})/gi;
const basic = /\b(Basic[ \t]+)([a-z0-9+/]{4,}={0,2})/gi;

export function isCredentialKey(key: string): boolean {
  const words = key.replace(/([a-z0-9])([A-Z])/g, "$1_$2");
  return credential.test(key) || !tokenCounter.test(words) && /(?:^|[^a-z0-9])TOKENS?(?:$|[^a-z0-9])/i.test(words);
}

export function isCredentialValue(value: string): boolean {
  return [privateKey, knownToken, credentialUrl, webhookUrl, bearer, basic].some(pattern => value.search(pattern) >= 0);
}

export const isPlaceholder = (value: string) => dummy.test(value.trim());
export const mask = (value: string) => "[REDACTED len=" + [...value].length + "]";

function maskLines(value: string): string {
  return mask(value) + (value.match(/\n/g) ?? []).join("");
}

function secretAssignment(rawKey: string): boolean {
  const key = rawKey.replace(/^['"]|['"]$/g, "");
  return isCredentialKey(key) || /WEBHOOK_?URL/i.test(key);
}

export class Redactor {
  private readonly values = new Set<string>();

  add(value: string) {
    if (value && !isPlaceholder(value)) this.values.add(value);
    if (value.includes("\n")) {
      for (const line of value.split("\n")) {
        const trimmed = line.trim();
        if (trimmed.length >= 6 && !isPlaceholder(trimmed)) this.values.add(trimmed);
      }
    }
  }

  text(input: string): string {
    let output = input.replace(multilineAssignment, (match, prefix: string, key: string, double?: string, single?: string) => {
      return secretAssignment(key) ? prefix + maskLines(double ?? single ?? "") : match;
    });
    output = output.replace(privateKey, maskLines);
    output = output.replace(assigned, (match, prefix: string, typedKey: string | undefined, key: string,
      double?: string, single?: string, template?: string, bare?: string) => {
      const value = double ?? single ?? template ?? bare ?? "";
      return secretAssignment(typedKey ?? key) && !isPlaceholder(value) ? prefix + maskLines(value) : match;
    });
    output = output.replace(credentialUrl, (_, pre: string, password: string, at: string) => pre + mask(password) + at);
    output = output.replace(webhookUrl, mask);
    output = output.replace(bearer, (_, pre: string, value: string) => pre + mask(value));
    output = output.replace(basic, (_, pre: string, value: string) => pre + mask(value));
    output = output.replace(knownToken, mask);
    for (const value of [...this.values].sort((a, b) => b.length - a.length)) {
      const spellings = new Set([value, JSON.stringify(value).slice(1, -1), value.replaceAll("'", "''")]);
      for (const spelling of spellings) {
        output = output.split(/(\[REDACTED len=\d+\])/g).map((part, i) =>
          i % 2 ? part : part.replaceAll(spelling, () => mask(value) + (spelling.match(/\n/g) ?? []).join("")),
        ).join("");
      }
    }
    return output.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u009b\u202a-\u202e\u2066-\u2069]/g, "");
  }
}
