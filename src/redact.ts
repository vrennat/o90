const credential = /PASSWORD|SECRET|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|AUTH_?TOKEN|API_?TOKEN|WEBHOOK_?SECRET/i;
const dummy = /^(?:\s*|<[^>]*>|\$\{[^}]*\}|\{\{[^}]*\}\}|\$[A-Z_][\w]*|(?:your|example|replace[-_ ]?me|change[-_ ]?me|insert[-_ ]?here|placeholder|dummy|fake|todo|xxx+)(?:[-_ .].*)?|null|undefined|\*+)$/i;
const multilineAssignment = /([\w.-]*(?:password|secret|api_?key|private_?key|access_?key|auth_?token|api_?token)[\w.-]*[ \t]*=[ \t]*)(?:"""([\s\S]*?)"""|'''([\s\S]*?)''')/gi;
const assigned = /((?:"|'|\b)[\w.-]*(?:password|secret|api_?key|private_?key|access_?key|auth_?token|api_?token|webhook_?url)[\w.-]*(?:"|')?[ \t]*[:=][ \t]*)(?:"((?:\\.|[^"\\\r\n])*)"|'((?:\\.|[^'\\\r\n])*)'|([\w$+./=@%~-]+))/gi;

export const isCredentialKey = (key: string) => credential.test(key);
export const isPlaceholder = (value: string) => dummy.test(value.trim());
export const mask = (value: string) => "[REDACTED len=" + [...value].length + "]";

export class Redactor {
  private readonly values = new Set<string>();

  add(value: string) {
    if (value && !isPlaceholder(value)) this.values.add(value);
  }

  text(input: string): string {
    let output = input.replace(
      /-----BEGIN [^-\r\n]*PRIVATE KEY-----[\s\S]*?-----END [^-\r\n]*PRIVATE KEY-----/g,
      match => mask(match) + (match.match(/\n/g) ?? []).join(""),
    );
    output = output.replace(multilineAssignment, (_, prefix: string, double?: string, single?: string) => {
      const value = double ?? single ?? "";
      return prefix + mask(value) + (value.match(/\n/g) ?? []).join("");
    });
    output = output.replace(assigned, (match, prefix: string, double?: string, single?: string, bare?: string) => {
      const value = double ?? single ?? bare ?? "";
      if (isPlaceholder(value) || /^\d+$/.test(value) && /len=$/.test(prefix)) return match;
      return prefix + mask(value);
    });
    output = output.replace(/\b(?:sk_(?:live|test)_[\w-]{8,}|sk-(?:proj-)?[\w-]{16,}|github_pat_[\w_]{20,}|gh[pousr]_[\w]{16,}|xox[baprs]-[\w-]{10,}|AKIA[A-Z0-9]{16}|AIza[\w-]{30,}|eyJ[\w-]+\.[\w-]+\.[\w-]+)\b/g, match => mask(match));
    output = output.replace(/\b((?:https?|postgres(?:ql)?|mysql|redis(?:s)?|mongodb(?:\+srv)?):\/\/[^\s/:@]+:)([^\s/@]+)(@)/g, (_, pre: string, password: string, at: string) => pre + mask(password) + at);
    output = output.replace(/https?:\/\/(?:hooks\.slack\.com\/services|(?:discord(?:app)?\.com)\/api\/webhooks)\/[^\s"'`\\]+/gi, match => mask(match));
    output = output.replace(/\b(Bearer[ \t]+)([\w./+=-]{12,})\b/gi, (_, pre: string, value: string) => pre + mask(value));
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
