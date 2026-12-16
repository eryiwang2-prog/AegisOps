export type IocKind = "user" | "ip" | "host" | "token" | "file" | "domain" | "hash" | "other";

export type IocHit = { value: string; kind: IocKind };

export const IOC_KIND_LABEL: Record<IocKind, string> = {
  user: "账号",
  ip: "IP",
  host: "主机",
  token: "令牌",
  file: "文件",
  domain: "域名",
  hash: "哈希",
  other: "指标",
};

export const IOC_KIND_ORDER: IocKind[] = ["user", "ip", "host", "token", "file", "domain", "hash", "other"];

const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const HASH = /^[a-f0-9]{32,64}$/i;
const EMAIL = /^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/i;
const TOKEN = /^(sts-|pat-|zt-sess|hy-sess)/i;
const FILE = /\.(exe|dll|xlsx|zip|7z|docm|pdf|json)$/i;
const DOMAIN = /^(?:[a-z0-9-]+\.)+(?:com|net|org|io|internal|vendor)$/i;
const HOST = /^(dev-|ops-|pc-|mac-|jump-|xinghe-|HIS-|MRS-|etl-|waf)/i;
const IPV4_SCAN =
  /(?<!\d)(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d)/g;

export function classifyIoc(value: string): IocKind {
  const v = value.trim();
  if (!v) return "other";
  if (IPV4.test(v)) return "ip";
  if (HASH.test(v)) return "hash";
  if (EMAIL.test(v) || /^[a-z][a-z0-9_-]*(?:\.[a-z][a-z0-9_-]*)+$/i.test(v)) return "user";
  if (TOKEN.test(v)) return "token";
  if (FILE.test(v)) return "file";
  if (DOMAIN.test(v)) return "domain";
  if (HOST.test(v) || /-(win|jump|node|hive)\b/i.test(v)) return "host";
  if (/^[a-z][a-z0-9._-]{1,48}$/i.test(v)) return "user";
  return "other";
}

export function asIoc(value: string): IocHit {
  return { value, kind: classifyIoc(value) };
}

const SCAN = [
  IPV4_SCAN,
  /[a-z][a-z0-9._-]*@[a-z0-9.-]+/gi,
  /\bsts-[a-z0-9]+\b/gi,
  /\bpat-[a-z0-9]+\b/gi,
  /\bzhao\.heng\b/gi,
];

export function extractIocs(text: string, known: string[] = []): IocHit[] {
  const found = new Set<string>(known.map((x) => x.trim()).filter(Boolean));
  for (const re of SCAN) {
    const copy = new RegExp(re.source, re.flags);
    for (const m of text.matchAll(copy)) found.add(m[0]);
  }
  return [...found].map(asIoc);
}

export type IocAgg = IocHit & { count: number };

export function collectIocMentions(text: string, known: string[] = []): IocHit[] {
  const hits: IocHit[] = [];
  for (const v of known) {
    const t = v.trim();
    if (t) hits.push(asIoc(t));
  }
  for (const re of SCAN) {
    const copy = new RegExp(re.source, re.flags);
    for (const m of text.matchAll(copy)) hits.push(asIoc(m[0]));
  }
  return hits;
}

export function aggregateIocs(hits: IocHit[]): IocAgg[] {
  const map = new Map<string, IocAgg>();
  for (const h of hits) {
    if (h.kind === "other") continue;
    const key = `${h.kind}:${h.value.toLowerCase()}`;
    const cur = map.get(key);
    if (cur) cur.count += 1;
    else map.set(key, { value: h.value, kind: h.kind, count: 1 });
  }
  return [...map.values()].sort((a, b) => {
    const byKind = IOC_KIND_ORDER.indexOf(a.kind) - IOC_KIND_ORDER.indexOf(b.kind);
    if (byKind !== 0) return byKind;
    if (b.count !== a.count) return b.count - a.count;
    return a.value.localeCompare(b.value);
  });
}

export function formatIocCopy(hits: IocAgg[]): string {
  return hits.map((h) => `${IOC_KIND_LABEL[h.kind]}\t${h.value}`).join("\n");
}

function escapeRe(s: string) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function splitIocs(text: string, known: string[] = []): { text: string; ioc?: IocHit }[] {
  const dict = [...new Set(extractIocs(text, known).map((x) => x.value))].sort((a, b) => b.length - a.length);
  if (dict.length === 0) return [{ text }];
  const re = new RegExp(`(${dict.map(escapeRe).join("|")})`, "g");
  const out: { text: string; ioc?: IocHit }[] = [];
  let last = 0;
  for (const m of text.matchAll(re)) {
    const at = m.index ?? 0;
    if (at > last) out.push({ text: text.slice(last, at) });
    out.push({ text: m[0], ioc: asIoc(m[0]) });
    last = at + m[0].length;
  }
  if (last < text.length) out.push({ text: text.slice(last) });
  return out;
}
