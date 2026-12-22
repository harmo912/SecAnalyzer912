// Veille en direct : API NVD (le champ cisaExploitAdd signale les failles du catalogue CISA KEV)
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

export interface LiveCve {
  id: string; description: string; cvssScore: number | null; severity: string;
  publishedDate: string | null; url: string; kev: boolean;
}

const CPE: Record<string, string> = {
  php: "php:php", apache: "apache:http_server", nginx: "f5:nginx", wordpress: "wordpress:wordpress",
  drupal: "drupal:drupal", joomla: "joomla:joomla\\!", jquery: "jquery:jquery",
  bootstrap: "getbootstrap:bootstrap", angular: "angular:angular", "microsoft-iis": "microsoft:internet_information_services",
  openssl: "openssl:openssl",
};

const DAY = 86_400_000;
const cacheDir = () => process.env.SECANALYZER912_CACHE || join(homedir(), ".secanalyzer912", "cache");
let last = 0;

export const isTracked = (name: string) => name.toLowerCase() in CPE;

export async function lookup(name: string, rawVersion: string): Promise<LiveCve[]> {
  const version = rawVersion.replace(/\.+$/, "");
  if (!isTracked(name) || !/^\d+(\.\d+)+$/.test(version)) return [];
  const file = join(cacheDir(), `${name.toLowerCase()}-${version}.json`);
  try {
    const c = JSON.parse(readFileSync(file, "utf8"));
    if (Date.now() - c.at < DAY) return c.cves;
  } catch { /* pas de cache */ }

  const key = process.env.NVD_API_KEY;
  // Limite NVD : 5 requêtes par 30 s sans clé, 50 avec clé
  const wait = last + (key ? 700 : 6500) - Date.now();
  if (wait > 0) await new Promise((r) => setTimeout(r, wait));
  last = Date.now();

  const base = process.env.SECANALYZER912_NVD_URL || "https://services.nvd.nist.gov/rest/json/cves/2.0";
  const match = encodeURIComponent(`cpe:2.3:a:${CPE[name.toLowerCase()]}:${version}`);
  const res = await fetch(`${base}?virtualMatchString=${match}&noRejected`, {
    headers: key ? { apiKey: key } : {},
    signal: AbortSignal.timeout(20_000),
  });
  if (!res.ok) throw new Error(`NVD HTTP ${res.status}`);
  const data: any = await res.json();

  const cves: LiveCve[] = (data.vulnerabilities ?? []).map(({ cve }: any) => {
    const m = cve.metrics ?? {};
    const score: number | null = (m.cvssMetricV40 ?? m.cvssMetricV31 ?? m.cvssMetricV30 ?? m.cvssMetricV2)?.[0]?.cvssData?.baseScore ?? null;
    return {
      id: cve.id,
      description: cve.descriptions?.find((d: any) => d.lang === "en")?.value ?? "",
      cvssScore: score,
      severity: score === null ? "inconnue" : score >= 9 ? "critical" : score >= 7 ? "high" : score >= 4 ? "medium" : "low",
      publishedDate: cve.published?.slice(0, 10) ?? null,
      url: `https://nvd.nist.gov/vuln/detail/${cve.id}`,
      kev: Boolean(cve.cisaExploitAdd),
    };
  });
  cves.sort((a, b) => Number(b.kev) - Number(a.kev) || (b.cvssScore ?? 0) - (a.cvssScore ?? 0));

  try {
    mkdirSync(cacheDir(), { recursive: true, mode: 0o700 });
    writeFileSync(file, JSON.stringify({ at: Date.now(), cves }), { mode: 0o600 });
  } catch { /* cache facultatif */ }
  return cves;
}
