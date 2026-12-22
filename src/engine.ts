import https from "https";
import http from "http";
import { URL } from "url";
import dns from "dns/promises";
import tls from "tls";
import { lookup, isTracked } from "./intel.js";
import { phpVersion, isPhp2ShellVersion } from "./php2shell.js";

// ─── Interfaces ───────────────────────────────────────────────────────────────

export interface OsintInfo {
  ip: string | null;
  country: string | null;
  city: string | null;
  org: string | null;
  domainAge: string | null;
  registrar: string | null;
  sslValid: boolean | null;
  sslExpiry: string | null;
  sslIssuer: string | null;
  dnsRecords: string[];
  virusTotalScore: string | null;
  ipinfoData: string | null;
}

export interface SecurityHeaderResult {
  header: string;
  present: boolean;
  value: string | null;
  severity: "low" | "medium" | "high" | "critical";
  description: string;
  recommendation: string;
  scoreImpact: number;
}

export interface LinkResult {
  url: string;
  type: "internal" | "external";
  hasParams: boolean;
  params: string[];
  riskLevel: "low" | "medium" | "high" | "critical";
  paramRisk: string | null;
  suspectedVulns: string[];
}

export interface CveEntry {
  id: string;
  description: string;
  cvssScore: number | null;
  severity: string;
  publishedDate: string | null;
  url: string;
  kev?: boolean;
}

export interface TechnologyResult {
  name: string;
  category: string;
  version: string | null;
  cveCount: number;
  highestCvss: number | null;
  cves: CveEntry[];
  riskLevel: "low" | "medium" | "high" | "critical";
}

export interface CookieResult {
  name: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: string | null;
  riskLevel: "low" | "medium" | "high";
  issues: string[];
  recommendation: string;
}

export interface VulnFinding {
  type: "rce" | "sqli" | "xss" | "lfi" | "rfi" | "open_redirect" | "ssrf" | "idor" | "info_disclosure" | "misconfig" | "csrf";
  endpoint: string;
  parameter: string | null;
  severity: "low" | "medium" | "high" | "critical";
  confirmed: boolean;
  description: string;
  evidence: string | null;
  recommendation: string;
  cwe: string | null;
  cvssScore: number | null;
  remediationSteps: string[];
}

export interface ScoreBreakdown {
  headers: number;
  vulnerabilities: number;
  cookies: number;
  technologies: number;
  ssl: number;
  total: number;
}

export interface EndpointRisk {
  url: string;
  method: string;
  params: string[];
  riskLevel: "low" | "medium" | "high" | "critical";
  riskScore: number;
  suspectedVulns: string[];
  isHighValue: boolean;
  notes: string | null;
}

export interface AttackSurface {
  scanId: number;
  totalEndpoints: number;
  criticalEndpoints: number;
  highRiskEndpoints: number;
  endpoints: EndpointRisk[];
  parametersByRisk: { critical: string[]; high: string[]; medium: string[]; low: string[] };
  formEndpoints: string[];
  apiEndpoints: string[];
}

export interface QuickRisk {
  title: string;
  severity: "low" | "medium" | "high" | "critical";
  description: string;
  fix: string;
}

export interface QuickSummary {
  scanId: number;
  score: number;
  label: string;
  topRisks: QuickRisk[];
  scoreBreakdown: ScoreBreakdown;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  immediateActions: string[];
}

export interface AdminPanelResult {
  name: string;
  url: string;
  status: number;
  accessible: boolean;
  protected: boolean;
  category: string;
  risk: "info" | "low" | "medium" | "high" | "critical";
  note: string;
}

export interface ScanResults {
  url: string;
  warnings: string[];
  osint: OsintInfo;
  securityHeaders: SecurityHeaderResult[];
  links: LinkResult[];
  vulnerabilities: VulnFinding[];
  technologies: TechnologyResult[];
  cookies: CookieResult[];
  recommendations: string[];
  score: number;
  label: string;
  scoreBreakdown: ScoreBreakdown;
  adminPanels: AdminPanelResult[];
}

// ─── Constants ────────────────────────────────────────────────────────────────

const CRITICAL_RISK_PARAMS = ["file", "path", "include", "require", "load", "read", "document", "root", "folder", "cmd", "exec", "command", "shell", "run"];
const HIGH_RISK_PARAMS = ["id", "user_id", "uid", "pid", "item_id", "product_id", "order_id", "url", "redirect", "next", "dest", "destination", "redir", "return", "callback", "template", "view"];
const MEDIUM_RISK_PARAMS = ["search", "q", "query", "name", "title", "message", "comment", "input", "text", "user", "username", "email", "token", "key", "api", "filter", "category", "sort", "order", "action", "page"];

const SSRF_PARAMS = ["url", "uri", "src", "source", "dest", "destination", "redirect", "proxy", "host", "fetch", "load", "image", "picture", "img", "href", "link", "webhook", "callback", "endpoint", "api_url"];
const IDOR_PARAMS = ["id", "user_id", "uid", "account_id", "profile_id", "order_id", "ticket_id", "invoice_id", "document_id", "record_id", "item_id", "product_id", "customer_id", "session_id"];

const SECURITY_HEADERS_CONFIG = [
  {
    header: "Strict-Transport-Security",
    severity: "critical" as const,
    description: "HSTS absent — vulnérable aux attaques de rétrogradation et au détournement de cookies.",
    recommendation: "Ajoutez : Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
    scoreImpact: 15,
  },
  {
    header: "Content-Security-Policy",
    severity: "critical" as const,
    description: "CSP absent — risque XSS et injection de données significativement accru.",
    recommendation: "Définissez une CSP stricte : Content-Security-Policy: default-src 'self'; puis autorisez explicitement chaque source.",
    scoreImpact: 15,
  },
  {
    header: "X-Frame-Options",
    severity: "high" as const,
    description: "X-Frame-Options absent — vulnérable au clickjacking (détournement de clic).",
    recommendation: "Ajoutez : X-Frame-Options: DENY ou X-Frame-Options: SAMEORIGIN",
    scoreImpact: 10,
  },
  {
    header: "X-Content-Type-Options",
    severity: "medium" as const,
    description: "X-Content-Type-Options absent — le navigateur peut analyser le MIME des réponses (attaques XSS via MIME sniffing).",
    recommendation: "Ajoutez : X-Content-Type-Options: nosniff",
    scoreImpact: 5,
  },
  {
    header: "Referrer-Policy",
    severity: "low" as const,
    description: "Referrer-Policy absent — des données d'URL sensibles peuvent fuir vers des tiers.",
    recommendation: "Ajoutez : Referrer-Policy: strict-origin-when-cross-origin",
    scoreImpact: 2,
  },
  {
    header: "Permissions-Policy",
    severity: "low" as const,
    description: "Permissions-Policy absent — les fonctionnalités navigateur (caméra, micro, géolocalisation) ne sont pas restreintes.",
    recommendation: "Ajoutez : Permissions-Policy: geolocation=(), microphone=(), camera=()",
    scoreImpact: 2,
  },
  {
    header: "Cross-Origin-Embedder-Policy",
    severity: "low" as const,
    description: "COEP absent — l'isolation cross-origin n'est pas activée, risque d'attaques Spectre.",
    recommendation: "Ajoutez : Cross-Origin-Embedder-Policy: require-corp",
    scoreImpact: 2,
  },
  {
    header: "Cross-Origin-Opener-Policy",
    severity: "low" as const,
    description: "COOP absent — risque de fuite d'informations entre fenêtres cross-origin.",
    recommendation: "Ajoutez : Cross-Origin-Opener-Policy: same-origin",
    scoreImpact: 2,
  },
];

// ─── Static CVE Knowledge Base ────────────────────────────────────────────────

const CVE_KNOWLEDGE_BASE: Record<string, CveEntry[]> = {
  "WordPress": [
    { id: "CVE-2023-2745", description: "WordPress Core — traversée de répertoire via la fonctionnalité de chargement de thèmes, permettant la lecture de fichiers arbitraires.", cvssScore: 8.8, severity: "high", publishedDate: "2023-05-17", url: "https://nvd.nist.gov/vuln/detail/CVE-2023-2745" },
    { id: "CVE-2022-21663", description: "WordPress Core — stockage XSS via les commentaires dans les pages de tableau de bord admin.", cvssScore: 6.4, severity: "medium", publishedDate: "2022-01-06", url: "https://nvd.nist.gov/vuln/detail/CVE-2022-21663" },
    { id: "CVE-2021-29447", description: "WordPress — XXE via le téléchargement de fichiers audio WAV malformés (< 5.6.3).", cvssScore: 7.1, severity: "high", publishedDate: "2021-04-15", url: "https://nvd.nist.gov/vuln/detail/CVE-2021-29447" },
  ],
  "jQuery": [
    { id: "CVE-2020-11023", description: "jQuery < 3.5.0 — XSS via manipulation de HTML contenant des éléments <option> ou <select>.", cvssScore: 6.9, severity: "medium", publishedDate: "2020-04-29", url: "https://nvd.nist.gov/vuln/detail/CVE-2020-11023" },
    { id: "CVE-2019-11358", description: "jQuery < 3.4.0 — pollution de prototype via Object.prototype dans jQuery.extend().", cvssScore: 6.1, severity: "medium", publishedDate: "2019-04-20", url: "https://nvd.nist.gov/vuln/detail/CVE-2019-11358" },
    { id: "CVE-2015-9251", description: "jQuery < 3.0.0 — XSS via l'exécution de scripts cross-domain dans les requêtes AJAX.", cvssScore: 6.1, severity: "medium", publishedDate: "2018-01-18", url: "https://nvd.nist.gov/vuln/detail/CVE-2015-9251" },
  ],
  "Apache": [
    { id: "CVE-2023-25690", description: "Apache HTTP Server 2.4.0-2.4.55 — Request Smuggling via des en-têtes de requête malformés.", cvssScore: 9.8, severity: "critical", publishedDate: "2023-03-07", url: "https://nvd.nist.gov/vuln/detail/CVE-2023-25690" },
    { id: "CVE-2021-41773", description: "Apache 2.4.49 — Path Traversal et RCE via normalisation de chemin défaillante.", cvssScore: 9.8, severity: "critical", publishedDate: "2021-10-05", url: "https://nvd.nist.gov/vuln/detail/CVE-2021-41773" },
    { id: "CVE-2021-42013", description: "Apache 2.4.49-2.4.50 — Path Traversal persistant après le patch de CVE-2021-41773.", cvssScore: 9.8, severity: "critical", publishedDate: "2021-10-07", url: "https://nvd.nist.gov/vuln/detail/CVE-2021-42013" },
  ],
  "Nginx": [
    { id: "CVE-2022-41741", description: "Nginx — corruption mémoire dans le module mp4 via des fichiers mp4 malformés.", cvssScore: 7.8, severity: "high", publishedDate: "2022-10-19", url: "https://nvd.nist.gov/vuln/detail/CVE-2022-41741" },
    { id: "CVE-2021-23017", description: "Nginx — dépassement de tampon d'un octet dans le résolveur DNS.", cvssScore: 9.4, severity: "critical", publishedDate: "2021-06-01", url: "https://nvd.nist.gov/vuln/detail/CVE-2021-23017" },
  ],
  "Drupal": [
    { id: "CVE-2018-7600", description: "Drupal — Drupalgeddon2 : exécution de code à distance sans authentification (RCE critique).", cvssScore: 9.8, severity: "critical", publishedDate: "2018-03-29", url: "https://nvd.nist.gov/vuln/detail/CVE-2018-7600" },
    { id: "CVE-2019-6340", description: "Drupal — RCE via API REST et certains formats de données (JSON, HAL+JSON).", cvssScore: 8.1, severity: "high", publishedDate: "2019-02-21", url: "https://nvd.nist.gov/vuln/detail/CVE-2019-6340" },
  ],
  "Joomla": [
    { id: "CVE-2023-23752", description: "Joomla < 4.2.8 — Accès non autorisé aux endpoints API, fuite de données de configuration.", cvssScore: 5.3, severity: "medium", publishedDate: "2023-02-16", url: "https://nvd.nist.gov/vuln/detail/CVE-2023-23752" },
    { id: "CVE-2021-23132", description: "Joomla — injection d'en-tête dans com_media, permettant des attaques SSRF.", cvssScore: 7.5, severity: "high", publishedDate: "2021-01-26", url: "https://nvd.nist.gov/vuln/detail/CVE-2021-23132" },
  ],
  "Next.js": [
    { id: "CVE-2025-29927", description: "Next.js — contournement d'authentification via manipulation de l'en-tête x-middleware-subrequest.", cvssScore: 9.1, severity: "critical", publishedDate: "2025-03-22", url: "https://nvd.nist.gov/vuln/detail/CVE-2025-29927" },
    { id: "CVE-2024-34351", description: "Next.js — SSRF via des en-têtes Host malformés dans les actions serveur.", cvssScore: 7.5, severity: "high", publishedDate: "2024-05-09", url: "https://nvd.nist.gov/vuln/detail/CVE-2024-34351" },
  ],
  "Bootstrap": [
    { id: "CVE-2019-8331", description: "Bootstrap < 4.3.1 — XSS dans le composant tooltip/popover via l'attribut data-template.", cvssScore: 6.1, severity: "medium", publishedDate: "2019-02-20", url: "https://nvd.nist.gov/vuln/detail/CVE-2019-8331" },
    { id: "CVE-2018-14040", description: "Bootstrap < 4.1.2 — XSS dans collapse data-parent.", cvssScore: 6.1, severity: "medium", publishedDate: "2018-07-13", url: "https://nvd.nist.gov/vuln/detail/CVE-2018-14040" },
  ],
  "Shopify": [
    { id: "CVE-2021-21058", description: "Shopify — XSS stocké dans les thèmes de boutique via les métachamps de produits.", cvssScore: 7.4, severity: "high", publishedDate: "2021-01-14", url: "https://nvd.nist.gov/vuln/detail/CVE-2021-21058" },
  ],
  "WooCommerce": [
    { id: "CVE-2023-28121", description: "WooCommerce Payments — contournement d'authentification permettant l'accès admin non autorisé.", cvssScore: 9.8, severity: "critical", publishedDate: "2023-03-30", url: "https://nvd.nist.gov/vuln/detail/CVE-2023-28121" },
    { id: "CVE-2022-2099", description: "WooCommerce — XSS stocké dans les champs de panier via les paramètres produit.", cvssScore: 5.4, severity: "medium", publishedDate: "2022-06-27", url: "https://nvd.nist.gov/vuln/detail/CVE-2022-2099" },
  ],
  "Angular": [
    { id: "CVE-2019-10768", description: "Angular < 1.7.9 — XSS dans le service $sanitize via des URL de données malformées.", cvssScore: 7.5, severity: "high", publishedDate: "2019-11-19", url: "https://nvd.nist.gov/vuln/detail/CVE-2019-10768" },
  ],
  "Cloudflare": [],
  "Google Analytics": [],
  "Gatsby": [],
  "React": [],
  "Vue.js": [],
};

// ─── HTTP Helper ──────────────────────────────────────────────────────────────

function makeRequest(
  urlStr: string,
  timeoutMs = 10000,
  extraHeaders: Record<string, string> = {}
): Promise<{ statusCode: number; headers: Record<string, string | string[]>; body: string; finalUrl: string }> {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr);
    const lib = parsed.protocol === "https:" ? https : http;

    const options = {
      hostname: parsed.hostname,
      port: parsed.port || (parsed.protocol === "https:" ? 443 : 80),
      path: parsed.pathname + parsed.search,
      method: "GET",
      headers: {
        "User-Agent": "SecAnalyzer912/1.0 (audit de sécurité - non-destructif)",
        Accept: "text/html,application/xhtml+xml,application/xml,application/json;q=0.9,*/*;q=0.8",
        "Accept-Language": "fr-FR,fr;q=0.9,en;q=0.8",
        ...extraHeaders,
      },
      rejectUnauthorized: false,
      timeout: timeoutMs,
    };

    const req = lib.request(options, (res) => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", (chunk) => {
        body += chunk;
        if (body.length > 500000) {
          resolve({ statusCode: res.statusCode ?? 0, headers: res.headers as Record<string, string | string[]>, body, finalUrl: urlStr });
          res.destroy();
        }
      });
      res.on("end", () => {
        resolve({
          statusCode: res.statusCode ?? 0,
          headers: res.headers as Record<string, string | string[]>,
          body,
          finalUrl: urlStr,
        });
      });
    });

    req.on("timeout", () => { req.destroy(); reject(new Error("Délai d'attente dépassé")); });
    req.on("error", reject);
    req.end();
  });
}

function normalizeUrl(rawUrl: string): string {
  if (!rawUrl.startsWith("http://") && !rawUrl.startsWith("https://")) {
    rawUrl = "https://" + rawUrl;
  }
  return rawUrl;
}

async function fetchPage(url: string, max = 5) {
  let current = url;
  for (let i = 0; i <= max; i++) {
    const r = await makeRequest(current);
    const loc = r.headers["location"];
    if (r.statusCode >= 300 && r.statusCode < 400 && typeof loc === "string") {
      current = new URL(loc, current).href;
      continue;
    }
    return { ...r, finalUrl: current };
  }
  throw new Error("Trop de redirections");
}

function checkTls(url: URL): Promise<{ valid: boolean; expiry: string | null; issuer: string | null; error: string | null }> {
  return new Promise((resolve) => {
    const fail = (error: string) => resolve({ valid: false, expiry: null, issuer: null, error });
    const socket = tls.connect(
      { host: url.hostname, port: Number(url.port) || 443, servername: url.hostname, rejectUnauthorized: false },
      () => {
        const cert = socket.getPeerCertificate();
        resolve({
          valid: socket.authorized,
          expiry: cert.valid_to ?? null,
          issuer: String(cert.issuer?.O ?? cert.issuer?.CN ?? "") || null,
          error: socket.authorized ? null : String(socket.authorizationError),
        });
        socket.end();
      }
    );
    socket.setTimeout(6000, () => { socket.destroy(); fail("Délai TLS dépassé"); });
    socket.on("error", (e) => fail(e.message));
  });
}

// ─── DNS / OSINT ──────────────────────────────────────────────────────────────

async function resolveIp(hostname: string): Promise<string | null> {
  try {
    const result = await dns.lookup(hostname);
    return result.address;
  } catch {
    return null;
  }
}

async function getDnsRecords(hostname: string): Promise<string[]> {
  const records: string[] = [];
  const checks: Promise<void>[] = [
    dns.resolve(hostname, "A").then((r) => { r.map((x) => `A: ${x}`).forEach((x) => records.push(x)); }).catch(() => {}),
    dns.resolve(hostname, "AAAA").then((r) => { r.map((x) => `AAAA: ${x}`).forEach((x) => records.push(x)); }).catch(() => {}),
    dns.resolve(hostname, "MX").then((r) => { r.map((x) => `MX: ${x.exchange} (priorité ${x.priority})`).forEach((x) => records.push(x)); }).catch(() => {}),
    dns.resolve(hostname, "TXT").then((r) => { r.flat().slice(0, 5).map((x) => `TXT: ${x.substring(0, 100)}`).forEach((x) => records.push(x)); }).catch(() => {}),
    dns.resolve(hostname, "NS").then((r) => { r.map((x) => `NS: ${x}`).forEach((x) => records.push(x)); }).catch(() => {}),
    dns.resolve(hostname, "CNAME").then((r) => { r.map((x) => `CNAME: ${x}`).forEach((x) => records.push(x)); }).catch(() => {}),
    dns.resolve(hostname, "SOA").then((r) => { records.push(`SOA: ${r.nsname} - ${r.hostmaster}`); }).catch(() => {}),
  ];
  await Promise.allSettled(checks);
  return records;
}

async function fetchIpInfo(ip: string): Promise<{ country: string | null; city: string | null; org: string | null }> {
  const token = process.env.IPINFO_API_KEY;
  const urlStr = token ? `https://ipinfo.io/${ip}?token=${token}` : `https://ipinfo.io/${ip}/json`;
  try {
    const resp = await makeRequest(urlStr, 5000);
    const data = JSON.parse(resp.body);
    return { country: data.country ?? null, city: data.city ?? null, org: data.org ?? null };
  } catch {
    return { country: null, city: null, org: null };
  }
}

async function fetchWhoisInfo(domain: string): Promise<{ domainAge: string | null; registrar: string | null }> {
  const apiKey = process.env.WHOISXML_API_KEY;
  if (!apiKey) return { domainAge: null, registrar: "Clé API WhoisXML non configurée" };
  try {
    const urlStr = `https://www.whoisxmlapi.com/whoisserver/WhoisService?apiKey=${apiKey}&domainName=${domain}&outputFormat=JSON`;
    const resp = await makeRequest(urlStr, 5000);
    const data = JSON.parse(resp.body);
    const whois = data?.WhoisRecord;
    const createdDate = whois?.registryData?.createdDate ?? whois?.createdDate ?? null;
    const registrar = whois?.registrarName ?? null;
    let domainAge: string | null = null;
    if (createdDate) {
      const years = Math.floor((Date.now() - new Date(createdDate).getTime()) / (365.25 * 24 * 3600 * 1000));
      domainAge = years > 0 ? `${years} an${years !== 1 ? "s" : ""}` : "Moins d'un an";
    }
    return { domainAge, registrar };
  } catch {
    return { domainAge: null, registrar: null };
  }
}

async function checkVirusTotal(domain: string): Promise<string | null> {
  const apiKey = process.env.VIRUSTOTAL_API_KEY;
  if (!apiKey) return "Clé API VirusTotal non configurée";
  try {
    const resp = await makeRequest(`https://www.virustotal.com/api/v3/domains/${domain}`, 8000, { "x-apikey": apiKey });
    const data = JSON.parse(resp.body);
    const stats = data?.data?.attributes?.last_analysis_stats;
    if (stats) return `Malveillant : ${stats.malicious}, Suspect : ${stats.suspicious}, Sûr : ${stats.harmless}`;
    return null;
  } catch {
    return null;
  }
}

// ─── Technology Detection ─────────────────────────────────────────────────────

const TECH_PATTERNS: Array<{ name: string; category: string; pattern: RegExp; version?: RegExp }> = [
  { name: "WordPress", category: "CMS", pattern: /wp-content|wp-includes|wordpress/i, version: /WordPress\s+([\d.]+)/i },
  { name: "Drupal", category: "CMS", pattern: /drupal\.org|drupal\.js|drupal\/settings/i, version: /Drupal\s+([\d.]+)/i },
  { name: "Joomla", category: "CMS", pattern: /joomla/i, version: /Joomla!\s*([\d.]+)/i },
  { name: "React", category: "Framework JavaScript", pattern: /__reactFiber|__reactProps|react-dom|data-reactroot/i },
  { name: "Angular", category: "Framework JavaScript", pattern: /ng-version=|angular\.(?:min\.)?js|ng-app|ng-controller/i, version: /ng-version="([\d.]+)"/i },
  { name: "Vue.js", category: "Framework JavaScript", pattern: /vue(?:\.min)?\.js|__vue__|vue-router/i, version: /Vue\.version\s*=\s*["']([\d.]+)/i },
  { name: "jQuery", category: "Bibliothèque JavaScript", pattern: /jquery(?:\.min)?\.js|jquery\s+v[\d.]+|\$\.fn\.jquery/i, version: /jquery[\s/-]+([\d.]+)/i },
  { name: "Bootstrap", category: "Framework CSS", pattern: /bootstrap(?:\.min)?\.(?:js|css)|bootstrap@[\d.]+/i, version: /bootstrap@([\d.]+)/i },
  { name: "Next.js", category: "Framework", pattern: /__NEXT_DATA__|next\/dist|_next\/static/i, version: /"version":"([\d.]+)"/i },
  { name: "Gatsby", category: "Framework", pattern: /gatsby-image|__gatsby|gatsby-plugin/i },
  { name: "Nginx", category: "Serveur Web", pattern: /nginx/i, version: /nginx\/([\d.]+)/i },
  { name: "Apache", category: "Serveur Web", pattern: /apache/i, version: /Apache\/([\d.]+)/i },
  { name: "Cloudflare", category: "CDN / Sécurité", pattern: /cloudflare|cf-ray|__cfduid/i },
  { name: "Google Analytics", category: "Analytique", pattern: /google-analytics\.com\/analytics\.js|gtag\.js|ga\s*\(/i },
  { name: "Shopify", category: "E-commerce", pattern: /cdn\.shopify\.com|shopify\.com\/s\//i },
  { name: "WooCommerce", category: "E-commerce", pattern: /woocommerce|wc-ajax|wc-api/i },
  { name: "PHP", category: "Langage serveur", pattern: /\.php(?:\?|$)|X-Powered-By:\s*PHP/i, version: /PHP\/([\d.]+)/i },
  { name: "ASP.NET", category: "Framework serveur", pattern: /ASP\.NET|__VIEWSTATE|__EVENTVALIDATION/i, version: /ASP\.NET\s+Version:([\d.]+)/i },
  { name: "Laravel", category: "Framework serveur", pattern: /laravel_session|laravel\/framework/i },
  { name: "Django", category: "Framework serveur", pattern: /csrfmiddlewaretoken|django\.js/i },
  { name: "Ruby on Rails", category: "Framework serveur", pattern: /authenticity_token|rails-ujs|data-remote="true"/i },
];

function getTechCves(name: string): CveEntry[] {
  return CVE_KNOWLEDGE_BASE[name] ?? [];
}

function detectTechnologies(body: string, headers: Record<string, string | string[]>): TechnologyResult[] {
  const lowerHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    lowerHeaders[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : v;
  }

  const technologies: TechnologyResult[] = [];
  const combined = body.substring(0, 100000) + "\n" + JSON.stringify(lowerHeaders);

  const addTech = (name: string, category: string, version: string | null) => {
    if (!technologies.find((t) => t.name.toLowerCase() === name.toLowerCase())) {
      const cves = version ? getTechCves(name) : [];
      const highestCvss = cves.length ? Math.max(...cves.map((c) => c.cvssScore ?? 0)) : null;
      const riskLevel = "low" as const;
      technologies.push({ name, category, version, cveCount: cves.length, highestCvss: highestCvss || null, cves, riskLevel });
    }
  };

  const serverHeader = lowerHeaders["server"];
  if (serverHeader) {
    const versionMatch = serverHeader.match(/([\d.]+)/);
    addTech(serverHeader.split("/")[0].trim(), "Serveur Web", versionMatch ? versionMatch[1] : null);
  }

  const poweredBy = lowerHeaders["x-powered-by"];
  if (poweredBy) {
    const versionMatch = poweredBy.match(/([\d.]+)/);
    addTech(poweredBy.split("/")[0].trim(), "Framework", versionMatch ? versionMatch[1] : null);
  }

  for (const tech of TECH_PATTERNS) {
    if (tech.pattern.test(combined)) {
      const versionMatch = tech.version ? tech.version.exec(combined) : null;
      addTech(tech.name, tech.category, versionMatch ? versionMatch[1] : null);
    }
  }

  return technologies;
}

// ─── Security Headers ─────────────────────────────────────────────────────────

function parseSecurityHeaders(headers: Record<string, string | string[]>): SecurityHeaderResult[] {
  const lowerHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    lowerHeaders[k.toLowerCase()] = Array.isArray(v) ? v[0] : v;
  }

  return SECURITY_HEADERS_CONFIG.map(({ header, severity, description, recommendation, scoreImpact }) => {
    const key = header.toLowerCase();
    const value = lowerHeaders[key] ?? null;
    const present = value !== null;
    return {
      header,
      present,
      value,
      severity,
      description: present ? `${header} est présent et configuré.` : description,
      recommendation: present ? "Configuration en place. Vérifiez régulièrement la valeur." : recommendation,
      scoreImpact: present ? 0 : scoreImpact,
    };
  });
}

// ─── Cookie Analysis ──────────────────────────────────────────────────────────

function parseCookies(headers: Record<string, string | string[]>): CookieResult[] {
  const setCookie = headers["set-cookie"];
  if (!setCookie) return [];

  const cookies = Array.isArray(setCookie) ? setCookie : [setCookie];
  return cookies.map((cookieStr) => {
    const parts = cookieStr.split(";").map((p) => p.trim());
    const nameVal = parts[0].split("=");
    const name = nameVal[0]?.trim() ?? "inconnu";
    const secure = parts.some((p) => p.toLowerCase() === "secure");
    const httpOnly = parts.some((p) => p.toLowerCase() === "httponly");
    const sameSitePart = parts.find((p) => p.toLowerCase().startsWith("samesite="));
    const sameSite = sameSitePart ? sameSitePart.split("=")[1]?.trim() ?? null : null;
    const maxAgePart = parts.find((p) => p.toLowerCase().startsWith("max-age="));
    const maxAge = maxAgePart ? parseInt(maxAgePart.split("=")[1] ?? "0") : null;

    const issues: string[] = [];
    if (!secure) issues.push("Attribut Secure manquant — le cookie peut être transmis sur HTTP non chiffré");
    if (!httpOnly) issues.push("Attribut HttpOnly manquant — le cookie est accessible via JavaScript (risque XSS)");
    if (!sameSite) issues.push("Attribut SameSite manquant — risque de CSRF (Cross-Site Request Forgery)");
    else if (sameSite.toLowerCase() === "none" && !secure) issues.push("SameSite=None sans Secure — configuration invalide et risquée");
    if (maxAge !== null && maxAge > 365 * 24 * 3600) issues.push(`Durée de vie excessive : ${Math.round(maxAge / 86400)} jours`);

    const isSessionCookie = name.toLowerCase().includes("session") || name.toLowerCase().includes("sess") || name.toLowerCase().startsWith("phpsessid") || name.toLowerCase().startsWith("jsessionid");
    if (isSessionCookie && !secure) issues.push("Cookie de session sans Secure — critique pour les sessions d'authentification");

    let riskLevel: "low" | "medium" | "high" = "low";
    if (issues.length >= 3 || (isSessionCookie && issues.length > 0)) riskLevel = "high";
    else if (issues.length >= 1) riskLevel = "medium";

    const rec = issues.length === 0
      ? "Cookie correctement configuré."
      : `Corrigez ce cookie : ${name}=...; Secure; HttpOnly; SameSite=Strict`;

    return { name, secure, httpOnly, sameSite, riskLevel, issues, recommendation: rec };
  });
}

// ─── Link Extraction ──────────────────────────────────────────────────────────

function extractLinks(body: string, baseUrl: string): LinkResult[] {
  const parsed = new URL(baseUrl);
  const baseHost = parsed.hostname;

  const patterns = [
    /href=["']([^"'#\s]+)["']/gi,
    /(?:src|action|data-href|data-url)=["']([^"'#\s]+)["']/gi,
    /window\.location(?:\.href)?\s*=\s*["']([^"']+)["']/gi,
    /(?:fetch|axios\.get|axios\.post)\s*\(\s*["']([^"']+)["']/gi,
  ];

  const found = new Set<string>();
  for (const pattern of patterns) {
    let match;
    while ((match = pattern.exec(body)) !== null) found.add(match[1]);
  }

  const results: LinkResult[] = [];

  for (const href of found) {
    if (href.startsWith("javascript:") || href.startsWith("mailto:") || href.startsWith("tel:") || href.startsWith("data:")) continue;

    let fullUrl: string;
    try {
      fullUrl = new URL(href, baseUrl).href;
    } catch {
      continue;
    }

    let linkParsed: URL;
    try {
      linkParsed = new URL(fullUrl);
    } catch {
      continue;
    }

    const isInternal = linkParsed.hostname === baseHost;
    const params = [...linkParsed.searchParams.keys()];
    const hasParams = params.length > 0;

    let riskLevel: "low" | "medium" | "high" | "critical" = "low";
    let paramRisk: string | null = null;
    const suspectedVulns: string[] = [];

    if (hasParams) {
      const critRisk = params.filter((p) => CRITICAL_RISK_PARAMS.includes(p.toLowerCase()));
      const highRisk = params.filter((p) => HIGH_RISK_PARAMS.includes(p.toLowerCase()));
      const medRisk = params.filter((p) => MEDIUM_RISK_PARAMS.includes(p.toLowerCase()));

      if (critRisk.length > 0) {
        riskLevel = "critical";
        paramRisk = `Paramètres critiques détectés : ${critRisk.join(", ")}`;
        if (critRisk.some((p) => ["file", "path", "include", "template", "view"].includes(p))) suspectedVulns.push("LFI/RFI");
        if (critRisk.some((p) => ["cmd", "exec", "command", "shell", "run"].includes(p))) suspectedVulns.push("RCE");
      } else if (highRisk.length > 0) {
        riskLevel = "high";
        paramRisk = `Paramètres à haut risque : ${highRisk.join(", ")}`;
        if (highRisk.some((p) => IDOR_PARAMS.includes(p))) suspectedVulns.push("IDOR");
        if (highRisk.some((p) => SSRF_PARAMS.includes(p))) suspectedVulns.push("SSRF");
        if (highRisk.some((p) => ["redirect", "next", "dest", "return", "callback"].includes(p))) suspectedVulns.push("Redirection Ouverte");
      } else if (medRisk.length > 0) {
        riskLevel = "medium";
        paramRisk = `Paramètres à risque moyen : ${medRisk.join(", ")}`;
        if (medRisk.some((p) => ["search", "q", "query", "name", "input", "text"].includes(p))) suspectedVulns.push("XSS");
      }

      // Check for SQLi patterns in param names
      const sqliNames = params.filter((p) => ["id", "user_id", "cat", "category", "item", "product", "page_id", "article_id"].includes(p.toLowerCase()));
      if (sqliNames.length > 0 && !suspectedVulns.includes("SQLi")) suspectedVulns.push("SQLi");
    }

    if (results.length < 300) {
      results.push({ url: fullUrl, type: isInternal ? "internal" : "external", hasParams, params, riskLevel, paramRisk, suspectedVulns });
    }
  }

  return results;
}

// ─── Vulnerability Detection ──────────────────────────────────────────────────

const DB_ERROR_PATTERNS = [
  /SQL syntax.*MySQL/i, /Warning.*mysql_/i, /valid MySQL result/i,
  /MySqlException/i, /ORA-\d{5}/i, /Oracle error/i,
  /Microsoft SQL Server/i, /SQLSTATE\[\d+\]/i, /PostgreSQL.*ERROR/i,
  /Warning.*pg_/i, /Exception.*DriverManager/i, /JDBC Exception/i,
  /Unclosed quotation mark/i, /quoted string not properly terminated/i,
  /syntax error at or near/i, /You have an error in your SQL/i,
];

const XSS_REFLECTION_TEST = "<sap-xss-probe-7x>";
const SQLI_PROBE = "'";

async function testSQLiReflection(url: string, param: string): Promise<{ confirmed: boolean; evidence: string | null }> {
  try {
    const parsed = new URL(url);
    parsed.searchParams.set(param, SQLI_PROBE);
    const resp = await makeRequest(parsed.href, 6000);
    const matched = DB_ERROR_PATTERNS.find((p) => p.test(resp.body));
    if (matched) {
      const snippet = resp.body.match(matched)?.[0] ?? "Erreur BD détectée";
      return { confirmed: true, evidence: `Erreur BD dans la réponse : "${snippet.substring(0, 100)}"` };
    }
    return { confirmed: false, evidence: null };
  } catch {
    return { confirmed: false, evidence: null };
  }
}

async function testXSSReflection(url: string, param: string): Promise<{ confirmed: boolean; evidence: string | null }> {
  try {
    const parsed = new URL(url);
    parsed.searchParams.set(param, XSS_REFLECTION_TEST);
    const resp = await makeRequest(parsed.href, 6000);
    if (resp.body.includes(XSS_REFLECTION_TEST)) {
      return { confirmed: true, evidence: `Payload réfléchi non encodé dans la réponse HTML` };
    }
    return { confirmed: false, evidence: null };
  } catch {
    return { confirmed: false, evidence: null };
  }
}

async function detectVulnerabilities(
  links: LinkResult[],
  headers: Record<string, string | string[]>,
  body: string,
  baseUrl: string,
  quickMode: boolean
): Promise<VulnFinding[]> {
  const findings: VulnFinding[] = [];
  const lowerHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    lowerHeaders[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : v;
  }

  // Parameter-based vulnerability detection with active probing (non-quickMode)
  const sqliParams = ["id", "user_id", "uid", "item_id", "product_id", "cat", "category_id", "page_id", "article", "news_id", "p", "pid", "cid"];
  const xssParams = ["search", "q", "query", "name", "title", "message", "comment", "input", "text", "s", "keyword", "term"];
  const lfiParams = ["file", "path", "include", "template", "page", "view", "load", "document", "folder", "root", "dir", "f"];
  const rfiParams = ["url", "src", "source", "remote", "data", "fetch"];
  const redirectParams = ["url", "redirect", "next", "dest", "destination", "redir", "return", "return_url", "callback", "goto", "target", "back"];
  const ssrfParams = SSRF_PARAMS;
  const idorParams = IDOR_PARAMS;

  const seen = new Set<string>();
  const key = (type: string, url: string, param: string) => `${type}:${url}:${param}`;

  const probePromises: Promise<void>[] = [];

  for (const link of links.slice(0, 50)) {
    for (const param of link.params) {
      const pl = param.toLowerCase();

      if (sqliParams.includes(pl) && !seen.has(key("sqli", link.url, param))) {
        seen.add(key("sqli", link.url, param));
        const finding: VulnFinding = {
          type: "sqli",
          endpoint: link.url,
          parameter: param,
          severity: "high",
          confirmed: false,
          description: `Le paramètre '${param}' est un vecteur potentiel d'injection SQL. Les paramètres numériques accédant à des ressources en base de données sont une cible prioritaire.`,
          evidence: `Paramètre '${param}' détecté dans : ${link.url}`,
          recommendation: `Utilisez exclusivement des requêtes paramétrées (prepared statements) pour le paramètre '${param}'. Implémentez un ORM avec validation de type stricte.`,
          cwe: "CWE-89",
          cvssScore: 8.6,
          remediationSteps: [
            "Remplacez toutes les interpolations SQL directes par des requêtes paramétrées",
            `Validez le type du paramètre '${param}' (doit être un entier)`,
            "Implémentez un WAF avec règles anti-SQLi (ModSecurity, Cloudflare WAF)",
            "Activez la journalisation des erreurs BD sans les exposer à l'utilisateur",
            "Exécutez l'utilisateur de base de données avec des privilèges minimaux (principe du moindre privilège)",
          ],
        };
        findings.push(finding);

        if (!quickMode) {
          probePromises.push(
            testSQLiReflection(link.url, param).then(({ confirmed, evidence }) => {
              if (confirmed) {
                finding.confirmed = true;
                finding.severity = "critical";
                finding.cvssScore = 9.8;
                finding.evidence = evidence;
                finding.description = `CONFIRMÉ — Injection SQL active sur le paramètre '${param}'. Une erreur de base de données a été détectée dans la réponse suite à l'injection d'un payload de test.`;
              }
            })
          );
        }
      }

      if (xssParams.includes(pl) && !seen.has(key("xss", link.url, param))) {
        seen.add(key("xss", link.url, param));
        const finding: VulnFinding = {
          type: "xss",
          endpoint: link.url,
          parameter: param,
          severity: "medium",
          confirmed: false,
          description: `Le paramètre '${param}' peut être reflété dans la réponse HTML sans encodage, créant un risque XSS réfléchi.`,
          evidence: `Paramètre de saisie utilisateur '${param}' détecté dans : ${link.url}`,
          recommendation: `Encodez toutes les sorties HTML pour le paramètre '${param}'. Implémentez un en-tête CSP strict.`,
          cwe: "CWE-79",
          cvssScore: 6.1,
          remediationSteps: [
            "Encodez toutes les sorties contrôlées par l'utilisateur en HTML (htmlspecialchars en PHP, etc.)",
            "Implémentez un Content-Security-Policy strict : default-src 'self'",
            "Utilisez des frameworks modernes qui échappent automatiquement les variables (React, Angular, Vue)",
            "Activez X-XSS-Protection: 1; mode=block pour les anciens navigateurs",
            "Auditez tous les points d'injection de données dynamiques dans les templates",
          ],
        };
        findings.push(finding);

        if (!quickMode) {
          probePromises.push(
            testXSSReflection(link.url, param).then(({ confirmed, evidence }) => {
              if (confirmed) {
                finding.confirmed = true;
                finding.severity = "high";
                finding.cvssScore = 7.4;
                finding.evidence = evidence;
                finding.description = `CONFIRMÉ — XSS réfléchi sur le paramètre '${param}'. Le payload de test a été réfléchi dans la réponse sans encodage.`;
              }
            })
          );
        }
      }

      if (lfiParams.includes(pl) && !seen.has(key("lfi", link.url, param))) {
        seen.add(key("lfi", link.url, param));
        findings.push({
          type: "lfi",
          endpoint: link.url,
          parameter: param,
          severity: "critical",
          confirmed: false,
          description: `Le paramètre '${param}' est un vecteur classique d'Inclusion de Fichier Local (LFI). Des paramètres contrôlant l'accès au système de fichiers permettent souvent la lecture de fichiers sensibles (/etc/passwd, clés SSH, fichiers de configuration).`,
          evidence: `Paramètre de chemin de fichier '${param}' détecté dans : ${link.url}`,
          recommendation: `Supprimez immédiatement le paramètre '${param}' de l'URL. N'utilisez jamais les entrées utilisateur pour construire des chemins de fichiers.`,
          cwe: "CWE-98",
          cvssScore: 9.1,
          remediationSteps: [
            "Supprimez le paramètre de chemin de fichier de l'URL publique",
            "Utilisez une liste blanche de noms de fichiers autorisés (whitelist)",
            "Ne concaténez jamais des entrées utilisateur avec des chemins de fichiers",
            "Utilisez realpath() et vérifiez que le chemin résolu reste dans le répertoire autorisé",
            "Configurez open_basedir en PHP pour restreindre l'accès au système de fichiers",
            "Exécutez l'application avec des permissions minimales (non-root)",
          ],
        });
      }

      if (rfiParams.includes(pl) && !seen.has(key("rfi", link.url, param))) {
        seen.add(key("rfi", link.url, param));
        findings.push({
          type: "rfi",
          endpoint: link.url,
          parameter: param,
          severity: "critical",
          confirmed: false,
          description: `Le paramètre '${param}' peut permettre une Inclusion de Fichier Distant (RFI). Un attaquant peut charger du code malveillant depuis un serveur externe.`,
          evidence: `Paramètre de source distante '${param}' détecté dans : ${link.url}`,
          recommendation: `Désactivez allow_url_include en PHP. Validez et filtrez strictement toutes les URL fournies par l'utilisateur.`,
          cwe: "CWE-98",
          cvssScore: 9.8,
          remediationSteps: [
            "Désactivez allow_url_include = Off dans php.ini",
            "Validez toutes les URL via une liste blanche de domaines autorisés",
            "Implémentez une sandbox pour l'exécution de contenu distant",
            "Auditez tout le code qui inclut des ressources externes",
          ],
        });
      }

      if (redirectParams.includes(pl) && !seen.has(key("open_redirect", link.url, param))) {
        seen.add(key("open_redirect", link.url, param));
        findings.push({
          type: "open_redirect",
          endpoint: link.url,
          parameter: param,
          severity: "medium",
          confirmed: false,
          description: `Le paramètre '${param}' peut permettre des redirections ouvertes, facilitant les attaques de phishing et de vol de tokens OAuth.`,
          evidence: `Paramètre de redirection '${param}' détecté dans : ${link.url}`,
          recommendation: `Validez toutes les destinations de redirection par rapport à une liste blanche de domaines autorisés.`,
          cwe: "CWE-601",
          cvssScore: 6.1,
          remediationSteps: [
            "Maintenez une liste blanche explicite des URL de redirection autorisées",
            "Rejetez toutes les URL absolues dans les paramètres de redirection",
            "Utilisez des identifiants indirects (tokens) plutôt que des URL directes",
            "Validez le schéma URL (rejetez javascript:, data:, etc.)",
          ],
        });
      }

      if (ssrfParams.includes(pl) && !seen.has(key("ssrf", link.url, param))) {
        seen.add(key("ssrf", link.url, param));
        findings.push({
          type: "ssrf",
          endpoint: link.url,
          parameter: param,
          severity: "high",
          confirmed: false,
          description: `Le paramètre '${param}' accepte potentiellement des URL arbitraires, ce qui peut permettre au serveur d'initier des requêtes vers des ressources internes (SSRF — Server-Side Request Forgery). Cela peut exposer des services internes, des métadonnées cloud (AWS/GCP/Azure) et des APIs internes.`,
          evidence: `Paramètre acceptant des URL '${param}' détecté dans : ${link.url}`,
          recommendation: `Implémentez une liste blanche de domaines autorisés. Bloquez les plages IP privées (10.x.x.x, 172.16.x.x, 192.168.x.x, 169.254.x.x).`,
          cwe: "CWE-918",
          cvssScore: 8.6,
          remediationSteps: [
            "Validez et filtrez toutes les URL fournies par l'utilisateur côté serveur",
            "Bloquez les requêtes vers les plages IP privées et localhost",
            "Bloquez l'accès aux endpoints de métadonnées cloud (169.254.169.254)",
            "Utilisez une liste blanche de domaines autorisés (pas une liste noire)",
            "Résolvez le DNS avant la requête et vérifiez l'IP résultante",
            "Implémentez un proxy sortant avec filtrage des destinations autorisées",
          ],
        });
      }

      if (idorParams.includes(pl) && !seen.has(key("idor", link.url, param))) {
        seen.add(key("idor", link.url, param));
        findings.push({
          type: "idor",
          endpoint: link.url,
          parameter: param,
          severity: "high",
          confirmed: false,
          description: `Le paramètre '${param}' est un identifiant potentiellement prévisible ou séquentiel (IDOR — Insecure Direct Object Reference). Sans contrôle d'autorisation côté serveur, un attaquant peut accéder aux données d'autres utilisateurs en modifiant cet identifiant.`,
          evidence: `Identifiant direct '${param}' exposé dans : ${link.url}`,
          recommendation: `Implémentez des contrôles d'autorisation stricts côté serveur pour chaque accès à des ressources par identifiant.`,
          cwe: "CWE-639",
          cvssScore: 8.1,
          remediationSteps: [
            "Vérifiez côté serveur que l'utilisateur courant est autorisé à accéder à chaque ressource",
            "Remplacez les IDs séquentiels par des UUIDs aléatoires non prévisibles",
            "Implémentez des logs d'accès pour détecter les énumérations",
            "Testez les contrôles d'accès avec des comptes utilisateurs différents",
            "Utilisez des access tokens signés avec l'identité de l'utilisateur incluse",
          ],
        });
      }
    }
  }

  // Run all probes in parallel
  if (probePromises.length > 0) {
    await Promise.allSettled(probePromises);
  }

  // Header-based vulnerabilities
  const sensitiveHeaders = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "x-drupal-cache", "x-joomla-version"];
  for (const h of sensitiveHeaders) {
    if (lowerHeaders[h] && !seen.has(key("info_disclosure", baseUrl, h))) {
      seen.add(key("info_disclosure", baseUrl, h));
      findings.push({
        type: "info_disclosure",
        endpoint: baseUrl,
        parameter: null,
        severity: "low",
        confirmed: true,
        description: `L'en-tête '${h}: ${lowerHeaders[h]}' révèle des informations sur la pile technologique.`,
        evidence: `${h}: ${lowerHeaders[h]}`,
        recommendation: `Supprimez ou masquez l'en-tête '${h}' dans la configuration du serveur.`,
        cwe: "CWE-200",
        cvssScore: 3.7,
        remediationSteps: [
          `Supprimez l'en-tête '${h}' dans la configuration serveur (Nginx: server_tokens off; Apache: ServerTokens Prod)`,
          "Auditez tous les en-têtes HTTP exposés et supprimez les informations de version",
          "Implémentez un WAF pour filtrer les en-têtes de réponse sensibles",
        ],
      });
    }
  }

  if (!lowerHeaders["strict-transport-security"]) {
    findings.push({
      type: "misconfig",
      endpoint: baseUrl,
      parameter: null,
      severity: "high",
      confirmed: true,
      description: "HSTS (HTTP Strict Transport Security) absent — les utilisateurs peuvent être redirigés vers HTTP par un attaquant (attaque SSL Stripping).",
      evidence: "En-tête Strict-Transport-Security absent",
      recommendation: "Activez HSTS : Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
      cwe: "CWE-319",
      cvssScore: 7.4,
      remediationSteps: [
        "Ajoutez l'en-tête Strict-Transport-Security à toutes les réponses HTTPS",
        "Définissez max-age=31536000 (1 an minimum)",
        "Incluez includeSubDomains si tous vos sous-domaines sont en HTTPS",
        "Enregistrez votre domaine dans la liste HSTS preload (hstspreload.org)",
      ],
    });
  }

  if (!lowerHeaders["content-security-policy"]) {
    findings.push({
      type: "misconfig",
      endpoint: baseUrl,
      parameter: null,
      severity: "high",
      confirmed: true,
      description: "CSP (Content Security Policy) absent — risque d'attaques XSS et d'injection de données sans restriction de sources autorisées.",
      evidence: "En-tête Content-Security-Policy absent",
      recommendation: "Implémentez un CSP strict : Content-Security-Policy: default-src 'self'",
      cwe: "CWE-693",
      cvssScore: 6.8,
      remediationSteps: [
        "Définissez Content-Security-Policy: default-src 'self' comme base",
        "Autorisez explicitement chaque source externe nécessaire",
        "Utilisez des nonces ou hashes pour les scripts inline nécessaires",
        "Testez avec CSP en mode report-only avant d'activer le blocage",
        "Utilisez https://csp-evaluator.withgoogle.com/ pour valider votre CSP",
      ],
    });
  }

  // CSRF detection (forms without anti-CSRF tokens)
  const formPattern = /<form[^>]*method=["']?post["']?[^>]*>/gi;
  const csrfTokenPattern = /(?:csrf|_token|authenticity_token|__RequestVerificationToken)/gi;
  const forms = body.match(formPattern) ?? [];
  if (forms.length > 0 && !csrfTokenPattern.test(body)) {
    findings.push({
      type: "csrf",
      endpoint: baseUrl,
      parameter: null,
      severity: "medium",
      confirmed: false,
      description: `${forms.length} formulaire(s) POST détecté(s) sans token anti-CSRF apparent. Cela peut permettre des attaques CSRF forçant des actions au nom d'un utilisateur authentifié.`,
      evidence: `${forms.length} formulaire(s) POST sans protection CSRF visible`,
      recommendation: "Implémentez des tokens CSRF (SameSite=Strict sur les cookies, CSRF tokens côté serveur).",
      cwe: "CWE-352",
      cvssScore: 6.5,
      remediationSteps: [
        "Générez des tokens CSRF uniques par session et par formulaire",
        "Validez le token CSRF côté serveur pour chaque requête POST",
        "Configurez SameSite=Strict sur tous les cookies de session",
        "Vérifiez l'en-tête Origin/Referer pour les requêtes cross-origin",
        "Utilisez le framework standard de protection CSRF de votre framework web",
      ],
    });
  }

  // Email exposure
  const emailRegex = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
  const emailMatches = body.match(emailRegex)?.filter((e) => !e.endsWith(".png") && !e.endsWith(".jpg")) ?? [];
  if (emailMatches.length > 0) {
    findings.push({
      type: "info_disclosure",
      endpoint: baseUrl,
      parameter: null,
      severity: "low",
      confirmed: true,
      description: `${emailMatches.length} adresse(s) e-mail exposée(s) dans le code source. Ces adresses peuvent être collectées par des robots pour du spam ou du phishing ciblé.`,
      evidence: emailMatches.slice(0, 3).join(", "),
      recommendation: "Utilisez des formulaires de contact à la place. Si les e-mails sont nécessaires, obfusquez-les.",
      cwe: "CWE-200",
      cvssScore: 3.1,
      remediationSteps: [
        "Remplacez les e-mails visibles par des formulaires de contact",
        "Si l'affichage est nécessaire, encodez les e-mails en entités HTML",
        "Utilisez des adresses e-mail dédiées (contact@, support@) plutôt que des e-mails personnels",
      ],
    });
  }

  // Comments with sensitive info
  const commentPattern = /<!--[\s\S]*?(?:password|passwd|secret|api[_\s]?key|token|TODO|FIXME|debug|admin)[\s\S]*?-->/gi;
  const sensitiveComments = body.match(commentPattern) ?? [];
  if (sensitiveComments.length > 0) {
    findings.push({
      type: "info_disclosure",
      endpoint: baseUrl,
      parameter: null,
      severity: "medium",
      confirmed: true,
      description: `${sensitiveComments.length} commentaire(s) HTML contenant des informations potentiellement sensibles (mots-clés : password, secret, api_key, token, etc.) détecté(s) dans le code source.`,
      evidence: sensitiveComments[0]?.substring(0, 150) ?? "",
      recommendation: "Supprimez tous les commentaires de debug et les informations sensibles du code source frontend.",
      cwe: "CWE-615",
      cvssScore: 5.3,
      remediationSteps: [
        "Auditez et supprimez tous les commentaires de debug du code de production",
        "Mettez en place une revue de code automatique (grep pour password, secret, etc.)",
        "N'incluez jamais de credentials dans le code source versionné",
        "Utilisez des variables d'environnement pour les secrets",
      ],
    });
  }

  return findings.slice(0, 80);
}

// ─── Score Calculation ────────────────────────────────────────────────────────

function calculateScore(
  headers: SecurityHeaderResult[],
  vulns: VulnFinding[],
  cookies: CookieResult[],
  technologies: TechnologyResult[],
  sslValid: boolean
): { score: number; label: string; breakdown: ScoreBreakdown } {
  // SSL score (20 pts max)
  const sslScore = sslValid ? 20 : 0;

  // Headers score (30 pts max)
  const maxHeaderPoints = SECURITY_HEADERS_CONFIG.reduce((sum, h) => sum + h.scoreImpact, 0);
  const headerDeductions = headers.filter((h) => !h.present).reduce((sum, h) => sum + h.scoreImpact, 0);
  const headerScore = Math.round((1 - headerDeductions / maxHeaderPoints) * 30);

  // Vulnerability score (35 pts max)
  let vulnDeductions = 0;
  for (const v of vulns.filter((x) => x.type !== "misconfig")) {
    if (v.confirmed) {
      if (v.severity === "critical") vulnDeductions += 20;
      else if (v.severity === "high") vulnDeductions += 12;
      else if (v.severity === "medium") vulnDeductions += 6;
      else vulnDeductions += 2;
    } else {
      if (v.severity === "critical") vulnDeductions += 10;
      else if (v.severity === "high") vulnDeductions += 6;
      else if (v.severity === "medium") vulnDeductions += 3;
      else vulnDeductions += 1;
    }
  }
  const vulnScore = Math.max(0, 35 - vulnDeductions);

  // Cookie score (10 pts max)
  let cookieDeductions = 0;
  for (const c of cookies) {
    if (c.riskLevel === "high") cookieDeductions += 5;
    else if (c.riskLevel === "medium") cookieDeductions += 2;
  }
  const cookieScore = Math.max(0, 10 - cookieDeductions);

  // Technology risk score (5 pts max)
  let techDeductions = 0;
  for (const t of technologies) {
    if (t.riskLevel === "critical") techDeductions += 5;
    else if (t.riskLevel === "high") techDeductions += 3;
    else if (t.riskLevel === "medium") techDeductions += 1;
  }
  const techScore = Math.max(0, 5 - techDeductions);

  const total = Math.max(0, Math.min(100, sslScore + headerScore + vulnScore + cookieScore + techScore));

  let label: string;
  if (total >= 70) label = "Safe";
  else if (total >= 40) label = "Suspicious";
  else label = "Dangerous";

  return {
    score: total,
    label,
    breakdown: {
      ssl: sslScore,
      headers: Math.max(0, headerScore),
      vulnerabilities: Math.max(0, vulnScore),
      cookies: Math.max(0, cookieScore),
      technologies: Math.max(0, techScore),
      total,
    },
  };
}

// ─── Recommendations ──────────────────────────────────────────────────────────

function generateRecommendations(
  headers: SecurityHeaderResult[],
  vulns: VulnFinding[],
  cookies: CookieResult[],
  technologies: TechnologyResult[],
  isHttps: boolean
): string[] {
  const recs: string[] = [];

  if (!isHttps) recs.push("🔴 CRITIQUE : Migrez immédiatement vers HTTPS. Obtenez un certificat TLS gratuit via Let's Encrypt.");

  const missingCritical = headers.filter((h) => !h.present && h.severity === "critical");
  const missingHigh = headers.filter((h) => !h.present && h.severity === "high");
  if (missingCritical.length > 0) recs.push(`Implémentez les en-têtes de sécurité critiques manquants : ${missingCritical.map((h) => h.header).join(", ")}.`);
  if (missingHigh.length > 0) recs.push(`Ajoutez les en-têtes hautement prioritaires : ${missingHigh.map((h) => h.header).join(", ")}.`);

  const confirmedCritical = vulns.filter((v) => v.confirmed && v.severity === "critical");
  if (confirmedCritical.length > 0) recs.push(`URGENT : ${confirmedCritical.length} vulnérabilité(s) critique(s) CONFIRMÉE(S) par test actif — corrigez immédiatement.`);

  const sqliFindings = vulns.filter((v) => v.type === "sqli");
  if (sqliFindings.length > 0) recs.push("Auditez toutes les requêtes SQL. Utilisez des requêtes paramétrées et un ORM. Jamais d'interpolation directe.");

  const xssFindings = vulns.filter((v) => v.type === "xss");
  if (xssFindings.length > 0) recs.push("Encodez toutes les sorties utilisateur en HTML. Implémentez un CSP strict.");

  const lfiFindings = vulns.filter((v) => v.type === "lfi" || v.type === "rfi");
  if (lfiFindings.length > 0) recs.push("Supprimez les paramètres de chemin de fichier. N'utilisez jamais les entrées utilisateur pour les accès au système de fichiers.");

  const ssrfFindings = vulns.filter((v) => v.type === "ssrf");
  if (ssrfFindings.length > 0) recs.push("Bloquez les requêtes SSRF : liste blanche de domaines, filtrage des IP privées, proxy sortant sécurisé.");

  const idorFindings = vulns.filter((v) => v.type === "idor");
  if (idorFindings.length > 0) recs.push("Implémentez des contrôles d'autorisation stricts pour chaque accès par identifiant. Utilisez des UUIDs non prévisibles.");

  const vulnTechs = technologies.filter((t) => t.cveCount > 0);
  if (vulnTechs.length > 0) recs.push(`Vérifiez si votre version est touchée par ces CVE : ${vulnTechs.map((t) => `${t.name} (${t.cveCount} CVE)`).join(", ")}.`);

  const insecureCookies = cookies.filter((c) => c.riskLevel === "high" || c.riskLevel === "medium");
  if (insecureCookies.length > 0) recs.push(`Sécurisez ${insecureCookies.length} cookie(s) avec les attributs Secure, HttpOnly et SameSite=Strict.`);

  recs.push("Déployez un Pare-feu d'Application Web (WAF) : Cloudflare, AWS WAF, ou ModSecurity.");
  recs.push("Effectuez des tests de pénétration réguliers par des professionnels certifiés (OSCP, CEH).");
  recs.push("Mettez en place une analyse de sécurité automatisée dans votre pipeline CI/CD.");

  return recs;
}

// ─── Main Scan Entry Point ────────────────────────────────────────────────────

export async function performScan(
  rawUrl: string,
  opts: { active: boolean; panels: boolean; live?: boolean },
  onProgress: (progress: number, step: string) => void
): Promise<ScanResults> {
  const requested = new URL(normalizeUrl(rawUrl));

  onProgress(2, "Connexion à la cible");
  let response: Awaited<ReturnType<typeof makeRequest>>;
  try {
    response = await fetchPage(requested.href);
  } catch (err) {
    throw new Error(`Cible injoignable : ${(err as Error).message}`);
  }
  const url = response.finalUrl;
  const parsed = new URL(url);
  const isHttps = parsed.protocol === "https:";
  const sameHost = (a: string, b: string) => a.replace(/^www\./, "") === b.replace(/^www\./, "");
  const warnings: string[] = [];
  let active = opts.active;
  if (!sameHost(parsed.hostname, requested.hostname)) {
    warnings.push(`Redirection vers un autre domaine (${parsed.hostname}) : sondes actives et recherche de panneaux désactivées.`);
    active = false;
    opts = { ...opts, panels: false };
  }
  if (response.statusCode >= 400) warnings.push(`La cible répond HTTP ${response.statusCode} : résultats partiels.`);

  await onProgress(5, "Résolution DNS et enregistrements");
  const [ip, dnsRecords] = await Promise.all([resolveIp(parsed.hostname), getDnsRecords(parsed.hostname)]);

  await onProgress(15, "Géolocalisation IP et renseignements OSINT");
  const ipInfo = ip ? await fetchIpInfo(ip) : { country: null, city: null, org: null };

  await onProgress(25, "Vérification WHOIS et VirusTotal");
  const [whoisInfo, virusTotalScore] = await Promise.all([
    fetchWhoisInfo(parsed.hostname),
    checkVirusTotal(parsed.hostname),
  ]);
  const cert = isHttps ? await checkTls(parsed) : null;
  if (cert && !cert.valid) warnings.push(`Certificat TLS invalide : ${cert.error}`);

  await onProgress(48, "Analyse des en-têtes de sécurité HTTP");
  const securityHeaders = parseSecurityHeaders(response.headers);
  const cookies = parseCookies(response.headers);

  await onProgress(55, "Exploration des liens et cartographie des endpoints");
  const links = extractLinks(response.body, url);

  await onProgress(65, "Empreinte technologique et recherche CVE");
  const technologies = detectTechnologies(response.body, response.headers);
  if (opts.live !== false) {
    for (const t of technologies.filter((x) => x.version && isTracked(x.name))) {
      onProgress(70, `Interrogation NVD en direct : ${t.name} ${t.version}`);
      try {
        const cves = await lookup(t.name, t.version!);
        t.cves = cves.slice(0, 10);
        t.cveCount = cves.length;
        t.highestCvss = cves.length ? Math.max(...cves.map((c) => c.cvssScore ?? 0)) : null;
        t.riskLevel = cves.some((c) => c.kev) ? "critical" : (t.highestCvss ?? 0) >= 7 ? "high" : cves.length ? "medium" : "low";
      } catch (e) {
        warnings.push(`Base NVD indisponible pour ${t.name} (${(e as Error).message}) : liste locale utilisée, incomplète.`);
      }
    }
  }

  await onProgress(75, "Détection des vulnérabilités (SQLi, XSS, LFI, SSRF, IDOR...)");
  const internal = links.filter((l) => l.type === "internal");
  const vulnerabilities = (await detectVulnerabilities(internal, response.headers, response.body, url, !active)).map((v) =>
    v.confirmed || v.type === "misconfig" || v.type === "csrf"
      ? v
      : { ...v, severity: "low" as const, cvssScore: null, description: `À VÉRIFIER (indice basé sur le nom du paramètre). ${v.description}` }
  );

  await onProgress(83, "Découverte des panneaux d'administration (cPanel, WHM, phpMyAdmin...)");
  const php = phpVersion(response.headers);
  if (php && isPhp2ShellVersion(php)) {
    vulnerabilities.unshift({
      type: "rce",
      endpoint: url,
      parameter: null,
      severity: "critical",
      confirmed: false,
      description: "PHP2Shell (CVE-2026-109618, CVE-2026-109619) : la version PHP annoncée précède les correctifs. Exécution de code à distance possible sans authentification.",
      evidence: `PHP ${php} annoncé. Les distributions Linux peuvent corriger sans changer ce numéro : vérifie le paquet installé.`,
      recommendation: "Mettre à jour PHP (8.2.35, 8.3.36, 8.4.27, 8.5.12 ou plus) puis redémarrer le service.",
      cwe: null,
      cvssScore: 9.2,
      remediationSteps: ["Mettre à jour PHP", "Redémarrer PHP-FPM ou le serveur web"],
    });
  } else if (!php && /php/i.test(String(response.headers["x-powered-by"] ?? ""))) {
    warnings.push("PHP détecté sans version : exposition à PHP2Shell indéterminée.");
  }

  const adminPanels = opts.panels ? await discoverAdminPanels(url) : [];

  await onProgress(90, "Calcul du score et génération du rapport");
  const { score, label, breakdown } = calculateScore(securityHeaders, vulnerabilities, cookies, technologies, cert?.valid ?? false);
  const recommendations = generateRecommendations(securityHeaders, vulnerabilities, cookies, technologies, isHttps);
  for (const v of vulnerabilities.filter((x) => x.type === "rce")) recommendations.unshift(`URGENT (à vérifier) : ${v.recommendation}`);

  const osint: OsintInfo = {
    ip,
    country: ipInfo.country,
    city: ipInfo.city,
    org: ipInfo.org,
    domainAge: whoisInfo.domainAge,
    registrar: whoisInfo.registrar,
    sslValid: cert?.valid ?? false,
    sslExpiry: cert?.expiry ?? null,
    sslIssuer: cert?.issuer ?? null,
    dnsRecords,
    virusTotalScore,
    ipinfoData: null,
  };

  await onProgress(100, "Analyse terminée");

  return {
    url,
    warnings,
    osint,
    securityHeaders,
    links,
    vulnerabilities,
    technologies,
    cookies,
    recommendations,
    score,
    label,
    scoreBreakdown: breakdown,
    adminPanels,
  };
}

// ─── Admin Panel Discovery ────────────────────────────────────────────────────

const ADMIN_PANELS: { name: string; path: string; port?: number; category: string; risk: AdminPanelResult["risk"] }[] = [
  // cPanel / WHM
  { name: "cPanel (HTTP)",        path: "/",          port: 2082, category: "cPanel / WHM",    risk: "critical" },
  { name: "cPanel (HTTPS)",       path: "/",          port: 2083, category: "cPanel / WHM",    risk: "critical" },
  { name: "WHM (HTTP)",           path: "/",          port: 2086, category: "cPanel / WHM",    risk: "critical" },
  { name: "WHM (HTTPS)",          path: "/",          port: 2087, category: "cPanel / WHM",    risk: "critical" },
  { name: "cPanel WebDisk",       path: "/",          port: 2077, category: "cPanel / WHM",    risk: "high"     },
  { name: "cPanel WebDisk SSL",   path: "/",          port: 2078, category: "cPanel / WHM",    risk: "high"     },
  // Plesk
  { name: "Plesk (HTTPS)",        path: "/",          port: 8443, category: "Plesk",           risk: "critical" },
  { name: "Plesk (HTTP)",         path: "/",          port: 8880, category: "Plesk",           risk: "critical" },
  // DirectAdmin
  { name: "DirectAdmin",          path: "/",          port: 2222, category: "DirectAdmin",     risk: "critical" },
  // Webmail
  { name: "Webmail cPanel",       path: "/",          port: 2096, category: "Webmail",         risk: "medium"   },
  { name: "Webmail cPanel SSL",   path: "/",          port: 2095, category: "Webmail",         risk: "medium"   },
  // Panneaux web courants (chemin)
  { name: "cPanel (chemin)",      path: "/cpanel",    category: "cPanel / WHM",    risk: "critical" },
  { name: "WHM (chemin)",         path: "/whm",       category: "cPanel / WHM",    risk: "critical" },
  { name: "phpMyAdmin",           path: "/phpmyadmin",category: "Base de données", risk: "critical" },
  { name: "phpMyAdmin (/pma)",    path: "/pma",       category: "Base de données", risk: "critical" },
  { name: "phpMyAdmin (/mysql)",  path: "/mysql",     category: "Base de données", risk: "critical" },
  { name: "phpMyAdmin (/db)",     path: "/dbadmin",   category: "Base de données", risk: "critical" },
  { name: "phpMyAdmin (/myadmin)",path: "/myadmin",   category: "Base de données", risk: "critical" },
  // CMS
  { name: "WordPress Admin",      path: "/wp-admin",  category: "CMS WordPress",   risk: "high"     },
  { name: "WordPress Login",      path: "/wp-login.php", category: "CMS WordPress", risk: "high"    },
  { name: "Joomla Admin",         path: "/administrator", category: "CMS Joomla",  risk: "high"     },
  { name: "Drupal Admin",         path: "/admin",     category: "CMS Drupal",      risk: "high"     },
  { name: "Magento Admin",        path: "/admin",     category: "E-commerce",      risk: "high"     },
  // Panneaux génériques
  { name: "Admin générique",      path: "/admin",     category: "Panneau Admin",   risk: "high"     },
  { name: "Admin (admin.php)",    path: "/admin.php", category: "Panneau Admin",   risk: "high"     },
  { name: "Panneau de contrôle",  path: "/cp",        category: "Panneau Admin",   risk: "medium"   },
  { name: "Control Panel",        path: "/controlpanel", category: "Panneau Admin",risk: "medium"   },
  { name: "Dashboard",            path: "/dashboard", category: "Panneau Admin",   risk: "medium"   },
  { name: "Backend",              path: "/backend",   category: "Panneau Admin",   risk: "medium"   },
  { name: "Manager",              path: "/manager",   category: "Panneau Admin",   risk: "medium"   },
  { name: "Login",                path: "/login",     category: "Authentification",risk: "low"      },
  { name: "Webmail",              path: "/webmail",   category: "Webmail",         risk: "medium"   },
  { name: "Roundcube",            path: "/roundcube", category: "Webmail",         risk: "medium"   },
  { name: "SquirrelMail",         path: "/squirrelmail", category: "Webmail",      risk: "medium"   },
  { name: "Horde Webmail",        path: "/horde",     category: "Webmail",         risk: "medium"   },
  // Frameworks
  { name: "Laravel Nova",         path: "/nova",      category: "Framework",       risk: "high"     },
  { name: "Laravel Horizon",      path: "/horizon",   category: "Framework",       risk: "medium"   },
  { name: "Django Admin",         path: "/admin/",    category: "Framework",       risk: "high"     },
  { name: "Django Admin (alt)",   path: "/django-admin", category: "Framework",    risk: "high"     },
  { name: "Rails Admin",          path: "/rails/info",category: "Framework",       risk: "medium"   },
  // Monitoring
  { name: "Portainer",            path: "/",          port: 9000, category: "DevOps",          risk: "critical" },
  { name: "Grafana",              path: "/",          port: 3000, category: "Monitoring",      risk: "high"     },
  { name: "Kibana",               path: "/",          port: 5601, category: "Monitoring",      risk: "high"     },
  { name: "Adminer",              path: "/adminer",   category: "Base de données", risk: "critical" },
  { name: "Adminer (adminer.php)",path: "/adminer.php",category: "Base de données",risk: "critical" },
];

async function probeUrl(urlStr: string, timeoutMs = 4000): Promise<{ status: number; ok: boolean }> {
  return new Promise((resolve) => {
    const parsed = new URL(urlStr);
    const isHttps = parsed.protocol === "https:";
    const client = isHttps ? https : http;
    const timer = setTimeout(() => resolve({ status: 0, ok: false }), timeoutMs);

    const req = client.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || (isHttps ? 443 : 80),
        path: parsed.pathname || "/",
        method: "HEAD",
        timeout: timeoutMs,
        headers: {
          "User-Agent": "Mozilla/5.0 (compatible; SecAnalyzer912/1.0)",
          "Accept": "text/html",
        },
        rejectUnauthorized: false,
      },
      (res) => {
        clearTimeout(timer);
        res.resume();
        resolve({ status: res.statusCode ?? 0, ok: true });
      }
    );

    req.on("error", () => { clearTimeout(timer); resolve({ status: 0, ok: false }); });
    req.on("timeout", () => { clearTimeout(timer); req.destroy(); resolve({ status: 0, ok: false }); });
    req.end();
  });
}

export async function discoverAdminPanels(rawUrl: string): Promise<AdminPanelResult[]> {
  const parsed = new URL(normalizeUrl(rawUrl));
  const baseProto = parsed.protocol;
  const hostname = parsed.hostname;

  const results: AdminPanelResult[] = [];

  const baseline = (await probeUrl(`${baseProto}//${hostname}/sa912-inexistant-${Date.now()}`)).status;
  const catchAll = baseline > 0 && baseline !== 404;

  // Probe all panels concurrently (max 8 at a time)
  const concurrency = 8;
  for (let i = 0; i < ADMIN_PANELS.length; i += concurrency) {
    const batch = ADMIN_PANELS.slice(i, i + concurrency);
    const probes = batch.map(async (panel) => {
      let probeUrl_: string;
      if (panel.port) {
        probeUrl_ = `${baseProto}//${hostname}:${panel.port}${panel.path}`;
      } else {
        probeUrl_ = `${baseProto}//${hostname}${panel.path}`;
      }

      const { status } = await probeUrl(probeUrl_);

      if (status === 0 || (catchAll && !panel.port && status === baseline)) return null;

      const accessible = status >= 200 && status < 300;
      const redirected  = status >= 300 && status < 400;
      const protected_  = status === 401 || status === 403;
      const exists      = accessible || redirected || protected_;

      if (!exists) return null;

      let note = "";
      let risk = panel.risk;

      if (accessible) {
        note = `Panneau accessible publiquement (HTTP ${status}) — risque élevé d'accès non autorisé.`;
        if (risk === "medium") risk = "high";
        if (risk === "low") risk = "medium";
      } else if (protected_) {
        note = `Panneau détecté mais protégé (HTTP ${status}) — existence confirmée, vérifiez la solidité des credentials.`;
      } else if (redirected) {
        note = `Redirection détectée (HTTP ${status}) — panneau probablement présent.`;
      }

      return {
        name: panel.name,
        url: probeUrl_,
        status,
        accessible,
        protected: protected_,
        category: panel.category,
        risk,
        note,
      } satisfies AdminPanelResult;
    });

    const batch_results = await Promise.all(probes);
    for (const r of batch_results) {
      if (r) results.push(r);
    }
  }

  // Sort: accessible first, then by risk level
  const riskOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  results.sort((a, b) => {
    if (a.accessible !== b.accessible) return a.accessible ? -1 : 1;
    return (riskOrder[a.risk] ?? 5) - (riskOrder[b.risk] ?? 5);
  });

  return results;
}


