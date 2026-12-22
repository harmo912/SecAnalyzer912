// PHP2Shell (CVE-2026-109618 et CVE-2026-109619) : détection passive par version annoncée
const FIXED: Record<string, number> = { "8.2": 35, "8.3": 36, "8.4": 27, "8.5": 12 };

export function phpVersion(headers: Record<string, string | string[]>): string | null {
  const text = [headers["x-powered-by"], headers["server"]].flat().join(" ");
  return /PHP\/(\d+\.\d+\.\d+)/i.exec(text)?.[1] ?? null;
}

export function isPhp2ShellVersion(version: string): boolean {
  const [major, minor, patch] = version.split(".").map(Number);
  if (major < 8 || (major === 8 && minor < 2)) return true;
  const fixed = FIXED[`${major}.${minor}`];
  return fixed !== undefined && patch < fixed;
}
