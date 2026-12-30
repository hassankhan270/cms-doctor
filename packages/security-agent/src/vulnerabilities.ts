import { readFile } from 'node:fs/promises';
import type { Severity } from '@cms-guardian/core';

interface Range {
  from_version: string;
  from_inclusive: boolean;
  to_version: string;
  to_inclusive: boolean;
}
export interface Advisory {
  id: string;
  title: string;
  software: {
    type: string;
    slug: string;
    affected_versions: Record<string, Range>;
    patched_versions?: string[];
  }[];
  cvss?: { score: number } | null;
  references?: string[];
}

/** Approximates PHP version_compare for release numbers and pre-release suffixes. */
export function compareVersions(a: string, b: string): number {
  const rank: Record<string, number> = { dev: -4, alpha: -3, a: -3, beta: -2, b: -2, rc: -1, pl: 1, p: 1 };
  const parts = (v: string) =>
    (v.toLowerCase().match(/\d+|[a-z]+/g) ?? []).map((p) => (/^\d/.test(p) ? [0, Number(p)] : [rank[p] ?? -5, 0]));
  const left = parts(a);
  const right = parts(b);
  for (let i = 0; i < Math.max(left.length, right.length); i++) {
    const [lr, ln] = left[i] ?? [0, 0];
    const [rr, rn] = right[i] ?? [0, 0];
    const diff = lr! - rr! || ln! - rn!;
    if (diff) return Math.sign(diff);
  }
  return 0;
}

export function inRange(version: string, r: Range): boolean {
  if (r.from_version !== '*') {
    const c = compareVersions(version, r.from_version);
    if (c < 0 || (c === 0 && !r.from_inclusive)) return false;
  }
  if (r.to_version !== '*') {
    const c = compareVersions(version, r.to_version);
    if (c > 0 || (c === 0 && !r.to_inclusive)) return false;
  }
  return true;
}

export function cvssSeverity(score: number | undefined): Severity {
  if (score === undefined) return 'medium';
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  return 'low';
}

export async function loadFeed(path: string): Promise<Advisory[]> {
  const data = JSON.parse(await readFile(path, 'utf8')) as Record<string, Advisory>;
  const advisories = Object.values(data).filter((a) => Array.isArray(a?.software));
  if (!advisories.length) throw new Error('Vulnerability feed contains no recognisable advisories');
  return advisories;
}

export function matchAdvisories(advisories: Advisory[], type: 'plugin' | 'theme' | 'core', slug: string, version: string) {
  return advisories.flatMap((advisory) =>
    advisory.software
      .filter((s) => s.type === type && s.slug === slug)
      .filter((s) => Object.values(s.affected_versions).some((r) => inRange(version, r)))
      .map((software) => ({ advisory, software })),
  );
}
