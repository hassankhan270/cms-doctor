import type { AuditReport, Finding } from './types.js';

/** Site-derived text is untrusted: keep it on one line and strip markup. */
export function inline(text: string): string {
  return text.replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/[<>`[\]|]/g, '').slice(0, 300);
}

function findingBlock(f: Finding): string {
  return [
    `### ${f.id} [${f.severity.toUpperCase()}] ${inline(f.title)}`,
    `${inline(f.description)} (confidence: ${f.confidence})`,
    `- Affected: ${f.affected.map(inline).join(', ')}`,
    ...f.evidence.map((e) => `- Evidence: ${inline(e)}`),
    `- Detection: ${f.detectionMethod}`,
    `- Remediation: ${f.remediation}`,
    `- Validate: ${f.validation}`,
  ].join('\n');
}

export function toMarkdown(report: AuditReport): string {
  const skipped = report.results.flatMap((r) =>
    r.checks.filter((c) => c.status === 'skipped').map((c) => `- ${r.module}/${c.id}: ${inline(c.detail ?? '')}`),
  );
  const measurements = report.results.flatMap((r) =>
    r.measurements.map((m) => `- ${inline(m.target)}: ${m.metric} = ${m.value} ${m.unit} (${m.conditions}, ${m.measuredAt})`),
  );
  return [
    `# CMS Guardian audit: ${inline(report.site)}`,
    `Generated ${report.generatedAt}. Scans: ${report.results.map((r) => r.module).join(', ')}.`,
    Object.entries(report.summary).map(([k, v]) => `${k}: ${v}`).join(' | '),
    '## Findings',
    report.findings.map(findingBlock).join('\n\n') || 'No findings from the checks that ran.',
    '## Checks not performed',
    skipped.join('\n') || 'None.',
    ...(measurements.length ? ['## Measurements', measurements.join('\n')] : []),
    'A clean result does not mean the site is secure. These are automated checks, not a penetration test.',
  ].join('\n\n');
}

/** A proposal only. Nothing in this project can apply it. */
export function toFixPlan(report: AuditReport, ids?: string[]): string {
  const chosen = report.findings.filter((f) => (ids ? ids.includes(f.id) : f.severity !== 'info'));
  if (!chosen.length) return 'No findings selected, so there is nothing to plan.';
  return [
    `# Proposed remediation plan: ${inline(report.site)}`,
    'Nothing has been changed. Each step needs explicit approval, and a verified backup before plugin, theme, database or file changes.',
    ...chosen.map((f, i) =>
      [
        `## ${i + 1}. ${inline(f.title)} (${f.id}, ${f.severity})`,
        `- Change: ${f.remediation}`,
        `- Scope: ${f.affected.map(inline).join(', ')}`,
        `- Validate: ${f.validation}`,
      ].join('\n'),
    ),
  ].join('\n\n');
}
