import PDFDocument from 'pdfkit';
import { inline } from './report.js';
import { SEVERITIES, type AuditReport, type Severity } from './types.js';

const COLORS: Record<Severity, string> = {
  critical: '#7f1d1d',
  high: '#c2410c',
  medium: '#a16207',
  low: '#1d4ed8',
  info: '#4b5563',
};
const INK = '#111827';
const MUTED = '#6b7280';
const MARGIN = 50;

/** The built-in PDF fonts cover Latin text only. Anything else becomes "?" instead of garbled bytes. */
const printable = (text: string) => text.replace(/[^\n\x20-\x7e\xa0-\xff–—‘’“”•…€™]/gu, '?');
const clean = (text: string) => printable(inline(text));

export function toPdf(report: AuditReport): Promise<Buffer> {
  const doc = new PDFDocument({
    size: 'A4',
    margin: MARGIN,
    bufferPages: true,
    info: { Title: `CMS Guardian audit: ${clean(report.site)}` },
  });
  const chunks: Buffer[] = [];
  const done = new Promise<Buffer>((resolve, reject) => {
    doc.on('data', (chunk: Buffer) => chunks.push(chunk));
    doc.on('end', () => resolve(Buffer.concat(chunks)));
    doc.on('error', reject);
  });
  const width = doc.page.width - MARGIN * 2;

  /** Starts a new page when a heading would be stranded at the bottom. */
  const ensure = (height: number) => {
    if (doc.y + height > doc.page.height - MARGIN) doc.addPage();
  };
  const text = (value: string, size = 10, color = INK, font = 'Helvetica') => {
    doc.font(font).fontSize(size).fillColor(color).text(value, MARGIN, doc.y, { width });
  };
  const heading = (value: string) => {
    ensure(80);
    doc.moveDown(1);
    text(value, 14, INK, 'Helvetica-Bold');
    doc.moveDown(0.5);
  };
  const field = (label: string, value: string) => {
    doc.font('Helvetica-Bold').fontSize(9).fillColor(MUTED).text(`${label}: `, MARGIN, doc.y, { width, continued: true });
    doc.font('Helvetica').fillColor(INK).text(value);
  };

  text('CMS Guardian audit', 22, INK, 'Helvetica-Bold');
  text(clean(report.site), 12);
  text(`Generated ${report.generatedAt}. Scans: ${report.results.map((r) => r.module).join(', ')}.`, 9, MUTED);

  // Severity counts, one tile each.
  const top = doc.y + 14;
  const gap = 8;
  const tile = (width - gap * (SEVERITIES.length - 1)) / SEVERITIES.length;
  SEVERITIES.forEach((severity, i) => {
    const x = MARGIN + i * (tile + gap);
    doc.roundedRect(x, top, tile, 48, 4).fill(COLORS[severity]);
    doc.fillColor('#ffffff').font('Helvetica-Bold').fontSize(18).text(String(report.summary[severity]), x, top + 9, { width: tile, align: 'center' });
    doc.font('Helvetica').fontSize(8).text(severity.toUpperCase(), x, top + 32, { width: tile, align: 'center' });
  });
  doc.y = top + 52;

  heading('Findings');
  if (!report.findings.length) text('No findings from the checks that ran.');
  for (const f of report.findings) {
    ensure(90);
    text(`${f.severity.toUpperCase()}  ·  ${f.id}  ·  confidence: ${f.confidence}`, 8, COLORS[f.severity], 'Helvetica-Bold');
    text(clean(f.title), 11, INK, 'Helvetica-Bold');
    text(clean(f.description));
    field('Affected', f.affected.map(clean).join(', '));
    for (const e of f.evidence) field('Evidence', clean(e));
    field('Detection', printable(f.detectionMethod));
    field('Remediation', printable(f.remediation));
    field('Validate', printable(f.validation));
    doc.moveDown(1);
  }

  heading('Checks not performed');
  const skipped = report.results.flatMap((r) =>
    r.checks.filter((c) => c.status === 'skipped').map((c) => `• ${r.module}/${c.id}: ${clean(c.detail ?? '')}`),
  );
  text(skipped.join('\n') || 'None.');

  const measurements = report.results.flatMap((r) => r.measurements);
  if (measurements.length) {
    heading('Measurements');
    for (const m of measurements) {
      text(`• ${clean(m.target)}: ${m.metric} = ${m.value} ${m.unit} (${printable(m.conditions)}, ${m.measuredAt})`, 9);
    }
  }

  doc.moveDown(1);
  text('A clean result does not mean the site is secure. These are automated checks, not a penetration test.', 9, MUTED);

  const pages = doc.bufferedPageRange().count;
  for (let i = 0; i < pages; i++) {
    doc.switchToPage(i);
    doc.page.margins.bottom = 0; // Writing in the margin would otherwise add a page.
    doc.font('Helvetica').fontSize(8).fillColor(MUTED).text(`Page ${i + 1} of ${pages}`, MARGIN, doc.page.height - 30, { width, align: 'right' });
  }
  doc.end();
  return done;
}
