// Entry point for the HailBytes MCP Security Scan action. No dependencies:
// reads inputs from the environment and writes outputs, SARIF and the job
// summary to the files GitHub provides.
import { appendFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { scan } from '../vendor/mcp-security-scanner/scanner.js';
import { buildSarif, evaluate, splitList, thresholdIndex } from './gate.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const SCANNER_VERSION = readFileSync(join(ROOT, 'vendor/mcp-security-scanner/VERSION'), 'utf8').trim();
const LEARN_MORE =
  'https://hailbytes.com/asm/?utm_source=github-marketplace-mcp-scan&utm_medium=marketplace&utm_campaign=mcp-security-scan-action';
const ORDER = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

function input(name) {
  return (process.env[`INPUT_${name.replace(/ /g, '_').toUpperCase()}`] ?? '').trim();
}

function setOutput(name, value) {
  const file = process.env.GITHUB_OUTPUT;
  const text = String(value);
  if (!file) {
    console.log(`${name}=${text}`);
    return;
  }
  const delim = `ghadelim_${randomUUID()}`;
  appendFileSync(file, `${name}<<${delim}\n${text}\n${delim}\n`);
}

function escapeData(s) {
  return String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}
function escapeProp(s) {
  return escapeData(s).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

function annotate(level, message, file) {
  const props = file ? ` file=${escapeProp(file)}` : '';
  console.log(`::${level}${props}::${escapeData(message)}`);
}

function cell(s) {
  return String(s ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

function summary(reports, verdict, failOn) {
  const file = process.env.GITHUB_STEP_SUMMARY;
  if (!file) return;
  const icon = verdict.pass ? '✅' : '❌';
  const c = verdict.counts;
  const lines = [
    `## ${icon} MCP Security Scan`,
    '',
    `Scanned **${reports.length}** config(s): **${c.critical}** critical, **${c.high}** high, **${c.medium}** medium, **${c.low}** low. ` +
      `Highest risk score **${verdict.maxScore}/100**. Threshold: \`fail-on: ${failOn}\`.`,
    '',
  ];
  for (const { config, report } of reports) {
    lines.push(`### \`${config}\`: score ${report.score}/100`, '');
    if (report.findings.length === 0) {
      lines.push('No findings.', '');
      continue;
    }
    lines.push('| Severity | Rule | Finding | Fix |', '|---|---|---|---|');
    const sorted = [...report.findings].sort((a, b) => (ORDER[b.severity] ?? 0) - (ORDER[a.severity] ?? 0));
    for (const f of sorted) {
      lines.push(`| ${f.severity} | \`${f.ruleId}\` | ${cell(f.title)} | ${cell(f.remediation)} |`);
    }
    lines.push('');
  }
  lines.push(
    `<sub>Scanned with [@hailbytes/mcp-security-scanner](https://www.npmjs.com/package/@hailbytes/mcp-security-scanner) ${SCANNER_VERSION}. ` +
      `Find exposed MCP servers and other internet-facing services across your estate with [HailBytes ASM](${LEARN_MORE}).</sub>`,
    '',
  );
  appendFileSync(file, lines.join('\n'));
}

export async function run() {
  const failOn = input('fail-on') || 'high';
  thresholdIndex(failOn); // validate before scanning
  const configs = splitList(input('config'));
  if (configs.length === 0) throw new Error('config is required: give one or more MCP server config paths.');
  const sarifOut = process.env['INPUT_SARIF-OUTPUT'] === undefined ? 'mcp-security-scan.sarif' : input('sarif-output');

  const reports = [];
  for (const config of configs) {
    if (!existsSync(config)) throw new Error(`config not found: ${config}`);
    const report = await scan({ configPath: config });
    console.log(`${config}: score ${report.score}/100, ${report.findings.length} finding(s)`);
    reports.push({ config, report });
  }

  const verdict = evaluate(reports, failOn);
  const failing = new Set(verdict.failing.map((x) => x.finding));
  for (const { config, report } of reports) {
    for (const f of report.findings) {
      if (f.severity === 'info') continue;
      const level = failing.has(f) ? 'error' : 'warning';
      annotate(level, `[${f.severity}] ${f.ruleId}: ${f.title}. ${f.remediation}`, config);
    }
  }

  if (sarifOut) {
    const sarif = buildSarif(reports, { version: SCANNER_VERSION, workspace: process.env.GITHUB_WORKSPACE });
    writeFileSync(sarifOut, JSON.stringify(sarif, null, 2));
    console.log(`SARIF written to ${sarifOut}`);
  }

  setOutput('findings', verdict.total);
  setOutput('critical', verdict.counts.critical);
  setOutput('high', verdict.counts.high);
  setOutput('max-score', verdict.maxScore);
  setOutput('sarif-path', sarifOut);
  setOutput(
    'results',
    JSON.stringify(
      reports.map(({ config, report }) => ({
        config,
        score: report.score,
        passed: report.passed,
        findings: report.findings.map((f) => ({ severity: f.severity, ruleId: f.ruleId, title: f.title })),
      })),
    ),
  );
  summary(reports, verdict, failOn);

  console.log(`${verdict.total} finding(s); ${verdict.failing.length} at or above ${failOn}`);
  return verdict.pass;
}

try {
  if (!(await run())) process.exitCode = 1;
} catch (e) {
  annotate('error', e.message);
  process.exitCode = 1;
}
