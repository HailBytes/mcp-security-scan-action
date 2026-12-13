import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { scan } from '../vendor/mcp-security-scanner/scanner.js';
import { buildSarif, evaluate, lineFor, splitList, thresholdIndex, toUri } from '../src/gate.js';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const FIX = (f) => join(ROOT, 'test', 'fixtures', f);

test('splitList and thresholdIndex', () => {
  assert.deepEqual(splitList(' a.json,\nb.yaml \n\n'), ['a.json', 'b.yaml']);
  assert.equal(thresholdIndex('High'), 3);
  assert.equal(thresholdIndex('never'), Infinity);
  assert.throws(() => thresholdIndex('info'), /fail-on must be one of/);
  assert.throws(() => thresholdIndex('severe'), /fail-on must be one of/);
});

test('secure config passes, vulnerable config fails, thresholds apply', async () => {
  const secure = { config: 'secure.json', report: await scan({ configPath: FIX('secure-config.json') }) };
  const vuln = { config: 'vuln.json', report: await scan({ configPath: FIX('vulnerable-config.json') }) };
  assert.equal(evaluate([secure], 'low').pass, true);
  const v = evaluate([secure, vuln], 'high');
  assert.equal(v.pass, false);
  assert.equal(v.counts.critical, 2);
  assert.equal(v.counts.high, 7);
  assert.equal(v.maxScore, 100);
  assert.equal(v.failing.length, 9);
  assert.equal(evaluate([vuln], 'critical').failing.length, 2);
  assert.equal(evaluate([vuln], 'never').pass, true);
});

test('info notes never fail the gate', () => {
  const report = { score: 0, findings: [{ severity: 'info', ruleId: 'URL_SCAN_LIMITED', title: 't' }] };
  const v = evaluate([{ config: 'x', report }], 'low');
  assert.equal(v.pass, true);
  assert.equal(v.total, 0);
});

test('toUri makes repo-relative forward-slash paths', () => {
  assert.equal(toUri('D:\\a\\repo\\cfg\\mcp.json', 'D:\\a\\repo'), 'cfg/mcp.json');
  assert.equal(toUri('/home/runner/work/r/r/mcp.json', '/home/runner/work/r/r/'), 'mcp.json');
  assert.equal(toUri('./cfg/mcp.json', ''), 'cfg/mcp.json');
});

test('lineFor finds the related key', () => {
  const text = '{\n  "debug": true,\n  "cors": {\n    "origins": ["*"]\n  }\n}';
  assert.equal(lineFor(text, 'DEBUG_MODE_ENABLED'), 2);
  assert.equal(lineFor(text, 'WILDCARD_CORS'), 3);
  assert.equal(lineFor(text, 'UNKNOWN'), 1);
  assert.equal(lineFor('', 'DEBUG_MODE_ENABLED'), 1);
});

test('every scanner rule id has a location hint', async () => {
  const { RuleId } = await import('../vendor/mcp-security-scanner/types.js');
  const vuln = await scan({ configPath: FIX('vulnerable-config.json') });
  const text = readFileSync(FIX('vulnerable-config.json'), 'utf8');
  for (const f of vuln.findings) assert.ok(lineFor(text, f.ruleId) >= 1, f.ruleId);
  const unmapped = Object.values(RuleId).filter((id) => id !== 'URL_SCAN_LIMITED' && lineFor('{"x":1}\n"auth": 1\n"url": 1\n"debug": 1\n"cors": 1\n"verboseErrors": 1\n"rateLimit": 1\n"apiKey": 1\n"description": 1\n"outputPath": 1\n"permissions": 1\n"args": 1\n"command": 1\n"env": 1\n"tools": 1', id) === 1);
  assert.deepEqual(unmapped, []);
});

test('SARIF has security-severity, locations and one rule per id', async () => {
  const vuln = { config: FIX('vulnerable-config.json'), report: await scan({ configPath: FIX('vulnerable-config.json') }) };
  const s = buildSarif([vuln], { version: '1.0.1', workspace: ROOT });
  const run = s.runs[0];
  assert.equal(s.version, '2.1.0');
  assert.equal(run.tool.driver.version, '1.0.1');
  assert.equal(run.results.length, vuln.report.findings.length);
  const ids = run.tool.driver.rules.map((r) => r.id);
  assert.equal(new Set(ids).size, ids.length);
  for (const r of run.tool.driver.rules) assert.match(r.properties['security-severity'], /^\d+\.\d$/);
  for (const r of run.results) {
    const loc = r.locations[0].physicalLocation;
    assert.equal(loc.artifactLocation.uri, 'test/fixtures/vulnerable-config.json');
    assert.ok(loc.region.startLine >= 1);
  }
});

function runAction(env) {
  try {
    return { code: 0, stdout: execFileSync(process.execPath, [join(ROOT, 'src/main.js')], { env, encoding: 'utf8', cwd: env.__CWD }) };
  } catch (e) {
    return { code: e.status, stdout: e.stdout };
  }
}

test('main.js end to end: outputs, SARIF, summary, exit codes', () => {
  const dir = mkdtempSync(join(tmpdir(), 'mcp-scan-'));
  const out = join(dir, 'out');
  const sum = join(dir, 'summary.md');
  writeFileSync(out, '');
  writeFileSync(sum, '');
  const env = {
    ...process.env,
    __CWD: dir,
    GITHUB_OUTPUT: out,
    GITHUB_STEP_SUMMARY: sum,
    GITHUB_WORKSPACE: ROOT,
    INPUT_CONFIG: `${FIX('secure-config.json')}\n${FIX('vulnerable-config.json')}`,
    'INPUT_FAIL-ON': 'high',
    'INPUT_SARIF-OUTPUT': join(dir, 'scan.sarif'),
  };

  const failed = runAction(env);
  assert.equal(failed.code, 1);
  assert.match(failed.stdout, /::error file=.*vulnerable-config\.json::\[critical\]/);
  const outputs = readFileSync(out, 'utf8');
  assert.match(outputs, /critical<<ghadelim_[\w-]+\n2\n/);
  assert.match(outputs, /high<<ghadelim_[\w-]+\n7\n/);
  assert.match(outputs, /max-score<<ghadelim_[\w-]+\n100\n/);
  const sarif = JSON.parse(readFileSync(join(dir, 'scan.sarif'), 'utf8'));
  assert.ok(sarif.runs[0].results.length >= 8);
  const md = readFileSync(sum, 'utf8');
  assert.match(md, /## ❌ MCP Security Scan/);
  assert.match(md, /utm_source=github-marketplace-mcp-scan/);

  assert.equal(runAction({ ...env, INPUT_CONFIG: FIX('secure-config.json') }).code, 0);
  assert.equal(runAction({ ...env, 'INPUT_FAIL-ON': 'never' }).code, 0);
  const missing = runAction({ ...env, INPUT_CONFIG: join(dir, 'nope.json') });
  assert.equal(missing.code, 1);
  assert.match(missing.stdout, /::error::config not found/);
  const badSev = runAction({ ...env, 'INPUT_FAIL-ON': 'severe' });
  assert.equal(badSev.code, 1);
  assert.match(badSev.stdout, /fail-on must be one of/);
});

test('client config: per-server findings point at that server', async () => {
  const cfg = FIX('client-config.json');
  const report = await scan({ configPath: cfg });
  assert.equal(report.configType, 'client');
  const ids = report.findings.map((f) => f.ruleId);
  for (const id of ['HB-MCP-ENV-SECRET', 'HB-MCP-UNPINNED-PACKAGE', 'HB-MCP-BROAD-FS-ROOT']) assert.ok(ids.includes(id), id);
  const text = readFileSync(cfg, 'utf8');
  const lines = text.split(/\r?\n/);
  const env = report.findings.find((f) => f.ruleId === 'HB-MCP-ENV-SECRET');
  assert.match(lines[lineFor(text, env.ruleId, env.server) - 1], /"env"/);
  const root = report.findings.find((f) => f.ruleId === 'HB-MCP-BROAD-FS-ROOT');
  assert.ok(lineFor(text, root.ruleId, root.server) > lines.findIndex((l) => l.includes('"files"')));
  assert.ok(!JSON.stringify(buildSarif([{ config: cfg, report }], { version: '1.1.0', workspace: ROOT })).includes('aBcDeFgHiJkLmNoPqRsTu'), 'secret not leaked into SARIF');
});
