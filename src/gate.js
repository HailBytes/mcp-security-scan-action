// Pure logic for the MCP Security Scan action: threshold and SARIF.
import { readFileSync } from 'node:fs';

export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];

// GitHub Code Scanning ranks alerts by rules[].properties["security-severity"].
const SECURITY_SEVERITY = { critical: '9.5', high: '8.0', medium: '5.5', low: '3.0', info: '0.0' };
const LEVEL = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };

export function splitList(value) {
  return value.split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
}

export function thresholdIndex(failOn) {
  const want = failOn.trim().toLowerCase();
  if (want === 'never' || want === '') return Infinity;
  const i = SEVERITIES.indexOf(want);
  if (i < 1) throw new Error(`fail-on must be one of never, low, medium, high, critical; got "${failOn}"`);
  return i;
}

// reports: [{config, report}] from scanner.scan(). Info notes never fail.
export function evaluate(reports, failOn) {
  const limit = thresholdIndex(failOn);
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const failing = [];
  for (const { config, report } of reports) {
    for (const f of report.findings) {
      counts[f.severity] = (counts[f.severity] ?? 0) + 1;
      if (f.severity !== 'info' && SEVERITIES.indexOf(f.severity) >= limit) failing.push({ config, finding: f });
    }
  }
  const maxScore = reports.reduce((m, r) => Math.max(m, r.report.score), 0);
  const total = counts.critical + counts.high + counts.medium + counts.low;
  return { counts, total, failing, maxScore, pass: failing.length === 0 };
}

// Repo-relative, forward-slash path for SARIF artifact URIs.
export function toUri(path, workspace) {
  let p = path.replace(/\\/g, '/');
  const ws = (workspace ?? '').replace(/\\/g, '/').replace(/\/+$/, '');
  if (ws && p.startsWith(ws + '/')) p = p.slice(ws.length + 1);
  return p.replace(/^\.\//, '');
}

// Best-effort line of a key that relates to the rule, so the alert points
// somewhere useful in the file. Falls back to line 1.
const RULE_KEYS = {
  NO_AUTH: ['auth', 'transport'],
  WEAK_API_KEY: ['apiKey', 'auth'],
  MISSING_TLS: ['tls', 'url', 'serverUrl'],
  INSECURE_TRANSPORT: ['url', 'serverUrl', 'transport'],
  WILDCARD_CORS: ['cors', 'origins'],
  VERBOSE_ERRORS: ['verboseErrors'],
  DEBUG_MODE_ENABLED: ['debug'],
  MISSING_RATE_LIMIT: ['rateLimit'],
  EXPOSED_SECRETS: ['apiKey', 'token', 'secret', 'password'],
  TOOL_DESC_INJECTION: ['description', 'tools'],
  UNSAFE_TOOL_OUTPUT_PATH: ['outputPath', 'tools'],
  OVERPRIVILEGED_TOOL: ['permissions', 'tools'],
  UNRESTRICTED_FILE_ACCESS: ['permissions', 'outputPath', 'tools'],
  CREDENTIALS_IN_URL: ['url', 'serverUrl'],
  PLACEHOLDER_CREDENTIAL: ['apiKey', 'token', 'auth', 'env'],
  HIDDEN_TOOL_METADATA: ['description', 'name', 'tools'],
  'HB-MCP-HIDDEN-TEXT': ['description', 'tools'],
  'HB-MCP-TOOL-SHADOWING': ['description', 'tools'],
  'HB-MCP-MANIFEST-CHANGED': ['tools'],
  'HB-MCP-UNPINNED-PACKAGE': ['args', 'command'],
  'HB-MCP-ENV-SECRET': ['env'],
  'HB-MCP-INSECURE-URL': ['url', 'serverUrl'],
  'HB-MCP-DOCKER-PRIVILEGED': ['args', 'command'],
  'HB-MCP-SHELL-WRAPPER': ['command', 'args'],
  'HB-MCP-DANGEROUS-FLAG': ['args'],
  'HB-MCP-BROAD-FS-ROOT': ['args'],
  'HB-MCP-LETHAL-TRIFECTA': ['permissions', 'tools', 'mcpServers', 'servers'],
};
const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * 1-based line to annotate. For a finding on one server of a client config
 * (`server` set), search from that server's entry and fall back to it.
 */
export function lineFor(text, ruleId, server) {
  if (!text) return 1;
  const lines = text.split(/\r?\n/);
  if (server) {
    const re = new RegExp(`["']?${escapeRe(server)}["']?\\s*:`);
    const start = lines.findIndex((l) => re.test(l));
    if (start >= 0) {
      for (const key of RULE_KEYS[ruleId] ?? []) {
        const k = new RegExp(`["']?${key}["']?\\s*:`);
        const i = lines.findIndex((l, n) => n > start && k.test(l));
        if (i >= 0) return i + 1;
      }
      return start + 1;
    }
  }
  for (const key of RULE_KEYS[ruleId] ?? []) {
    const re = new RegExp(`["']?${key}["']?\\s*:`);
    const i = lines.findIndex((l) => re.test(l));
    if (i >= 0) return i + 1;
  }
  return 1;
}

export function buildSarif(reports, { version, workspace, readText = (p) => readFileSync(p, 'utf8') } = {}) {
  const rules = new Map();
  const results = [];
  const artifacts = [];
  for (const { config, report } of reports) {
    const uri = toUri(config, workspace);
    artifacts.push({ location: { uri } });
    let text = '';
    try { text = readText(config); } catch { /* location falls back to line 1 */ }
    for (const f of report.findings) {
      if (!rules.has(f.ruleId)) {
        rules.set(f.ruleId, {
          id: f.ruleId,
          name: f.ruleId,
          shortDescription: { text: f.title },
          fullDescription: { text: f.description },
          help: { text: f.remediation, markdown: f.remediation },
          ...(f.docsUrl ? { helpUri: f.docsUrl } : {}),
          defaultConfiguration: { level: LEVEL[f.severity] ?? 'warning' },
          properties: { 'security-severity': SECURITY_SEVERITY[f.severity] ?? '5.5', tags: ['security', 'mcp'] },
        });
      }
      results.push({
        ruleId: f.ruleId,
        level: LEVEL[f.severity] ?? 'warning',
        message: { text: f.evidence ? `${f.description} Evidence: ${f.evidence}` : f.description },
        locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: lineFor(text, f.ruleId, f.server) } } }],
      });
    }
  }
  return {
    version: '2.1.0',
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    runs: [{
      tool: { driver: {
        name: 'HailBytes MCP Security Scan',
        version,
        informationUri: 'https://github.com/HailBytes/mcp-security-scanner',
        rules: [...rules.values()],
      } },
      artifacts,
      results,
    }],
  };
}
