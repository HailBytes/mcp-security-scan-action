import { Severity } from './types.js';
/**
 * Map a Severity to a SARIF result level.
 * critical/high → error, medium → warning, low/info → note
 */
function severityToLevel(severity) {
    switch (severity) {
        case Severity.CRITICAL:
        case Severity.HIGH:
            return 'error';
        case Severity.MEDIUM:
            return 'warning';
        case Severity.LOW:
        case Severity.INFO:
        default:
            return 'note';
    }
}
/**
 * Convert a SecurityReport to a minimal SARIF 2.1.0 document.
 *
 * @param report     - The scan report produced by scan().
 * @param configPath - Optional path to the scanned config file (used as artifact URI).
 */
export function toSarif(report, configPath) {
    // Deduplicate rules from findings
    const ruleMap = new Map();
    for (const finding of report.findings) {
        if (!ruleMap.has(finding.ruleId)) {
            ruleMap.set(finding.ruleId, {
                id: finding.ruleId,
                name: finding.title,
                shortDescription: { text: finding.title },
                helpUri: finding.docsUrl,
            });
        }
    }
    const results = report.findings.map((finding) => {
        const result = {
            ruleId: finding.ruleId,
            level: severityToLevel(finding.severity),
            message: { text: finding.description },
        };
        if (configPath) {
            result.locations = [
                {
                    physicalLocation: {
                        artifactLocation: { uri: configPath },
                    },
                },
            ];
        }
        return result;
    });
    const run = {
        tool: {
            driver: {
                name: '@hailbytes/mcp-security-scanner',
                version: '0.0.1',
                rules: Array.from(ruleMap.values()),
            },
        },
        results,
    };
    if (configPath) {
        run.artifacts = [{ location: { uri: configPath } }];
    }
    return {
        version: '2.1.0',
        $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
        runs: [run],
    };
}
//# sourceMappingURL=sarif.js.map