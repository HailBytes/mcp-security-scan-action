# HailBytes MCP Security Scan

Check your MCP (Model Context Protocol) server configs in CI before they
ship. The scan flags missing authentication, plaintext transport,
prompt-injection text in tool descriptions, over-privileged tools, wildcard
CORS, exposed secrets and debug settings left on. It fails the job at the
severity you choose and writes SARIF for GitHub Code Scanning.

- **27 rules** covering authentication, transport and config, tool
  injection and hidden instructions, runtime exposure, and the servers a
  client config launches (unpinned packages, secrets in env, privileged
  containers, and agents that combine untrusted input, private data and a
  way to send it out).
- **Alerts in the PR.** Each finding is annotated on the config file, and
  the SARIF output puts it in the Security tab with a severity and the line
  it relates to.
- **Says how to fix it.** Every finding comes with remediation advice, shown
  in the job summary.
- **No setup.** A JavaScript action with no dependencies, using the same
  rules as the [`@hailbytes/mcp-security-scanner`](https://www.npmjs.com/package/@hailbytes/mcp-security-scanner) CLI.

## Usage

```yaml
jobs:
  mcp-scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # only needed for the SARIF upload
    steps:
      - uses: actions/checkout@v4
      - uses: hailbytes/mcp-security-scan-action@v1
        with:
          config: |
            mcp/server.json
            deploy/mcp-prod.yaml
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: mcp-security-scan.sarif
          category: mcp-security-scan
```

Leave out the upload step if you only want the gate and the job summary.

## What it scans

The config is the **MCP server's own** settings file, in JSON or YAML:

```json
{
  "serverUrl": "https://mcp.example.com",
  "transport": { "url": "wss://mcp.example.com", "tls": true, "auth": { "type": "bearer", "token": "${MCP_TOKEN}" } },
  "cors": { "origins": ["https://app.example.com"] },
  "verboseErrors": false,
  "debug": false,
  "rateLimit": { "enabled": true, "requestsPerMinute": 60 },
  "tools": [{ "name": "read-document", "description": "Reads a document…", "outputPath": "/app/output", "permissions": ["filesystem:read"] }]
}
```

Client files that list servers (a `mcpServers`, `servers` or
`context_servers` map, as in `claude_desktop_config.json`, `.mcp.json`
or VS Code settings) are scanned too: each server entry is checked on its
own, its findings name the server, and annotations point at that entry.

| Rule | Severity | Catches |
|---|---|---|
| `NO_AUTH` | critical | No authentication on the transport |
| `WEAK_API_KEY` | high | Short or guessable API keys |
| `MISSING_TLS` / `INSECURE_TRANSPORT` | high | `http://` or `ws://`, TLS off |
| `EXPOSED_SECRETS` | critical | Keys and tokens written into the config |
| `TOOL_DESC_INJECTION` | high | Prompt-injection text in tool descriptions |
| `UNSAFE_TOOL_OUTPUT_PATH` | critical | Tool output paths outside a safe directory |
| `OVERPRIVILEGED_TOOL` / `UNRESTRICTED_FILE_ACCESS` | high | Wildcard or root-level permissions |
| `WILDCARD_CORS` | medium | `*` in allowed origins |
| `MISSING_RATE_LIMIT` | medium | No rate limit on tool calls |
| `VERBOSE_ERRORS` / `DEBUG_MODE_ENABLED` | low | Stack traces and debug output in production |
| `CREDENTIALS_IN_URL` / `PLACEHOLDER_CREDENTIAL` | high | Credentials in a URL; default or placeholder secrets |
| `HIDDEN_TOOL_METADATA` / `HB-MCP-HIDDEN-TEXT` | high | Invisible Unicode, HTML comments, hidden tags or base64 in tool metadata |
| `HB-MCP-TOOL-SHADOWING` | medium | A tool description that tries to steer other tools |
| `HB-MCP-MANIFEST-CHANGED` | high | Tool list differs from a pinned baseline hash |
| `HB-MCP-UNPINNED-PACKAGE` | medium | `npx`/`uvx` servers without a pinned version |
| `HB-MCP-ENV-SECRET` | high | Literal secrets in a server's `env` (shown masked) |
| `HB-MCP-INSECURE-URL` | high | Remote servers over plain `http://` |
| `HB-MCP-DOCKER-PRIVILEGED` | high | `--privileged`, host network or a mounted Docker socket |
| `HB-MCP-SHELL-WRAPPER` / `HB-MCP-DANGEROUS-FLAG` | medium | Servers launched through a shell, or with flags that disable safety checks |
| `HB-MCP-BROAD-FS-ROOT` | high | Filesystem servers rooted at `/`, a drive root or the home directory |
| `HB-MCP-LETHAL-TRIFECTA` | high | Untrusted input, private data and an outbound channel in one agent |

The [scanner README](https://github.com/HailBytes/mcp-security-scanner#readme)
has the full rule reference.

## Inputs

| Input | Default | Description |
|---|---|---|
| `config` | required | Config paths, one per line or comma-separated. |
| `fail-on` | `high` | Lowest severity that fails the job: `low`, `medium`, `high`, `critical`, or `never` to report only. |
| `sarif-output` | `mcp-security-scan.sarif` | Where to write SARIF. Set to `''` to skip it. |

## Outputs

| Output | Description |
|---|---|
| `findings` | Total findings, excluding info notes. |
| `critical`, `high` | Counts at those severities. |
| `max-score` | Highest risk score across the configs (0 safest to 100). |
| `sarif-path` | Path of the SARIF file. |
| `results` | JSON array of `{config, score, passed, findings[]}`. |

## Is your MCP server reachable from the internet?

A config scan checks what you meant to deploy.
[HailBytes ASM](https://hailbytes.com/asm/?utm_source=github-marketplace-mcp-scan&utm_medium=marketplace&utm_campaign=mcp-security-scan-action)
finds what is actually exposed, including MCP and other AI endpoints, across
your external attack surface. It runs in your own AWS or Azure account. See
also the [ASM Scan](https://github.com/marketplace/actions/hailbytes-asm-scan)
and [CVSS Gate](https://github.com/marketplace/actions/hailbytes-cvss-gate)
actions.

## License

MIT. Includes `@hailbytes/mcp-security-scanner` (MIT) in
`vendor/mcp-security-scanner`.
