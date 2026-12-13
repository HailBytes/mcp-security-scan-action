/**
 * Severity levels for security findings.
 * Higher severity = higher risk.
 */
export var Severity;
(function (Severity) {
    Severity["CRITICAL"] = "critical";
    Severity["HIGH"] = "high";
    Severity["MEDIUM"] = "medium";
    Severity["LOW"] = "low";
    Severity["INFO"] = "info";
})(Severity || (Severity = {}));
/**
 * Unique identifiers for each security rule.
 */
export var RuleId;
(function (RuleId) {
    RuleId["NO_AUTH"] = "NO_AUTH";
    RuleId["WEAK_API_KEY"] = "WEAK_API_KEY";
    RuleId["CREDENTIALS_IN_URL"] = "CREDENTIALS_IN_URL";
    RuleId["PLACEHOLDER_CREDENTIAL"] = "PLACEHOLDER_CREDENTIAL";
    RuleId["MISSING_TLS"] = "MISSING_TLS";
    RuleId["TOOL_DESC_INJECTION"] = "TOOL_DESC_INJECTION";
    RuleId["HIDDEN_TOOL_METADATA"] = "HIDDEN_TOOL_METADATA";
    RuleId["UNSAFE_TOOL_OUTPUT_PATH"] = "UNSAFE_TOOL_OUTPUT_PATH";
    RuleId["WILDCARD_CORS"] = "WILDCARD_CORS";
    RuleId["VERBOSE_ERRORS"] = "VERBOSE_ERRORS";
    RuleId["OVERPRIVILEGED_TOOL"] = "OVERPRIVILEGED_TOOL";
    RuleId["INSECURE_TRANSPORT"] = "INSECURE_TRANSPORT";
    RuleId["MISSING_RATE_LIMIT"] = "MISSING_RATE_LIMIT";
    RuleId["DEBUG_MODE_ENABLED"] = "DEBUG_MODE_ENABLED";
    RuleId["EXPOSED_SECRETS"] = "EXPOSED_SECRETS";
    RuleId["UNRESTRICTED_FILE_ACCESS"] = "UNRESTRICTED_FILE_ACCESS";
    /**
     * Informational note emitted when scanning a live URL/endpoint. URL mode can
     * only evaluate transport security from the URL itself; the full rule set
     * requires a config file. Not a vulnerability — INFO severity, never fails a gate.
     */
    RuleId["URL_SCAN_LIMITED"] = "URL_SCAN_LIMITED";
    // ── Rules shared with the hosted HailBytes MCP scan API ────────────────────
    // These keep the hosted API's `HB-MCP-…` ids verbatim so CLI, Action and API
    // results can be compared and suppressed by the same id.
    /** Hidden text in tool/parameter descriptions: HTML comments, pseudo-system tags, base64 blobs. */
    RuleId["HB_MCP_HIDDEN_TEXT"] = "HB-MCP-HIDDEN-TEXT";
    /** Two or more tools with the same name. */
    RuleId["HB_MCP_TOOL_SHADOWING"] = "HB-MCP-TOOL-SHADOWING";
    /** Tool manifest hash differs from the approved `baselineHash` (rug pull). */
    RuleId["HB_MCP_MANIFEST_CHANGED"] = "HB-MCP-MANIFEST-CHANGED";
    /** Client config: server package run via npx/uvx/… without a pinned version. */
    RuleId["HB_MCP_UNPINNED_PACKAGE"] = "HB-MCP-UNPINNED-PACKAGE";
    /** Client config: plaintext secret in a server's `env` or `headers`. */
    RuleId["HB_MCP_ENV_SECRET"] = "HB-MCP-ENV-SECRET";
    /** Client config: remote server reached over plain http://. */
    RuleId["HB_MCP_INSECURE_URL"] = "HB-MCP-INSECURE-URL";
    /** Client config: Docker/Podman server with --privileged, host net/PID, docker.sock or / mounts. */
    RuleId["HB_MCP_DOCKER_PRIVILEGED"] = "HB-MCP-DOCKER-PRIVILEGED";
    /** Client config: server started through `bash -c` / `cmd /c` / `powershell -Command`. */
    RuleId["HB_MCP_SHELL_WRAPPER"] = "HB-MCP-SHELL-WRAPPER";
    /** Client config: server started with a sandbox-disabling flag. */
    RuleId["HB_MCP_DANGEROUS_FLAG"] = "HB-MCP-DANGEROUS-FLAG";
    /** Client config: filesystem server rooted at a whole disk or home directory. */
    RuleId["HB_MCP_BROAD_FS_ROOT"] = "HB-MCP-BROAD-FS-ROOT";
    /** Untrusted input + private data + exfiltration path reachable by one agent. */
    RuleId["HB_MCP_LETHAL_TRIFECTA"] = "HB-MCP-LETHAL-TRIFECTA";
})(RuleId || (RuleId = {}));
//# sourceMappingURL=types.js.map