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
    RuleId["MISSING_TLS"] = "MISSING_TLS";
    RuleId["TOOL_DESC_INJECTION"] = "TOOL_DESC_INJECTION";
    RuleId["UNSAFE_TOOL_OUTPUT_PATH"] = "UNSAFE_TOOL_OUTPUT_PATH";
    RuleId["WILDCARD_CORS"] = "WILDCARD_CORS";
    RuleId["VERBOSE_ERRORS"] = "VERBOSE_ERRORS";
    RuleId["OVERPRIVILEGED_TOOL"] = "OVERPRIVILEGED_TOOL";
    RuleId["INSECURE_TRANSPORT"] = "INSECURE_TRANSPORT";
    RuleId["MISSING_RATE_LIMIT"] = "MISSING_RATE_LIMIT";
    RuleId["DEBUG_MODE_ENABLED"] = "DEBUG_MODE_ENABLED";
    RuleId["EXPOSED_SECRETS"] = "EXPOSED_SECRETS";
    RuleId["UNRESTRICTED_FILE_ACCESS"] = "UNRESTRICTED_FILE_ACCESS";
})(RuleId || (RuleId = {}));
//# sourceMappingURL=types.js.map