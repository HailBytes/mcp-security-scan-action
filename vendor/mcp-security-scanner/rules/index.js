// Lazy imports to avoid circular deps at build time
import { authRules } from './auth-rules.js';
import { injectionRules } from './injection-rules.js';
import { configRules } from './config-rules.js';
import { runtimeRules } from './runtime-rules.js';
/**
 * Return all registered security rules.
 */
export function getAllRules() {
    return [...authRules, ...injectionRules, ...configRules, ...runtimeRules];
}
//# sourceMappingURL=index.js.map