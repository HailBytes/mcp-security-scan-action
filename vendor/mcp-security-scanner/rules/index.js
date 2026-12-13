// Lazy imports to avoid circular deps at build time
import { authRules } from './auth-rules.js';
import { injectionRules } from './injection-rules.js';
import { configRules } from './config-rules.js';
import { runtimeRules } from './runtime-rules.js';
import { toolRules } from './tool-rules.js';
import { clientRules } from './client-rules.js';
import { flowRules } from './flow-rules.js';
/**
 * Return all registered security rules.
 */
export function getAllRules() {
    return [
        ...authRules,
        ...injectionRules,
        ...configRules,
        ...runtimeRules,
        ...toolRules,
        ...clientRules,
        ...flowRules,
    ];
}
//# sourceMappingURL=index.js.map