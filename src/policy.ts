import type { ArtifactFormat, ArtifactOperation, AdapterCapability } from "./artifacts.js";
import type { Decision } from "./types.js";

export interface CapabilityRequirement { format: ArtifactFormat; operation: ArtifactOperation; adapter?: string; }
export interface CoveragePolicy { version: 1; allowedOperations: readonly ArtifactOperation[]; required: readonly CapabilityRequirement[]; requireCompleteCoverage: boolean; }
export interface CoverageEvaluation { decision: Decision; missing: CapabilityRequirement[]; diagnostics: string[]; }
export function evaluateCoveragePolicy(policy: CoveragePolicy, capabilities: readonly AdapterCapability[], complete: boolean): CoverageEvaluation {
  if (!policy || policy.version !== 1 || !Array.isArray(policy.allowedOperations) || !Array.isArray(policy.required) || typeof policy.requireCompleteCoverage !== "boolean") throw new TypeError("Invalid coverage policy.");
  const supported = ["identify", "inspect", "audit", "transform", "verify"];
  const formats = ["pe", "elf", "mach-o", "java-class", "zip", "gzip", "javascript", "python-source", "source-map", "json", "unknown"];
  if (policy.allowedOperations.some(x=>!supported.includes(x))) throw new TypeError("Unsupported operation.");
  for (const rule of policy.required) if (!rule || !formats.includes(rule.format) || !supported.includes(rule.operation) || !policy.allowedOperations.includes(rule.operation) || rule.adapter !== undefined && (typeof rule.adapter !== "string" || !rule.adapter)) throw new TypeError("Invalid requirement or operation conflicts with allowed operations.");
  const missing = policy.required.filter(rule => !capabilities.some(c => (!rule.adapter || c.id === rule.adapter) && c.formats.includes(rule.format) && c.operations.includes(rule.operation)));
  const diagnostics = [...missing.map(x => `Missing ${x.operation} capability for ${x.format}.`), ...(policy.requireCompleteCoverage && !complete ? ["Required inspection coverage is incomplete."] : [])];
  return { decision: diagnostics.length ? "INCOMPLETE" : "PASS", missing, diagnostics };
}
