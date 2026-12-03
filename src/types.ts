export type Severity = "info" | "warning" | "error";
export type Decision = "PASS" | "FAIL" | "INCOMPLETE";
export type SourceMapPolicy = "allow" | "warn" | "deny";
export interface AuditRuleConfig { sourceMaps?: SourceMapPolicy; secrets?: boolean; developmentArtifacts?: boolean; sentinels?: string[]; }
export interface ObstructConfig { version: 1; input: string; output?: string; include?: string[]; exclude?: string[]; engine?: "terser"; engineOptions?: { compress?: boolean; mangle?: boolean; format?: { comments?: boolean } }; audit?: AuditRuleConfig; report?: { file?: string; json?: boolean }; failOn?: Severity; maxFileBytes?: number; }
export interface Finding { ruleId: string; severity: Severity; path: string; message: string; evidence?: string; }
export interface Artifact { path: string; size: number; sha256: string; findings: Finding[]; scanStatus: "ok" | "skipped" | "error"; identity?: import("./artifacts.js").ArtifactIdentity; binaryMetadata?: import("./binary.js").BinaryMetadata; }
export interface TransformRecord { path: string; inputBytes: number; outputBytes: number; inputDigest: string; outputDigest: string; durationMs: number; warnings: string[]; }
export interface Report { schemaVersion: 1; packageVersion: string; operation: "audit" | "protect"; engine?: { id: string; version: string }; policy: Pick<ObstructConfig, "version" | "audit" | "failOn">; artifacts: Artifact[]; transforms: TransformRecord[]; findings: Finding[]; decision: Decision; coverage: "complete" | "partial"; warnings: string[]; }
