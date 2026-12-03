import { readFile } from "node:fs/promises";
import path from "node:path";
import { ObstructError } from "./errors.js";
import type { ObstructConfig } from "./types.js";
const keys = new Set(["version", "input", "output", "include", "exclude", "engine", "engineOptions", "audit", "report", "failOn", "maxFileBytes"]);
export function validateConfig(value: unknown, baseDir = process.cwd()): ObstructConfig {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new ObstructError("Configuration must be a JSON object.", "CONFIG");
  const raw = value as Record<string, unknown>;
  for (const key of Object.keys(raw)) if (!keys.has(key)) throw new ObstructError(`Unknown configuration field: ${key}`, "CONFIG");
  if (raw.version !== 1) throw new ObstructError("Only configuration version 1 is supported.", "CONFIG");
  if (typeof raw.input !== "string" || !raw.input) throw new ObstructError("Configuration requires a non-empty input path.", "CONFIG");
  if (raw.output !== undefined && (typeof raw.output !== "string" || !raw.output)) throw new ObstructError("output must be a non-empty string.", "CONFIG");
  function objectField(name: string, value: unknown, allowed: string[]): Record<string, unknown> { if (!value || typeof value !== "object" || Array.isArray(value)) throw new ObstructError(`${name} must be an object.`, "CONFIG"); const obj = value as Record<string, unknown>; for (const key of Object.keys(obj)) if (!allowed.includes(key)) throw new ObstructError(`Unsupported ${name} field: ${key}`, "CONFIG"); return obj; }
  if (raw.engineOptions !== undefined) { const o = objectField("engineOptions", raw.engineOptions, ["compress", "mangle", "format"]); for (const key of ["compress", "mangle"]) if (o[key] !== undefined && typeof o[key] !== "boolean") throw new ObstructError(`${key} must be boolean.`, "CONFIG"); if (o.format !== undefined) { const f = objectField("format", o.format, ["comments"]); if (f.comments !== undefined && typeof f.comments !== "boolean") throw new ObstructError("comments must be boolean.", "CONFIG"); } }
  if (raw.audit !== undefined) { const a = objectField("audit", raw.audit, ["sourceMaps", "secrets", "developmentArtifacts", "sentinels"]); for (const key of ["secrets", "developmentArtifacts"]) if (a[key] !== undefined && typeof a[key] !== "boolean") throw new ObstructError(`${key} must be boolean.`, "CONFIG"); if (a.sentinels !== undefined && (!Array.isArray(a.sentinels) || a.sentinels.some(x => typeof x !== "string" || !x))) throw new ObstructError("sentinels must be non-empty strings.", "CONFIG"); }
  if (raw.report !== undefined) { const r = objectField("report", raw.report, ["file", "json"]); if (r.file !== undefined && (typeof r.file !== "string" || !r.file) || r.json !== undefined && typeof r.json !== "boolean") throw new ObstructError("Invalid report configuration.", "CONFIG"); }
  for (const k of ["include", "exclude"] as const) if (raw[k] !== undefined && (!Array.isArray(raw[k]) || raw[k].some(x => typeof x !== "string"))) throw new ObstructError(`${k} must be an array of strings.`, "CONFIG");
  if (raw.engine !== undefined && raw.engine !== "terser") throw new ObstructError("Supported engine is terser.", "CONFIG");
  if (raw.failOn !== undefined && !["info", "warning", "error"].includes(raw.failOn as string)) throw new ObstructError("failOn must be info, warning, or error.", "CONFIG");
  if (raw.maxFileBytes !== undefined && (!Number.isSafeInteger(raw.maxFileBytes) || (raw.maxFileBytes as number) < 1)) throw new ObstructError("maxFileBytes must be a positive integer.", "CONFIG");
  const audit = raw.audit as ObstructConfig["audit"] | undefined;
  if (audit && (typeof audit !== "object" || (audit.sourceMaps !== undefined && !["allow", "warn", "deny"].includes(audit.sourceMaps)))) throw new ObstructError("audit.sourceMaps must be allow, warn, or deny.", "CONFIG");
  const config: ObstructConfig = { version: 1, input: path.resolve(baseDir, raw.input as string), output: raw.output ? path.resolve(baseDir, raw.output as string) : undefined, include: raw.include as string[] | undefined, exclude: raw.exclude as string[] | undefined, engine: (raw.engine as "terser" | undefined) ?? "terser", engineOptions: raw.engineOptions as ObstructConfig["engineOptions"], audit, report: raw.report as ObstructConfig["report"], failOn: (raw.failOn as ObstructConfig["failOn"] | undefined) ?? "error", maxFileBytes: (raw.maxFileBytes as number | undefined) ?? 10 * 1024 * 1024 };
  const norm = (s: string) => process.platform === "win32" ? s.toLowerCase() : s;
  if (config.output && (norm(config.output) === norm(config.input) || norm(config.output).startsWith(norm(config.input) + path.sep) || norm(config.input).startsWith(norm(config.output) + path.sep))) throw new ObstructError("output must be outside input to preserve original artifacts.", "CONFIG");
  return config;
}
export async function loadConfig(file: string): Promise<ObstructConfig> { const absolute = path.resolve(file); let parsed: unknown; try { parsed = JSON.parse(await readFile(absolute, "utf8")); } catch (error) { throw new ObstructError(`Cannot load JSON configuration ${absolute}: ${(error as Error).message}`, "CONFIG"); } return validateConfig(parsed, path.dirname(absolute)); }
