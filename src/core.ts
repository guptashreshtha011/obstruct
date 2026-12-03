import { createHash } from "node:crypto";
import { cp, lstat, mkdir, mkdtemp, open, readFile, readdir, realpath, rename, rm, stat, writeFile } from "node:fs/promises";
import path from "node:path";
import { terserAdapter } from "./adapter.js";
import type { TransformAdapter } from "./adapter.js";
import { ObstructError } from "./errors.js";
import { validateConfig } from "./config.js";
import { identifyArtifact } from "./artifacts.js";
import { inspectBinaryHeader } from "./binary.js";
import type { Artifact, Decision, Finding, ObstructConfig, Report, Severity, TransformRecord } from "./types.js";

const digest = (data: Uint8Array | string) => createHash("sha256").update(data).digest("hex");
const severityOrder: Record<Severity, number> = { info: 0, warning: 1, error: 2 };
const js = /\.(?:[cm]?js|mjs)$/i;
const devNames = /(^|\/)(?:\.env(?:\.|$)|node_modules|test(?:s)?|__tests__|fixtures?|coverage|\.git|debug|tmp)(?:\/|$)|\.(?:log|ts|tsx|map)$/i;
const secretPatterns: Array<[string, RegExp]> = [["secret.aws-access-key", /AKIA[0-9A-Z]{16}/g], ["secret.github-token", /gh[pousr]_[A-Za-z0-9_]{20,}/g], ["secret.generic-assignment", /(?:api[_-]?key|secret|token|password)\s*[:=]\s*["']([^"'\s]{8,})/gi]];

async function walk(root: string, limit: number): Promise<{ files: string[]; warnings: string[] }> {
  const files: string[] = [], warnings: string[] = []; let count=0,total=0; const deadline=Date.now()+30000;
  async function visit(dir: string, depth: number): Promise<void> { if (depth>64 || Date.now()>deadline) { warnings.push(`Directory depth or time budget exceeded: ${path.relative(root,dir)}`); return; } for (const entry of await readdir(dir, { withFileTypes: true })) { if (++count>10000 || Date.now()>deadline) { warnings.push("Entry count or time budget exceeded."); return; } const absolute = path.join(dir, entry.name); const relative = path.relative(root, absolute); if (entry.isSymbolicLink()) { warnings.push(`Skipped symbolic link: ${relative}`); continue; } if (entry.isDirectory()) await visit(absolute,depth+1); else if (entry.isFile()) { const size=(await stat(absolute)).size; total+=size; if (total>256*1024*1024) {warnings.push("Aggregate byte budget exceeded."); return;} if (size <= limit) files.push(absolute); else warnings.push(`Skipped over-limit file: ${relative}`); } else warnings.push(`Unsupported filesystem entry: ${relative}`); } }
  await visit(root,0); return { files: files.sort((a,b) => a.localeCompare(b)), warnings };
}
async function boundedRead(file: string, limit: number): Promise<Buffer> { const handle=await open(file,"r"); try { const before=await handle.stat(); if (!before.isFile() || before.size>limit) throw new ObstructError("File exceeds limit or is not regular.","OPERATION"); const buffer=Buffer.alloc(before.size+1); let offset=0; while(offset<buffer.length) { const {bytesRead}=await handle.read(buffer,offset,buffer.length-offset,offset); if(!bytesRead) break; offset+=bytesRead; } const after=await handle.stat(); if(offset!==before.size || before.size!==after.size || before.mtimeMs!==after.mtimeMs || before.ctimeMs!==after.ctimeMs) throw new ObstructError("File changed during inspection.","OPERATION"); return buffer.subarray(0,offset); } finally {await handle.close();} }
function evidence(value: string): string { return `[redacted; length=${value.length}]`; }
function inspect(relative: string, text: string, config: ObstructConfig): Finding[] {
  const findings: Finding[] = []; const mapPolicy = config.audit?.sourceMaps ?? "deny";
  const sourceMap = relative.endsWith(".map") || /[#@]\s*sourceMappingURL\s*=\s*(?:data:|\S+)/.test(text);
  if (sourceMap && mapPolicy !== "allow") findings.push({ ruleId: "source-map.present", severity: mapPolicy === "deny" ? "error" : "warning", path: relative, message: "Source map artifact or reference detected." });
  if (mapPolicy !== "allow" && /sourceMappingURL\s*=\s*data:/.test(text)) findings.push({ ruleId: "source-map.inline", severity: mapPolicy === "deny" ? "error" : "warning", path: relative, message: "Inline source map detected." });
  if (mapPolicy !== "allow" && relative.endsWith(".map") && /"sourcesContent"\s*:\s*\[\s*"/.test(text)) findings.push({ ruleId: "source-map.embedded-sources", severity: mapPolicy === "deny" ? "error" : "warning", path: relative, message: "Source map contains embedded source content." });
  if (config.audit?.developmentArtifacts !== false && devNames.test(relative)) findings.push({ ruleId: "release.development-artifact", severity: "warning", path: relative, message: "Development or source artifact name detected." });
  if (config.audit?.secrets !== false) for (const [ruleId, pattern] of secretPatterns) { pattern.lastIndex = 0; const match = pattern.exec(text); if (match) findings.push({ ruleId, severity: "error", path: relative, message: "Credential-like material detected; value redacted.", evidence: evidence(match[0]) }); }
  for (const sentinel of config.audit?.sentinels ?? []) if (text.includes(sentinel)) findings.push({ ruleId: "secret.sentinel", severity: "error", path: relative, message: "Configured secret sentinel detected; value redacted.", evidence: evidence(sentinel) });
  return findings;
}
function selected(relative: string, config: ObstructConfig): boolean {
  const normalized = relative.toLowerCase();
  const matches = (pattern: string) => pattern === "**/*" || pattern === "**/*.js" && js.test(normalized) || normalized.endsWith(pattern.replace(/^\*\*/, "").replace(/^\*/, ""));
  return !(config.exclude?.some(matches)) && (!config.include?.length || config.include.some(matches));
}
function decision(findings: Finding[], warnings: string[], failOn: Severity): Decision { if (warnings.length) return findings.some(f => severityOrder[f.severity] >= severityOrder[failOn]) ? "FAIL" : "INCOMPLETE"; return findings.some(f => severityOrder[f.severity] >= severityOrder[failOn]) ? "FAIL" : "PASS"; }
export async function auditRelease(config: ObstructConfig): Promise<Report> {
  config = validateConfig(config); const input = config.input; if (!(await lstat(input)).isDirectory()) throw new ObstructError("input must be an existing directory.", "OPERATION");
  const found = await walk(input, config.maxFileBytes ?? 10 * 1024 * 1024); const artifacts: Artifact[] = []; const findings: Finding[] = [];
  for (const file of found.files) { const relative = path.relative(input, file).split(path.sep).join("/"); let bytes: Buffer; try { bytes=await boundedRead(file,config.maxFileBytes ?? 10*1024*1024); } catch { found.warnings.push(`Cannot safely inspect: ${relative}`); continue; } const identity = identifyArtifact(relative, bytes); const binaryMetadata = selected(relative,config) && ["pe","elf"].includes(identity.format) ? inspectBinaryHeader(bytes) : undefined; const skipped = !selected(relative, config) || bytes.includes(0) || ["zip", "gzip", "pe", "elf", "mach-o", "java-class"].includes(identity.format) || /\.(?:zip|tar|tgz|gz|7z|rar|jar|whl)$/i.test(relative); if (skipped) found.warnings.push(`Not fully inspected: ${relative}`); const fileFindings = skipped ? [] : inspect(relative, bytes.toString("utf8"), config); findings.push(...fileFindings); artifacts.push({ path: relative, size: bytes.length, sha256: digest(bytes), findings: fileFindings, scanStatus: skipped ? "skipped" : "ok", identity, binaryMetadata }); }
  const publicAudit = config.audit ? { ...config.audit, sentinels: config.audit.sentinels?.map(() => "[redacted]") } : undefined;
  return { schemaVersion: 1, packageVersion: "0.1.0-alpha.1", operation: "audit", policy: { version: 1, audit: publicAudit, failOn: config.failOn }, artifacts, transforms: [], findings, decision: decision(findings, found.warnings, config.failOn ?? "error"), coverage: found.warnings.length ? "partial" : "complete", warnings: found.warnings };
}
async function atomicWrite(file: string, body: string): Promise<void> { await mkdir(path.dirname(file), { recursive: true }); const temp = `${file}.obstruct-tmp-${process.pid}`; await writeFile(temp, body, "utf8"); await rename(temp, file); }
export async function writeReport(report: Report, file: string): Promise<void> { await writeFile(file, JSON.stringify(report, null, 2) + "\n", {flag:"wx"}); }
export async function protectRelease(config: ObstructConfig, adapter: TransformAdapter = terserAdapter, beforePromotion?: (report: Report) => Promise<void>): Promise<Report> {
  config = validateConfig(config); if (!config.output) throw new ObstructError("protect requires an output directory.", "CONFIG"); const preflight = await auditRelease(config); if (preflight.decision !== "PASS") return { ...preflight, operation: "protect", warnings: [...preflight.warnings, "Output was not created because the input policy did not pass."] };
  const inputReal = await realpath(config.input); const outputParent = await realpath(path.dirname(config.output)); const actualOutput = path.join(outputParent, path.basename(config.output)); const normalize = (s: string) => process.platform === "win32" ? s.toLowerCase() : s; const a = normalize(inputReal), b = normalize(actualOutput); if (a === b || b.startsWith(a + path.sep) || a.startsWith(b + path.sep)) throw new ObstructError("Resolved output must be outside input.", "CONFIG");
  try { await lstat(config.output); throw new ObstructError("output must not already exist.", "OPERATION"); } catch (error) { if (!(error as NodeJS.ErrnoException).code || (error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
  const stage = await mkdtemp(`${config.output}.obstruct-stage-`); const transforms: TransformRecord[] = [];
  try { await cp(config.input, stage, { recursive: true, dereference: false, errorOnExist: true }); const listed = await walk(stage, config.maxFileBytes ?? 10 * 1024 * 1024);
    if (!adapter.capability.formats.includes("javascript") || !adapter.capability.operations.includes("transform") || !await adapter.available()) throw new ObstructError("Requested transform adapter is unavailable or unsupported.","CONFIG");
    for (const file of listed.files.filter(file => js.test(file) && selected(path.relative(stage, file).split(path.sep).join("/"), config))) { const source = (await boundedRead(file,config.maxFileBytes ?? 10*1024*1024)).toString("utf8"); const started = performance.now(); const result = await adapter.transform({path:file,source,options:config.engineOptions}); await atomicWrite(file, result.code); transforms.push({ path: path.relative(stage, file).split(path.sep).join("/"), inputBytes: Buffer.byteLength(source), outputBytes: Buffer.byteLength(result.code), inputDigest: digest(source), outputDigest: digest(result.code), durationMs: Math.round((performance.now() - started) * 1000) / 1000, warnings: result.diagnostics }); }
    const staged = await auditRelease({ ...config, input: stage }); const report: Report = { ...staged, operation: "protect", engine: { id: adapter.capability.id, version: adapter.capability.version }, transforms, warnings: [...staged.warnings, "No sandboxing or OS resource isolation is provided by this MVP."] }; if (report.decision !== "PASS") { await rm(stage, { recursive: true, force: true }); return report; } if (beforePromotion) await beforePromotion(report); await rename(stage, config.output); return report;
  } catch (error) { await rm(stage, { recursive: true, force: true }); throw error; }
}
