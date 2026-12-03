import { createHash } from "node:crypto";
import path from "node:path";

export type ArtifactFormat = "pe" | "elf" | "mach-o" | "java-class" | "zip" | "gzip" | "javascript" | "python-source" | "source-map" | "json" | "unknown";
export type ArtifactOperation = "identify" | "inspect" | "audit" | "transform" | "verify";
export interface AdapterCapability { id: string; version: string; formats: readonly ArtifactFormat[]; languages: readonly string[]; operations: readonly ArtifactOperation[]; toolchain: string; limitations: readonly string[]; }
export interface ArtifactIdentity { format: ArtifactFormat; confidence: "high" | "medium" | "unknown"; language?: string; diagnostics: string[]; }
export interface ManifestEntry { path: string; size: number; sha256: string; }
export interface ManifestDifference { added: string[]; missing: string[]; modified: string[]; }

/** Metadata registration is declarative; no adapter code is loaded or invoked. */
export class AdapterRegistry {
  private readonly entries = new Map<string, AdapterCapability>();
  register(capability: AdapterCapability): void {
    if (!/^[a-z][a-z0-9.-]*$/.test(capability.id) || !capability.version || !Array.isArray(capability.formats) || !Array.isArray(capability.operations)) throw new TypeError("Invalid adapter capability.");
    if (this.entries.has(capability.id)) throw new TypeError(`Duplicate adapter: ${capability.id}`);
    this.entries.set(capability.id, structuredClone(capability));
  }
  list(): AdapterCapability[] { return [...this.entries.values()].sort((a,b) => a.id.localeCompare(b.id)).map(x => structuredClone(x)); }
  find(format: ArtifactFormat, operation: ArtifactOperation): AdapterCapability[] { return this.list().filter(x => x.formats.includes(format) && x.operations.includes(operation)); }
}
export const builtinCapabilities: readonly AdapterCapability[] = Object.freeze(([
  { id: "obstruct.static", version: "1", formats: ["pe", "elf", "mach-o", "zip", "gzip", "javascript", "python-source", "source-map", "json", "unknown"], languages: [], operations: ["identify"], toolchain: "none", limitations: ["Identification does not inspect archive contents or validate entire binaries."] },
  { id: "obstruct.terser", version: "5.51.4", formats: ["javascript"], languages: ["javascript"], operations: ["transform"], toolchain: "terser 5.51.4", limitations: ["Built JavaScript only; browser and framework compatibility unqualified."] }
] satisfies AdapterCapability[]).map(c => Object.freeze({...c,formats:Object.freeze(c.formats),languages:Object.freeze(c.languages),operations:Object.freeze(c.operations),limitations:Object.freeze(c.limitations)})));
export function identifyArtifact(name: string, bytes: Uint8Array): ArtifactIdentity {
  const b = Buffer.from(bytes.buffer, bytes.byteOffset, Math.min(bytes.byteLength, 64));
  if (b.length >= 4) {
    const n = b.readUInt32BE(0);
    if (n === 0x7f454c46) return { format:"elf", confidence:"high", diagnostics:[] };
    if (n === 0xcafebabe) return { format:"unknown", confidence:"unknown", diagnostics:["Magic is shared by Java class and Mach-O universal binaries; classification is ambiguous."] };
    if ([0xfeedface,0xcefaedfe,0xfeedfacf,0xcffaedfe].includes(n)) return { format:"mach-o", confidence:"high", diagnostics:[] };
    if ([0x504b0304,0x504b0506,0x504b0708].includes(n)) return { format:"zip", confidence:"high", diagnostics:["Archive contents not inspected."] };
  }
  if (b.length >= 2 && b[0] === 0x1f && b[1] === 0x8b) return {format:"gzip",confidence:"high",diagnostics:["Archive contents not inspected."]};
  if (b.length >= 2 && b[0] === 0x4d && b[1] === 0x5a) return {format:"pe",confidence:"medium",diagnostics:["DOS header detected; PE signature not validated."]};
  const ext = path.extname(name).toLowerCase();
  if ([".js", ".mjs", ".cjs"].includes(ext)) return {format:"javascript", confidence:"medium", language:"javascript", diagnostics:["Based on extension; syntax not validated."]};
  if (ext === ".py") return {format:"python-source", confidence:"medium", language:"python", diagnostics:["Based on extension; syntax not validated."]};
  if (ext === ".map") return {format:"source-map", confidence:"medium", diagnostics:["Based on extension; map not validated."]};
  if (ext === ".json") return {format:"json", confidence:"medium", diagnostics:["Based on extension; JSON not validated."]};
  return {format:"unknown",confidence:"unknown",diagnostics:["Format is not recognized."]};
}
export function makeManifestEntry(relativePath: string, bytes: Uint8Array): ManifestEntry {
  if (!relativePath || path.posix.isAbsolute(relativePath.replaceAll("\\", "/")) || /^[a-z]:/i.test(relativePath) || relativePath.split(/[\\/]/).some(x => x === ".." || x === "")) throw new TypeError("Manifest path must be a safe relative path.");
  return {path:relativePath.replaceAll("\\", "/"),size:bytes.byteLength,sha256:createHash("sha256").update(bytes).digest("hex")};
}
export function compareManifests(expected: readonly ManifestEntry[], actual: readonly ManifestEntry[]): ManifestDifference {
  function index(entries: readonly ManifestEntry[]) { const map = new Map<string,ManifestEntry>(); for (const entry of entries) { if (!entry || typeof entry.path !== "string" || !entry.path || entry.path.includes("\\") || path.posix.isAbsolute(entry.path) || /^[a-z]:/i.test(entry.path) || entry.path.split("/").some(x => !x || x === "." || x === "..") || !Number.isSafeInteger(entry.size) || entry.size < 0 || !/^[a-f0-9]{64}$/.test(entry.sha256)) throw new TypeError("Invalid manifest entry."); const key=entry.path.normalize("NFC").toLowerCase(); if (map.has(key)) throw new TypeError(`Duplicate or colliding manifest path: ${entry.path}`); map.set(key,entry); } return map; }
  const a=index(expected), b=index(actual); return { added:[...b.keys()].filter(x=>!a.has(x)).map(x=>b.get(x)!.path).sort(), missing:[...a.keys()].filter(x=>!b.has(x)).map(x=>a.get(x)!.path).sort(), modified:[...a.keys()].filter(x=>b.has(x) && (a.get(x)!.sha256!==b.get(x)!.sha256 || a.get(x)!.size!==b.get(x)!.size)).map(x=>a.get(x)!.path).sort() };
}
