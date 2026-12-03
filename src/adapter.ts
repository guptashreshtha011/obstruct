import { minify } from "terser";
import terserPackage from "terser/package.json" with { type: "json" };
import type { AdapterCapability, ArtifactFormat } from "./artifacts.js";
import { ObstructError } from "./errors.js";

export interface TransformInput { path: string; source: string; options?: { compress?: boolean; mangle?: boolean; format?: { comments?: boolean } }; }
export interface TransformOutput { code: string; diagnostics: string[]; }
export interface TransformAdapter { readonly capability: AdapterCapability; available(): Promise<boolean>; transform(input: TransformInput): Promise<TransformOutput>; }

/** Explicit registration runs trusted adapter code when the caller invokes it; it is not sandboxed. */
export class ExecutableAdapterRegistry {
  private readonly adapters = new Map<string, TransformAdapter>();
  register(adapter: TransformAdapter): void { if (!adapter.capability.id || !adapter.capability.operations.includes("transform") || typeof adapter.transform !== "function" || typeof adapter.available !== "function") throw new TypeError("Invalid transform adapter."); if (this.adapters.has(adapter.capability.id)) throw new TypeError("Duplicate adapter."); this.adapters.set(adapter.capability.id, adapter); }
  resolve(id: string, format: ArtifactFormat): TransformAdapter { const adapter = this.adapters.get(id); if (!adapter || !adapter.capability.formats.includes(format)) throw new ObstructError(`Unsupported adapter or format: ${id} / ${format}`, "CONFIG"); return adapter; }
}

export const terserAdapter: TransformAdapter = {
  capability: { id:"obstruct.terser",version:terserPackage.version,formats:["javascript"],languages:["javascript"],operations:["transform"],toolchain:`terser ${terserPackage.version}`,limitations:["Static minification only; framework compatibility unqualified."] },
  async available() { return true; },
  async transform(input) {
    if (!/\.(?:js|mjs|cjs)$/i.test(input.path)) throw new ObstructError("Terser accepts built JavaScript files only.", "CONFIG");
    const options = input.options ?? {};
    for (const key of Object.keys(options)) if (!["compress", "mangle", "format"].includes(key)) throw new ObstructError(`Unsupported Terser option: ${key}`, "CONFIG");
    if (options.format && Object.keys(options.format).some(key => key !== "comments")) throw new ObstructError("Unsupported Terser format option.", "CONFIG");
    if (options.compress !== undefined && typeof options.compress !== "boolean" || options.mangle !== undefined && typeof options.mangle !== "boolean" || options.format?.comments !== undefined && typeof options.format.comments !== "boolean") throw new ObstructError("Terser options must be boolean.", "CONFIG");
    const result = await minify(input.source, { module: input.path.endsWith(".mjs"), compress: options.compress ?? true, mangle: options.mangle ?? false, format: {comments:options.format?.comments ?? true} });
    if (result.code === undefined) throw new ObstructError("Terser returned no output.", "OPERATION");
    return {code:result.code,diagnostics:[]};
  }
};
