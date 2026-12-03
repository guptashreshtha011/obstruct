import { describe, expect, it } from "vitest";
import { ExecutableAdapterRegistry, terserAdapter, evaluateCoveragePolicy } from "../../src/index.js";
describe("executable adapter", () => {
  it("negotiates capability and rejects unsupported formats and options", async () => { const r = new ExecutableAdapterRegistry(); r.register(terserAdapter); expect(await r.resolve("obstruct.terser","javascript").available()).toBe(true); expect(() => r.resolve("obstruct.terser","elf")).toThrow(); await expect(terserAdapter.transform({path:"x.js",source:"let x=1",options:{sourceMap:true} as never})).rejects.toThrow(); });
  it("transforms owned JavaScript and rejects invalid syntax", async () => { expect((await terserAdapter.transform({path:"x.js",source:"const a = 1; console.log(a);"})).code).toContain("console.log"); await expect(terserAdapter.transform({path:"x.js",source:"function {"})).rejects.toThrow(); });
});
describe("coverage policy", () => {
  it("fails closed for missing capability and incomplete coverage", () => { const policy = {version:1 as const, allowedOperations:["inspect" as const],required:[{format:"elf" as const,operation:"inspect" as const}],requireCompleteCoverage:true}; expect(evaluateCoveragePolicy(policy,[terserAdapter.capability],true).decision).toBe("INCOMPLETE"); expect(evaluateCoveragePolicy({...policy,required:[]},[],false).decision).toBe("INCOMPLETE"); });
  it("rejects conflicting operation requirements", () => { expect(() => evaluateCoveragePolicy({version:1,allowedOperations:[],required:[{format:"javascript",operation:"transform"}],requireCompleteCoverage:true},[],true)).toThrow(); });
});
