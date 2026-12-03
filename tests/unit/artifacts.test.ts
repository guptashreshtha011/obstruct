import { describe, expect, it } from "vitest";
import { AdapterRegistry, builtinCapabilities, identifyArtifact, makeManifestEntry, compareManifests, scoreEvaluation } from "../../src/index.js";
describe("artifact architecture", () => {
  it("uses magic ahead of extensions and leaves ambiguous headers unknown", () => {
    expect(identifyArtifact("x.js", Buffer.from([0x7f,0x45,0x4c,0x46])).format).toBe("elf");
    expect(identifyArtifact("x", Buffer.from([0xca,0xfe,0xba,0xbe])).format).toBe("unknown");
    expect(identifyArtifact("x", Buffer.from([0x7f,0x45])).format).toBe("unknown");
    expect(identifyArtifact("x", Buffer.from([0x50,0x4b,3,4])).format).toBe("zip");
    expect(identifyArtifact("x.py", Buffer.from("print(1)")).format).toBe("python-source");
  });
  it("registers metadata without exposing internal mutable state", () => { const registry = new AdapterRegistry(); registry.register(builtinCapabilities[0]); expect(registry.find("elf","identify")).toHaveLength(1); expect(registry.find("elf","transform")).toHaveLength(0); expect(() => registry.register(builtinCapabilities[0])).toThrow(); });
  it("compares added, missing, and modified paths and rejects traversal", () => { const e = makeManifestEntry("a.js",Buffer.from("a")); const m = makeManifestEntry("a.js",Buffer.from("b")); const x = makeManifestEntry("other",Buffer.from("x")); expect(compareManifests([e,x],[m])).toEqual({added:[],missing:["other"],modified:["a.js"]}); expect(() => makeManifestEntry("../a",Buffer.from(""))).toThrow(); });
  it("scores only explicitly supplied ground truth without contacting services", () => { expect(scoreEvaluation([{id:"a",answer:"x"},{id:"b",answer:"y"},{id:"c",answer:"z"}],[{id:"a",answer:"x"},{id:"b",answer:"wrong"},{id:"extra",answer:"x"}])).toEqual({correct:1,incorrect:1,unanswered:1,unknownIds:["extra"]}); });
});
