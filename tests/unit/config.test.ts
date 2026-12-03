import { describe, expect, it } from "vitest";
import { ObstructError, validateConfig } from "../../src/index.js";
describe("configuration", () => {
  it("applies safe defaults", () => { const config = validateConfig({ version: 1, input: "release" }, process.cwd()); expect(config.engine).toBe("terser"); expect(config.audit?.sourceMaps).toBeUndefined(); expect(config.failOn).toBe("error"); });
  it("rejects unknown fields and unsafe nested output", () => { expect(() => validateConfig({ version: 1, input: "release", untrusted: true })).toThrow(ObstructError); expect(() => validateConfig({ version: 1, input: "release", output: "release/output" })).toThrow("outside input"); });
});
