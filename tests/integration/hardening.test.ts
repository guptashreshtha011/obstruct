import { mkdtemp, writeFile, access } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { expect, it } from "vitest";
import { auditRelease, protectRelease, validateConfig } from "../../src/index.js";

it("rejects unsupported engine options, including source-map generation", () => {
  expect(() => validateConfig({ version: 1, input: "x", engineOptions: { sourceMap: true } })).toThrow();
  expect(() => validateConfig({ version: 1, input: "x", audit: { secrets: "false" } })).toThrow();
});
it("marks unsupported archives incomplete and does not promote them", async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), "obstruct-archive-"));
  await writeFile(path.join(root, "bundle.zip"), "synthetic archive");
  const output = `${root}-output`;
  expect((await auditRelease({ version: 1, input: root })).decision).toBe("INCOMPLETE");
  expect((await protectRelease({ version: 1, input: root, output })).decision).toBe("INCOMPLETE");
  await expect(access(output)).rejects.toThrow();
});
it("rejects programmatic nested output", async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), "obstruct-nested-"));
  await expect(protectRelease({ version: 1, input: root, output: path.join(root, "output") })).rejects.toThrow();
});
