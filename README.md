<p align="center">
  <img src="./assets/banner.svg" alt="OBSTRUCT" width="100%">
</p>

## Why Obstruct?

Because apparently, this is software development in 2026.

> **Me:** Finally, after months of development, my application is ready.
>
> **Friend:** What if someone reverse engineers it?
>
> **Me:** That would take a considerable amount of time and expertise.
>
> **Friend:** *uploads the application to an AI agent*
>
> **Me:** ...
>
> **Friend:** Nice architecture, by the way.
>
> **Me:** That wasn't supposed to be documentation.

And that's how **Obstruct** started.

Your application is meant to be distributed.

Your entire development workspace isn't.

---

<img src="assets/logo.svg" alt="OBSTRUCT logo" width="72">

# Obstruct

![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg) ![Status: experimental](https://img.shields.io/badge/status-experimental-orange.svg)

**Ship the product. Not the blueprint.**

> Mark I alpha — experimental JavaScript release protection and exposure auditing.

Obstruct statically inventories release artifacts, detects common accidental exposure signals, and can produce a fresh Terser-minified copy of JavaScript artifacts. It is not encryption, DRM, a secret-management system, or a guarantee against reverse engineering.

## Status and support

Version 0.1.0-alpha.1 is an experimental preview, not a production-ready release gate. The package is ESM-only and has been tested locally on Windows with Node.js 22.15.0; other environments are not qualified. The transformer is Terser 5.51.4, with property mangling disabled by default. Source-map, credential-like, sentinel, and development-artifact checks operate on directories. Archive inspection, browser qualification, isolation, OS resource enforcement, and CommonJS package consumption are unsupported. Filesystem race resistance and the generic adapter and policy APIs are experimental.

## Install

This package has not yet been published by this project. After the owner publishes the preview: `npm install --save-dev @guptashreshtha011/obstruct@next`.

## Quick start

Create `obstruct.json` from [examples/obstruct.json](examples/obstruct.json), then run:

```sh
obstruct audit --config obstruct.json --json
obstruct protect --config obstruct.json
```

`protect` refuses an existing output folder and keeps inputs unchanged. Policy failure returns exit code 1; invalid usage/configuration returns 2; operations errors return 3.

```ts
import { auditRelease, loadConfig, protectRelease } from "@guptashreshtha011/obstruct";
const config = await loadConfig("obstruct.json");
const audit = await auditRelease(config);
if (audit.decision === "PASS") await protectRelease(config);
```

Reports have schema version 1 and include relative inventory paths, SHA-256 digests, redacted findings, policy decision, coverage, and transform measurements. Detected values are never emitted in reports.

## Security model and limits

No artifact code is executed. The tool does not validate discovered credentials or contact remote services. Pattern detection is intentionally bounded and incomplete; source maps are not inherently vulnerabilities. The default source-map policy denies source-map artifacts/references. Obstruct does not sandbox Terser, enforce resource limits beyond bounded file input, inspect archives, or protect client-side secrets.

Obstruct is licensed under the MIT License, copyright 2026 Shreshtha Gupta. Third-party dependencies retain their own licenses; see `THIRD_PARTY_NOTICES.md`.
