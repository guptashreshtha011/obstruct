# Artifact and adapter API

`identifyArtifact(name, bytes)` examines at most 64 header bytes, with extension-based hints for text. It does not validate whole files. Java class and fat Mach-O share a header and are reported unknown. `AdapterRegistry` stores declarative `AdapterCapability` metadata without executing plugins; `find(format, operation)` filters it. Registering metadata does not supply an executable adapter. Any future plugin execution requires explicit trust and is not sandboxed.

`makeManifestEntry(path, bytes)` hashes provided bytes and rejects absolute or traversal paths. `compareManifests(expected, actual)` reports added, missing and modified paths. Hashes establish content comparison, not publisher authenticity.
