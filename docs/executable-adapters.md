# Executable adapters and coverage policies

`TransformAdapter` declares capability metadata, `available()` and `transform()`. `ExecutableAdapterRegistry.register()` explicitly accepts trusted code and `resolve()` checks ID and format. Invoking an adapter runs its code with process permissions; this is not a sandbox or automatic plugin discovery. `terserAdapter` is the built-in JavaScript adapter. Existing protect invokes it directly; registry injection, output validation and other operation contracts are not yet implemented.

`evaluateCoveragePolicy()` is an independent evaluator for allowed operations, required format/operation capabilities and mandatory complete coverage. Missing requirements or coverage return `INCOMPLETE`; conflicting operations throw. This evaluator is not yet connected to config or the release workflow, so it must not be described as an enforced release policy.
