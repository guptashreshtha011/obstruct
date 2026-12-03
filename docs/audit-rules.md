# Audit rules

`source-map.present`, `source-map.inline`, and `source-map.embedded-sources` inspect source map exposure; `release.development-artifact` checks names; `secret.aws-access-key`, `secret.github-token`, `secret.generic-assignment`, and `secret.sentinel` are bounded static patterns. Evidence is redacted. These rules do not prove absence of secrets.
