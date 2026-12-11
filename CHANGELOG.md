# Changelog

## [0.3.1] — 2026-12-11

- Detect literal legacy TLS settings in Python, Java, Go and ingress-nginx
  ConfigMaps. Recognize configured hybrid groups while leaving runtime
  verification visible. [#10](https://github.com/altaidevorg/key-rodeo/pull/10)
- Read resolved dependencies from pnpm, Yarn, Poetry, uv, Go and Cargo locks.
  [#11](https://github.com/altaidevorg/key-rodeo/pull/11)
- Add a pipx-installable CLI, a root GitHub Action, and scheduled approval and
  redaction checks. [#12](https://github.com/altaidevorg/key-rodeo/pull/12)

## [0.3.0] — 2026-12-11

- Require reviewed runtime evidence before declaring release closure. The baseline
  workflow keeps its diagnostics and surfaces outstanding verification with
  `score --require-closure`. [#6](https://github.com/altaidevorg/key-rodeo/pull/6)
- Inventory resolved npm dependencies from package-lock v2/v3, distinguish direct
  and transitive instances, and recognize Key Rodeo gates in workflows.
  [#7](https://github.com/altaidevorg/key-rodeo/pull/7)
- Bind resume approvals to the exact reviewed patch. A changed patch must be
  reviewed again before application.
  [#8](https://github.com/altaidevorg/key-rodeo/pull/8)

[0.3.0]: https://github.com/altaidevorg/key-rodeo/compare/v0.2.1...v0.3.0
[0.3.1]: https://github.com/altaidevorg/key-rodeo/compare/v0.3.0...v0.3.1
