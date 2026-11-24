# Security policy

## Reporting a vulnerability

Please email [info@webnomous.com](mailto:info@webnomous.com) to report a security issue privately. If the repository offers **Security → Report a vulnerability**, you can also use that form.

Useful details include:

- what an attacker needs, such as access to an encrypted file or the ability to run code on
  the machine
- what they gain
- a minimal reproduction, ideally a failing test in `Tests/OpenEncryptCoreTests` or `portable/tests`

## Scope

In scope:

- Anything that weakens confidentiality or integrity of `.oenc` files.
- Parsing bugs reachable from a crafted `.oenc` file.
- Any way the app reaches the network, or writes state, caches, logs or identifying metadata
  to disk.
- Identifying information in encrypted files or in the built app.

Known limitations that are out of scope are listed under "What OpenEncrypt can't protect
against" in the [README](README.md) and in [docs/DESIGN.md](docs/DESIGN.md).

## Audit status

OpenEncrypt has not been independently audited.
