# LumoAuth for TypeScript MCP SDK: unreleased

**Release Date:** to be set at release  
**Tag:** to be set at release

The sections below describe changes that are in the source and in no published version. At release, this file gets the name of the version.

---

## Fixes

### Works with `@lumoauth/agent` and `@lumoauth/shared` 3.x (`@lumoauth/mcp`, `lumoauth`)

`@lumoauth/mcp` 3.1.0 required `@lumoauth/agent` and `@lumoauth/shared` `^1.2.0 || ^2.0.0`. An app that also used version 3 of these packages got two copies: its own copy, and a 2.0.0 copy nested under `@lumoauth/mcp`. A project of `npx create-lumo-agent` that adds `@lumoauth/mcp` is such an app.

Each copy has its own error classes. An error thrown by `@lumoauth/mcp` came from the 2.0.0 copy. A check such as `error instanceof LumoAuthConfigError`, with the class imported from the app's own copy, was therefore `false`.

The dependency ranges now include version 3:

| Package | Dependency | Before | Now |
| :--- | :--- | :--- | :--- |
| `@lumoauth/mcp` | `@lumoauth/agent` | `^1.2.0 \|\| ^2.0.0` | `^1.2.0 \|\| ^2.0.0 \|\| ^3.0.0` |
| `@lumoauth/mcp` | `@lumoauth/shared` | `^1.2.0 \|\| ^2.0.0` | `^1.2.0 \|\| ^2.0.0 \|\| ^3.0.0` |
| `lumoauth` (dev) | `@lumoauth/agent` | `^1.2.0 \|\| ^2.0.0` | `^1.2.0 \|\| ^2.0.0 \|\| ^3.0.0` |

npm now installs one shared copy, so the app and `@lumoauth/mcp` use the same classes. No source file changed.

## Upgrade Notes

- **A fresh install now picks version 3 of `@lumoauth/agent` and `@lumoauth/shared`**, because it is the newest version in the range. Version 3 needs Node.js 20 or later, as `@lumoauth/mcp` and `lumoauth` do.
- **To stay on version 1 or 2**, keep `@lumoauth/agent` or `@lumoauth/shared` at that version in your own `package.json`. Both versions still satisfy the range.
- **If your lock file has a nested copy**, such as `node_modules/@lumoauth/mcp/node_modules/@lumoauth/shared`, update `@lumoauth/mcp` to the version with this fix. Then run `npm dedupe`, or delete the lock file entry and install again. `npm ls @lumoauth/shared` should then list one version.

## Tests

- `@lumoauth/mcp`: 295 tests. `lumoauth`: 229 tests. All pass, 0 skipped, with `@lumoauth/agent` and `@lumoauth/shared` 3.1.0 installed, and both packages pass `tsc --noEmit`. The same tests passed with version 2.0.0 installed before this change.
- In an empty project with `@lumoauth/agent@3.1.0`, the packed `@lumoauth/mcp` installs with one copy of `@lumoauth/agent` and one of `@lumoauth/shared`. Next to `@lumoauth/agent@2.0.0` it also installs with one copy of each.
