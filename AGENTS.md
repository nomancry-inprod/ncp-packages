# AGENTS.md - ncp-packages

## Purpose

Community and ecosystem package collection (103 packages) for Nomancry (`nc`).

## Conventions

- Never commit `.nc/` or `.nc-cache/` directories; they are ignored by the root `.gitignore`.
- Target `nomancry v0.0.41` when updating docs or package metadata.
- Keep internal API symbols, metric names (`nc_veil_*`), and contract identifiers intact in `nc_backend_kit/src/veil_bridge.nc` when updating docs to reference `ncp-vault`.
- Cross-repo links to examples must use `https://github.com/nomancry-inprod/ncp-examples/blob/main/...` rather than stale `../../examples/` monorepo paths.
- Use `nc`, `nomancry-inprod`, and `.nc` naming consistently.
