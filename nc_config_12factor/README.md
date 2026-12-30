# nc_config_12factor

Pure zero-capability Nomancry 12-Factor App configuration parser & secret guard:
- `.env` line parsing (ignores comments/blank lines, strips surrounding quotes)
- Bounded integer & boolean env parsing
- Secret key detection & log redaction

## API

See package source (`lib.nc` / `src/lib.nc`) for exported functions and types.

## Capabilities

Pure by default unless explicitly declared in function `uses [...]` clauses.
