# nc_h2_tls

Pure Nomancry package implementing TLS 1.3 ALPN negotiation (`h2` / `http/1.1`), strict TLS policy validation, exact/wildcard SNI routing, RFC 9113 HTTP/2 connection & stream flow-control windows, and `GOAWAY` stream admission rules.

## API

See package source (`lib.nc` / `src/lib.nc`) for exported functions and types.

## Capabilities

Pure by default unless explicitly declared in function `uses [...]` clauses.
