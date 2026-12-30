# nc_net_server

Pure Nomancry package providing validated C10K server configuration (`ServerConfig`), Kubernetes/LB probe lifecycle state machine (`LifecyclePhase` -> `/healthz` & `/readyz` 200/503), exact/prefix route matching, drain budget calculations, and C10K per-connection RAM estimation.

## API

See package source (`lib.nc` / `src/lib.nc`) for exported functions and types.

## Capabilities

Pure by default unless explicitly declared in function `uses [...]` clauses.
