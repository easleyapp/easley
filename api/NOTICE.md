# Easley API wire contracts — MIT

The files in this directory are Copyright (c) 2026 Perch Labs Pte Ltd and make
up Easley's public HTTP `/api/v1` wire contract and synthetic examples. They
are licensed under the MIT License in `LICENSE`, separately from the root AGPL
server license.

`openapi.v1.json` is the canonical contract for the supported API. It describes
the implemented endpoints only. `fixtures/` holds synthetic examples used by wire
compatibility checks; they contain no real account, workspace, app, token or
source data.

App and account routes require an API-audience bearer. They do not accept
browser sessions, MCP tokens or app-use keys. The API handoff exchange accepts
only a one-use code issued through MCP. Protocol CORS permits only explicitly
configured browser origins, without wildcard or cookie authority. There is no
`/api/alpha` surface, alias or enablement flag.
