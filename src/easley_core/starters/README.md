# Starters

Use `easley_core.starters` to get editable source for a new app.

```python
from easley_core import starters

starters.selections()          # ["python", "customers", "social-links"]
files = starters.files_for("python")
block = starters.block_file("1.2.0", "customers/index.html")
```

## API

| Function | Result |
|---|---|
| `selections()` | Supported selections in display order. |
| `supported(name)` | Whether a selection is maintained. |
| `files(selection=None)` | Files for the requested starter, or `python` by default. |
| `files_for(selection=None)` | Files for one selection, including `Dockerfile` and `easley.json`. An empty selection uses `python`; an unknown name raises `UnknownSelection`. |
| `customers_versions()` | Versions of Customers available on this installation. |
| `customers_files(version)` | Customers files and a generated `manifest.json`. |
| `block_file(version, path)` | One exact release file by release-relative path. |
| `block_manifest(version)` | Parsed release manifest. |

`block_file` accepts paths such as `customers/index.html`,
`workspace-api.js`, `LICENSE.txt`, `README.md` and `manifest.json`. An unknown
release raises `UnknownBlockVersion`; an unknown path raises `UnknownBlockPath`.

## Selections

- `python`: Python dashboard, SQLite records and optional source refresh.
- `customers`: People, Companies and Deals with a Python static server.
- `social-links`: the Social Links page with a Python links.json renderer.

The Dockerfiles pin `python:3.15.2-slim`, and the apps listen on port 5000.
Customers and Social Links use the Python standard library. The Python dashboard
stores its SQLite database under `/data`.

## Provenance

Edit [Customers](../../../blocks/customers/) under `blocks/`. Core wheels
bundle those files. MCP manifests are generated from the packaged paths,
sizes and SHA-256 checksums. Record fixed release checksums only when
deliberately building a release from a selected commit. See
[NOTICE.md](NOTICE.md) for licenses.
