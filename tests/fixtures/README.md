# Test fixtures

| Fixture | Contents |
|---|---|
| `core-sample.tar.gz` | A synthetic Core database created with the Python schema, test accounts, app sources and Git histories, and staging data. Tests extract it into a temporary directory. |

The remote CLI tests create their own data. Run `make check` from the
repository root.
