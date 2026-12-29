# Contribute to Easley

## Discuss a change

Open an issue to report a bug or propose a feature. For a bug, include the
revision, steps to reproduce it with sample data, and the expected and actual
results.

Discuss new features or substantial changes with a maintainer before starting a
pull request. Keep each contribution focused on one problem.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Contributor agreement

Perch Labs Pte Ltd requires acceptance of the
[Contributor License Agreement](CLA.md) before merging outside contributions.
You retain ownership of your contributions and grant the copyright and patent
licences described in the agreement, including rights for Perch Labs Pte Ltd to
offer contributions under proprietary commercial terms.

Third-party contributions will open when CLA signing is available. Use issues
to report bugs and discuss changes in the meantime.

Use the maintainers' private signing channel when it opens. Include employer
authorisation if your employer owns rights in the contribution. Before merging,
maintainers verify and record the agreement revision accepted by every
contributor, including co-authors.

The CLA is adapted from
[Grafana's Apache-derived agreement](https://github.com/grafana/grafana/blob/4b6a25e2aeece757f1349a2b0a713eca31c6e19f/docs/sources/developer-resources/contribute/cla.md),
using clauses from the [Apache Software Foundation contributor agreements](https://www.apache.org/licenses/contributor-agreements.html)
under the foundation's [permission to reuse and modify them](https://www.apache.org/licenses/cla-faq#CLA-Usage).

## Prepare your checkout

Install the dependencies listed in [README.md](README.md#dependencies). Read
[GUIDE.md](GUIDE.md) for the architecture and behavior of the area you are
changing.

Use fixtures or a separate development installation. Tests use temporary
databases and fake providers and run without Dokku.

## Check your change

After code or build changes, run these checks from the repository root:

```sh
umask 022
uv lock --check
make check
```

`make check` runs backend tests, builds the source distributions and wheels,
and smoke-tests a clean install. For concurrency changes, run the affected
cross-process and cancellation cases. For documentation changes, review the
wording, links and formatting.

## Test guidelines

Add the smallest focused regression test that shows the behavior at risk.
Extend a related case when it shares the setup and failure mode. Use a separate
case for an independent contract, race or recovery path. Keep parameter sets
small and meaningful. Preserve existing coverage and explain any substantial
runtime cost in your change description.

Test backend behavior. Check appearance and browser behavior manually. See
[the verification guidance](AGENTS.md#verification) for test boundaries.

## Submit a pull request

Follow the surrounding Python code's conventions.
Update the relevant documentation when behavior changes. Keep HTTP API changes
aligned with [api/openapi.v1.json](api/openapi.v1.json) and [GUIDE.md](GUIDE.md).
Preserve existing licence and attribution notices.

Describe what changed, why, and which checks you ran. CI runs on pushes and pull
requests. GitHub may require a maintainer to approve a run from a fork.
