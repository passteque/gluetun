# Releasing

## Steps right before a new feature release

1. Checkout a branch from the previous feature release tag (i.e. branch `v3.41` from `v3.41.0`), cherry pick each fix commit done on the development branch (`master`), and create a bugfix release (i.e. `v3.41.1`) for the current feature release.
1. Checkout to the development branch `master`
1. Update servers data, unless it has been done less than 2 weeks before.
    1. Go to [https://github.com/qdm12/gluetun-servers](https://github.com/qdm12/gluetun-servers)
    1. Dispatch the update servers data workflow
    1. Check the logs from the update: you might need to perform fix commits in `github.com/passteque/gluetun` in case any updater is failing
    1. Create a new release of gluetun-servers.
    1. Set this new release tag in [go.mod](go.mod)
    1. Commit the change, referencing the release URL in the commit message.
1. If [go.mod](go.mod) does not use a tagged release of `github.com/qdm12/dns/v2` (i.e. `v2.0.0-rc1`):
    1. Create a tagged release of `github.com/qdm12/dns/v2` at [https://github.com/qdm12/dns](https://github.com/qdm12/dns)
    1. Update the dependency in [go.mod](go.mod)
    1. Commit the change stating the changes between the previous commit hash used in go.mod and the newly tagged release for the dns package.
1. Update the [wiki](https://github.com/qdm12/gluetun-wiki) following its [RELEASING.md](https://github.com/qdm12/gluetun-wiki/tree/main/RELEASING.md)

## Release notes

We exclusively use release notes hosted on github.com's release pages, do not maintain files for it.

### Bugfix release v3.x.y

It should only contain a `## Fixes` subsection, with a bullet point list of fixes, which can also be nested sometimes.

### Feature release v3.x.0

It should have the following categories, in this order (unless empty):

1. Features
2. Fixes (ignore hotfix commits)
3. Documentation
4. Maintenance: testing, code refactors, dependency updates, ci, dev setup, etc.
5. The ranting section - for personal notes, complaints, or observations that do not fit into the other categories

- Each category must be bullet points only, although they can be nested bullet points
- Sort the bullet points by importance to the end user
- Keep it concise and focused on end user impact
