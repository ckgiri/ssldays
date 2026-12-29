# Contributing to ssldays

`npm install`, then `npm run check` for lint, formatting, types, tests and package checks.

- `src/index.ts` connects to a site and reads its certificate. `src/cli.ts` is the command.
- `test/certificates.js` makes the test certificates in memory, so the repository holds no private keys.

A release needs a new version in `package.json`, a section in `CHANGELOG.md`, and a tag such as `v1.0.1`. The release workflow publishes to npm.
