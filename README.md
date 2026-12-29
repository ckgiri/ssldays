# ssldays: check SSL certificate expiry from the command line

Shows how many days the SSL certificate of a site has left.

[![npm](https://img.shields.io/npm/v/ssldays)](https://www.npmjs.com/package/ssldays) [![CI](https://github.com/ckgiri/ssldays/actions/workflows/ci.yml/badge.svg)](https://github.com/ckgiri/ssldays/actions/workflows/ci.yml) [![license](https://img.shields.io/npm/l/ssldays)](LICENSE)

```console
$ npx ssldays github.com npmjs.com expired.badssl.com --min 45
 Days  Ends        Site                Problem
-4278  2015-04-12  expired.badssl.com  The certificate ended 4278 days ago
   39  2027-02-07  npmjs.com           Renew it soon, fewer than 45 days are left
   88  2027-03-27  github.com
```

- **Many sites at once.** Give them in the command or in a file. Problems come first.
- **Stops CI in time.** The command fails when a certificate has too few days left.
- **Finds other mistakes.** Wrong site name, incomplete chain, self-signed, not valid yet.
- **Small.** No dependencies, with types, for Node 20 and newer.

New public certificates last at most 200 days since March 2026. The limit falls to 100 days in March 2027 and to 47 days in March 2029, so a forgotten renewal shows up much sooner.

## Use

```sh
npx ssldays example.com
npx ssldays example.com shop.example.com:8443 --min 30
npx ssldays --file sites.txt
```

`sites.txt` has one site on each line. Text after `#` is a comment.

| Option                 | Meaning                                                      | Default |
| ---------------------- | ------------------------------------------------------------ | ------- |
| `-m, --min <days>`     | Fail when fewer days are left                                | `14`    |
| `-f, --file <file>`    | Read sites from a file. `-` reads the input                  |         |
| `-t, --timeout <secs>` | Seconds to wait for one connection. Each site gets two tries | `10`    |
| `--json`               | Print the results as JSON                                    |         |

The exit code is `0` when all certificates are fine, `1` when one is not, and `2` for a wrong command.

## Check every day with GitHub Actions

```yaml
name: Certificates
on:
  schedule:
    - cron: '0 6 * * *'
  workflow_dispatch:
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: npx --yes ssldays --file sites.txt --min 14
```

GitHub sends an email when the job fails. In a public repository, GitHub turns off scheduled jobs after 60 days without activity.

## Use in code

```sh
npm install ssldays
```

```js
import { checkSite, checkSites } from 'ssldays';

const result = await checkSite('example.com', { min: 30 });
// {
//   site: 'example.com', status: 'ok', days: 55,
//   from: '2026-11-24T…', to: '2027-02-22T…',
//   issuer: '…', problem: null
// }

const results = await checkSites(['example.com', 'example.org:8443']);
```

| Status        | Meaning                                                  |
| ------------- | -------------------------------------------------------- |
| `ok`          | Valid, with enough days left                             |
| `soon`        | Valid, with fewer days left than `min`                   |
| `expired`     | The certificate has ended                                |
| `invalid`     | Browsers may refuse it for another reason. See `problem` |
| `unreachable` | No certificate could be read. See `problem`              |

The options are `min` (days), `timeout` (milliseconds) and `ca` (your own trusted certificates in PEM format). A site that cannot be reached gives a result. Only text that is not an address throws an error.

## Good to know

- Certificates from a private company issuer count as `invalid`. Set [`NODE_EXTRA_CA_CERTS`](https://nodejs.org/api/cli.html#node_extra_ca_certsfile) to the file of the issuer to trust them.
- For certificates that last only 6 days, use a small limit such as `--min 2`.
- It connects directly to the site and sends no other data. It does not use a proxy.
- It checks the server that answers first. A site with many servers can have an old certificate on another one.
- It does not check if a certificate was revoked.
- Mail servers work on ports with direct TLS, such as 465 and 993. STARTTLS on port 25 or 587 does not work.

## Tested

11 tests run on Windows, macOS and Linux with Node 20, 22 and 24. They use certificates made during the test: valid, ending soon, expired, not valid yet, for another site, self-signed and with an incomplete chain. The results were also compared by hand with `openssl` for 4 real sites.

## License

[MIT](LICENSE)
