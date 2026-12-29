import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as createPlainServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createServer } from 'node:tls';
import { checkSite, checkSites, parseSite } from '../dist/index.js';
import { makeCertificate } from './certificates.js';

const cli = fileURLToPath(new URL('../dist/cli.js', import.meta.url));
const folder = mkdtempSync(join(tmpdir(), 'ssldays-'));
const root = makeCertificate({ subject: 'Test Root', ca: true, days: 900 });
const middle = makeCertificate({ subject: 'Test Middle', issuer: root, ca: true, days: 300 });
const oldMiddle = makeCertificate({ subject: 'Old Middle', issuer: root, ca: true, days: -5 });
const hosts = ['localhost', [127, 0, 0, 1]];
const leaf = (options) => makeCertificate({ subject: 'localhost', issuer: middle, hosts, ...options });
const servers = [];
const sites = {};
const ca = root.cert;

const listen = (server) =>
  new Promise((resolve) => {
    servers.push(server);
    server.listen(0, '127.0.0.1', () => resolve(`localhost:${server.address().port}`));
  });
const serve = (certificate, ...chain) => {
  const server = createServer({ key: certificate.key, cert: [certificate, ...chain].map((one) => one.cert).join('') });
  server.on('tlsClientError', () => undefined);
  server.on('secureConnection', (socket) => socket.on('error', () => undefined));
  return listen(server);
};
const run = (args, input) =>
  new Promise((resolve) => {
    const env = { ...process.env, NODE_EXTRA_CA_CERTS: join(folder, 'root.pem'), NO_COLOR: '1' };
    delete env.FORCE_COLOR;
    const child = execFile(process.execPath, [cli, ...args], { env }, (error, stdout, stderr) =>
      resolve({ code: error?.code ?? 0, stdout, stderr }),
    );
    child.stdin.end(input);
  });

before(async () => {
  writeFileSync(join(folder, 'root.pem'), root.cert);
  sites.good = await serve(leaf({ days: 62 }), middle);
  sites.soon = await serve(leaf({ days: 5 }), middle);
  sites.today = await serve(leaf({ days: 0 }), middle);
  sites.ended = await serve(leaf({ days: -3 }), middle);
  sites.justEnded = await serve(leaf({ days: -0.5 }), middle);
  sites.future = await serve(leaf({ start: 2 }), middle);
  sites.other = await serve(leaf({ hosts: ['a.test', 'b.test', 'c.test', 'd.test\u001B[31m'] }), middle);
  sites.short = await serve(leaf({}));
  sites.self = await serve(makeCertificate({ subject: 'localhost', hosts }));
  sites.chain = await serve(leaf({ issuer: oldMiddle }), oldMiddle);
  sites.plain = await listen(
    createPlainServer((socket) => socket.on('error', () => undefined).end('HTTP/1.1 400\r\n\r\n')),
  );
  sites.silent = await listen(createPlainServer((socket) => socket.on('error', () => undefined)));
});
after(() => {
  for (const server of servers) server.close();
  rmSync(folder, { recursive: true, force: true });
});

test('a good certificate shows its days, dates and issuer', async () => {
  const { from, to, ...rest } = await checkSite(sites.good, { ca });
  assert.deepEqual(rest, { site: sites.good, status: 'ok', days: 62, issuer: 'Test Middle', problem: null });
  assert.equal(Math.round((Date.parse(to) - Date.now()) / 86_400_000), 62);
  assert.ok(Date.parse(from) < Date.now());
});

test('min decides when a certificate ends soon', async () => {
  assert.equal((await checkSite(sites.soon, { ca })).status, 'soon');
  assert.equal((await checkSite(sites.soon, { ca, min: 5 })).status, 'ok');
  assert.equal((await checkSite(sites.soon, { ca, min: 6 })).status, 'soon');
  assert.equal((await checkSite(sites.today, { ca })).days, 0);
});

test('each broken certificate gives its own problem', async () => {
  const wanted = {
    ended: ['expired', /^The certificate ended 2 days ago$/],
    justEnded: ['expired', /ended less than a day ago/],
    future: ['invalid', /not valid yet/],
    other: ['invalid', /^The certificate is for a\.test, b\.test, c\.test and 1 more$/],
    short: ['invalid', /does not send the full certificate chain/],
    self: ['invalid', /self-signed/],
    chain: ['invalid', /Another certificate in the chain has expired/],
  };
  for (const [name, [status, problem]] of Object.entries(wanted)) {
    const result = await checkSite(sites[name], { ca });
    assert.equal(result.status, status, `${name}: ${result.problem}`);
    assert.match(result.problem, problem);
    assert.equal(typeof result.days, 'number');
  }
});

test('an unknown issuer is a problem', async () => {
  const { status, problem } = await checkSite(sites.good);
  assert.equal(status, 'invalid');
  assert.match(problem, /not public/);
});

test('sites without a certificate give a result', async () => {
  const closed = createPlainServer();
  const free = await listen(closed);
  await new Promise((resolve) => closed.close(resolve));
  const [plain, silent, refused, unknown] = await checkSites([sites.plain, sites.silent, free, 'nothing.invalid'], {
    timeout: 700,
  });
  assert.equal(plain.problem, 'The server does not speak TLS on this port');
  assert.equal(silent.problem, 'The server did not answer in time');
  assert.equal(refused.problem, 'The server refused the connection');
  for (const one of [plain, silent, refused, unknown]) {
    assert.deepEqual([one.status, one.days, one.to], ['unreachable', null, null]);
  }
});

test('an IP address works', async () => {
  assert.equal((await checkSite(sites.good.replace('localhost', '127.0.0.1'), { ca })).status, 'ok');
});

test('many sites keep their order', async () => {
  const many = Array.from({ length: 25 }, (_, i) => (i % 2 ? sites.good : sites.soon));
  const results = await checkSites(many, { ca });
  assert.deepEqual(
    results.map((one) => one.site),
    many,
  );
});

test('addresses in all common forms', () => {
  assert.deepEqual(parseSite('example.com'), { host: 'example.com', port: 443 });
  assert.deepEqual(parseSite(' https://Example.com/page?x=1 '), { host: 'example.com', port: 443 });
  assert.deepEqual(parseSite('http://example.com'), { host: 'example.com', port: 443 });
  assert.deepEqual(parseSite('example.com:8443'), { host: 'example.com', port: 8443 });
  assert.deepEqual(parseSite('[::1]:8443'), { host: '::1', port: 8443 });
  assert.deepEqual(parseSite('::1'), { host: '::1', port: 443 });
  assert.deepEqual(parseSite('münchen.de'), { host: 'xn--mnchen-3ya.de', port: 443 });
  for (const wrong of ['', 'two words', 'example.com:99999']) assert.throws(() => parseSite(wrong), TypeError);
});

test('the command prints a table with problems first', async () => {
  const { code, stdout } = await run([sites.good, sites.soon, sites.ended]);
  assert.equal(code, 1);
  const lines = stdout.trimEnd().split('\n');
  assert.match(lines[0], /^Days {2}Ends {8}Site/);
  assert.match(lines[1], /^ {2}-2 {2}\d{4}-\d\d-\d\d {2}localhost:\d+ +The certificate ended 2 days ago$/);
  assert.match(lines[2], /^ {3}5 .*Renew it soon, fewer than 14 days are left$/);
  assert.match(lines[3], /^ {2}62 {2}\d{4}-\d\d-\d\d {2}localhost:\d+$/);
});

test('the command reads files and the input, and prints JSON', async () => {
  const file = join(folder, 'sites.txt');
  writeFileSync(file, `\uFEFF# our sites\r\n${sites.good} # shop\r\n\r\n${sites.good}\r\n`);
  const { code, stdout } = await run(['--file', file, '-f', '-', '--json', '--min', '3'], `${sites.soon}\n`);
  assert.equal(code, 0);
  assert.deepEqual(
    JSON.parse(stdout).map((one) => one.site),
    [sites.good, sites.soon],
  );
});

test('a wrong command gives exit code 2', async () => {
  for (const args of [
    [],
    ['--min', 'x', 'a.test'],
    ['--nope'],
    ['--file', 'missing.txt'],
    ['two words'],
    ['-t', '0', 'a'],
  ]) {
    const { code, stdout, stderr } = await run(args, '');
    assert.deepEqual([code, stdout], [2, ''], args.join(' '));
    assert.match(stderr, /ssldays --help/);
    assert.doesNotMatch(stderr, /\n {4}at /);
  }
  assert.match((await run(['--help'])).stdout, /Usage: ssldays/);
  assert.match((await run(['-v'])).stdout, /^\d+\.\d+\.\d+/);
});
