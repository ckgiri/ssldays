#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { checkSites, type Result, type Status } from './index.js';

const HELP = `Shows how many days the SSL certificate of a site has left.

Usage: ssldays <site...> [options]

  ssldays example.com
  ssldays example.com shop.example.com:8443 --min 30
  ssldays --file sites.txt

Options:
  -m, --min <days>       Fail when fewer days are left (default: 14)
  -f, --file <file>      Read sites from a file, one on each line. "-" reads the input
  -t, --timeout <secs>   Seconds to wait for one connection (default: 10)
      --json             Print the results as JSON
  -v, --version          Print the version
  -h, --help             Print this help

Exit code: 0 when all certificates are fine, 1 when one is not, 2 for a wrong command.
`;

class UsageError extends Error {}

function readNumber(name: string, text: string | undefined, normal: number, lowest: number): number {
  if (text === undefined) return normal;
  if (!/^\d{1,6}$/.test(text) || Number(text) < lowest) {
    throw new UsageError(`--${name} needs a whole number from ${lowest}, and got "${text}"`);
  }
  return Number(text);
}

function readList(file: string): string[] {
  let text: string;
  try {
    text = readFileSync(file === '-' ? 0 : file, 'utf8');
  } catch (error) {
    throw new UsageError(`Cannot read ${file}: ${(error as NodeJS.ErrnoException).code}`);
  }
  return text
    .replace(/^\uFEFF/, '')
    .split(/\r?\n/)
    .map((line) => line.replace(/(^|\s)#.*$/, '').trim())
    .filter(Boolean);
}

const colors: Record<Status, number> = { ok: 32, soon: 33, expired: 31, invalid: 31, unreachable: 31 };
const order: Record<Status, number> = { expired: 0, invalid: 1, unreachable: 2, soon: 3, ok: 4 };

/** Problems first, then the sites with the fewest days. */
function table(results: readonly Result[], color: boolean): string {
  const sorted = [...results].sort((a, b) => order[a.status] - order[b.status] || (a.days ?? 0) - (b.days ?? 0));
  const rows = [
    ['Days', 'Ends', 'Site', 'Problem'],
    ...sorted.map((one) => [String(one.days ?? '?'), one.to?.slice(0, 10) ?? '?', one.site, one.problem ?? '']),
  ];
  const widths = [0, 1, 2].map((column) => Math.max(...rows.map((row) => (row[column] as string).length)));
  return rows
    .map((row, index) => {
      const [days = '', ends = '', site = '', problem = ''] = row;
      const line = [
        days.padStart(widths[0] as number),
        ends.padEnd(widths[1] as number),
        site.padEnd(widths[2] as number),
        problem,
      ]
        .join('  ')
        .trimEnd();
      if (!color) return line;
      const status = sorted[index - 1]?.status;
      return `\u001B[${status ? colors[status] : 2}m${line}\u001B[0m`;
    })
    .join('\n');
}

async function run(): Promise<number> {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      min: { type: 'string', short: 'm' },
      file: { type: 'string', short: 'f', multiple: true },
      timeout: { type: 'string', short: 't' },
      json: { type: 'boolean' },
      version: { type: 'boolean', short: 'v' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (values.help) {
    process.stdout.write(HELP);
    return 0;
  }
  if (values.version) {
    const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
    console.log(version);
    return 0;
  }
  const min = readNumber('min', values.min, 14, 0);
  const timeout = readNumber('timeout', values.timeout, 10, 1) * 1000;
  const sites = [...positionals, ...(values.file ?? []).flatMap(readList)];
  if (sites.length === 0) throw new UsageError('No site was given. Example: ssldays example.com');

  const results = await checkSites(new Set(sites), { min, timeout });
  const color = !process.env.NO_COLOR && (process.stdout.isTTY || Boolean(process.env.FORCE_COLOR));
  console.log(values.json ? JSON.stringify(results, null, 2) : table(results, color));
  return results.every((one) => one.status === 'ok') ? 0 : 1;
}

try {
  process.exitCode = await run();
} catch (error) {
  const { code, message } = error as NodeJS.ErrnoException;
  const usage = error instanceof UsageError || error instanceof TypeError || code?.startsWith('ERR_PARSE_ARGS');
  if (!usage) throw error;
  console.error(`${message}\nRun "ssldays --help" for help.`);
  process.exitCode = 2;
}
