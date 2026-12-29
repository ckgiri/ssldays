import { isIP } from 'node:net';
import { checkServerIdentity, connect, type ConnectionOptions } from 'node:tls';

/**
 * - `ok`: the certificate is valid and has enough days left
 * - `soon`: it is valid, but has fewer days left than `min`
 * - `expired`: it has ended
 * - `invalid`: browsers refuse it for another reason, see `problem`
 * - `unreachable`: no certificate could be read, see `problem`
 */
export type Status = 'ok' | 'soon' | 'expired' | 'invalid' | 'unreachable';

export interface Result {
  /** The site as you wrote it. */
  site: string;
  status: Status;
  /** Full days until the certificate ends. Negative after the end, and null when no certificate was read. */
  days: number | null;
  /** Start of the certificate, such as `2026-12-01T00:00:00.000Z`. */
  from: string | null;
  /** End of the certificate. */
  to: string | null;
  /** Company that made the certificate. */
  issuer: string | null;
  /** What is wrong, in one sentence. Null when the status is `ok`. */
  problem: string | null;
}

export interface CheckOptions {
  /** A certificate with fewer days left gets the status `soon`. Default: 14 */
  min?: number;
  /** Milliseconds to wait for one connection. Default: 10000 */
  timeout?: number;
  /** Certificates to trust in place of the list in Node, in PEM format. */
  ca?: ConnectionOptions['ca'];
}

const DAY = 86_400_000;

const problems: Record<string, string> = {
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: 'The server does not send the full certificate chain, or the issuer is not public',
  UNABLE_TO_GET_ISSUER_CERT: 'The server does not send the full certificate chain, or the issuer is not public',
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY: 'The issuer of the certificate is not public',
  SELF_SIGNED_CERT_IN_CHAIN: 'The issuer of the certificate is not public',
  DEPTH_ZERO_SELF_SIGNED_CERT: 'The certificate is self-signed',
  CERT_NOT_YET_VALID: 'The certificate is not valid yet',
  CERT_HAS_EXPIRED: 'Another certificate in the chain has expired',
  ENOTFOUND: 'The address was not found',
  EAI_AGAIN: 'The address could not be looked up',
  ECONNREFUSED: 'The server refused the connection',
  ECONNRESET: 'The server closed the connection',
  EHOSTUNREACH: 'The server could not be reached',
  ENETUNREACH: 'The network could not be reached',
  ERR_SSL_UNSUPPORTED_PROTOCOL: 'The server only speaks an old TLS version',
  ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION: 'The server only speaks an old TLS version',
  ERR_SSL_WRONG_VERSION_NUMBER: 'The server does not speak TLS on this port',
  ERR_SSL_PACKET_LENGTH_TOO_LONG: 'The server does not speak TLS on this port',
};

/** Servers choose some texts, so control characters must not reach the terminal. */
const clean = (text: string) => text.replace(/[\p{Cc}\p{Cf}]/gu, '?');

function explain(error: unknown): string {
  const { code, message, errors } = error as NodeJS.ErrnoException & { errors?: unknown[] };
  if (code && problems[code]) return problems[code];
  // Several addresses were tried, and each has its own error.
  if (errors?.length) return explain(errors[0]);
  return clean(`The connection failed: ${code ?? message}`);
}

/** Reads `example.com`, `example.com:8443`, `[::1]:443` and `https://example.com/page`. */
export function parseSite(site: string): { host: string; port: number } {
  const text = site.trim();
  const address = /^[a-z][a-z\d+.-]*:\/\//i.test(text) ? text.replace(/^[^:]+/, 'https') : `https://${text}`;
  let url: URL;
  try {
    url = new URL(isIP(text) === 6 ? `https://[${text}]` : address);
  } catch {
    throw new TypeError(`"${clean(site)}" is not the address of a site`);
  }
  return { host: url.hostname.replace(/^\[|\]$/g, ''), port: Number(url.port || 443) };
}

type Found = Omit<Result, 'site' | 'status' | 'problem'> & { error: string | null };

function readCertificate(site: string, timeout: number, ca: CheckOptions['ca']): Promise<Found> {
  const { host, port } = parseSite(site);
  return new Promise((resolve, reject) => {
    const options: ConnectionOptions = { host, port, rejectUnauthorized: false };
    if (!isIP(host)) options.servername = host;
    if (ca) options.ca = ca;
    // Broken certificates must be read too, so the check of the certificate happens below. No data is sent.
    const socket = connect(options);
    const timer = setTimeout(() => {
      socket.destroy(Object.assign(new Error('timeout'), { code: 'ETIMEDOUT' }));
    }, timeout);
    socket.once('close', () => {
      clearTimeout(timer);
      reject(new Error('the server closed the connection'));
    });
    socket.on('error', reject);
    socket.once('secureConnect', () => {
      const certificate = socket.getPeerCertificate();
      if (!certificate.valid_to) {
        socket.destroy(new Error('the server sent no certificate'));
        return;
      }
      const end = Date.parse(certificate.valid_to);
      const wrongName = checkServerIdentity(host, certificate);
      const names = (certificate.subjectaltname ?? '')
        .split(', ')
        .map((name) => name.replace(/^[^:]+:/, ''))
        .filter(Boolean);
      const more = names.length > 3 ? ` and ${names.length - 3} more` : '';
      let error: string | null = null;
      const code = socket.authorizationError as unknown as string | Error | null;
      if (wrongName) {
        error = `The certificate is for ${clean(names.slice(0, 3).join(', ')) || 'another site'}${more}`;
      } else if (code) {
        const name = typeof code === 'string' ? code : ((code as NodeJS.ErrnoException).code ?? code.message);
        error = problems[name] ?? clean(`The certificate is not trusted: ${name}`);
      }
      const { O, CN } = certificate.issuer as { O?: string | string[]; CN?: string | string[] };
      resolve({
        days: Math.trunc((end - Date.now()) / DAY) || 0,
        from: new Date(certificate.valid_from).toISOString(),
        to: new Date(end).toISOString(),
        issuer: [O ?? CN ?? []].flat().map(clean).join(', ') || null,
        error,
      });
      socket.destroy();
    });
  });
}

const count = (days: number) => `${days} ${days === 1 ? 'day' : 'days'}`;

/** Checks the certificate of one site. A site that cannot be reached gives a result too, and no error. */
export async function checkSite(site: string, options: CheckOptions = {}): Promise<Result> {
  const { min = 14, timeout = 10_000, ca } = options;
  parseSite(site);
  let found: Found;
  try {
    // One more try, so a short network problem does not look like a broken site.
    found = await readCertificate(site, timeout, ca).catch(() => readCertificate(site, timeout, ca));
  } catch (error) {
    const slow = (error as NodeJS.ErrnoException).code === 'ETIMEDOUT';
    const problem = slow ? 'The server did not answer in time' : explain(error);
    return { site, status: 'unreachable', days: null, from: null, to: null, issuer: null, problem };
  }
  const { error, ...dates } = found;
  const days = dates.days as number;
  let status: Status = 'ok';
  let problem: string | null = null;
  if (Date.parse(dates.to as string) <= Date.now()) {
    status = 'expired';
    problem = days === 0 ? 'The certificate ended less than a day ago' : `The certificate ended ${count(-days)} ago`;
  } else if (error) {
    status = 'invalid';
    problem = error;
  } else if (days < min) {
    status = 'soon';
    problem = `Renew it soon, fewer than ${count(min)} are left`;
  }
  return { site, status, ...dates, problem };
}

/** Checks many sites, 10 at a time. The results have the same order as the sites. */
export async function checkSites(sites: Iterable<string>, options: CheckOptions = {}): Promise<Result[]> {
  const list = [...sites];
  for (const site of list) parseSite(site);
  const results: Result[] = [];
  let next = 0;
  const work = async () => {
    while (next < list.length) {
      const index = next++;
      results[index] = await checkSite(list[index] as string, options);
    }
  };
  await Promise.all(Array.from({ length: Math.min(10, list.length) }, work));
  return results;
}
