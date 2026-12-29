// Makes test certificates in memory, so the repository holds no private keys.
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';

const DAY = 86_400_000;
const der = (tag, ...parts) => {
  const body = Buffer.concat(parts);
  const size = body.length;
  const length = size < 128 ? [size] : size < 256 ? [0x81, size] : [0x82, size >> 8, size & 255];
  return Buffer.concat([Buffer.from([tag, ...length]), body]);
};
const list = (...parts) => der(0x30, ...parts);
const id = (hex) => der(0x06, Buffer.from(hex, 'hex'));
const time = (ms) => {
  const text = new Date(ms).toISOString().replace(/[-:T]|\.\d+/g, '');
  return der(0x18, Buffer.from(text));
};
const name = (text) => list(der(0x31, list(id('550403'), der(0x0c, Buffer.from(text)))));
const extension = (oid, value) => list(id(oid), der(0x04, value));
const ECDSA = list(id('2a8648ce3d040302'));

/** `days` counts from now and can be negative. Without an issuer the certificate signs itself. */
export function makeCertificate({ subject, issuer, days = 90, start = -100, ca = false, hosts = [] }) {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const now = Date.now();
  const extensions = [
    ca && extension('551d13', list(der(0x01, Buffer.from([255])))),
    hosts.length > 0 &&
      extension(
        '551d11',
        list(...hosts.map((one) => (Array.isArray(one) ? der(0x87, Buffer.from(one)) : der(0x82, Buffer.from(one))))),
      ),
  ].filter(Boolean);
  const body = list(
    der(0xa0, der(0x02, Buffer.from([2]))),
    der(0x02, Buffer.concat([Buffer.from([1]), randomBytes(8)])),
    ECDSA,
    name(issuer?.subject ?? subject),
    // A few minutes more, so a slow test does not lose a day.
    list(time(now + start * DAY), time(now + days * DAY + 600_000)),
    name(subject),
    publicKey.export({ type: 'spki', format: 'der' }),
    ...(extensions.length > 0 ? [der(0xa3, list(...extensions))] : []),
  );
  const signature = sign('sha256', body, issuer?.privateKey ?? privateKey);
  const whole = list(body, ECDSA, der(0x03, Buffer.from([0]), signature)).toString('base64');
  return {
    subject,
    privateKey,
    key: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    cert: `-----BEGIN CERTIFICATE-----\n${whole.match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`,
  };
}
