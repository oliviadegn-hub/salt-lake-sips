import { createHmac, createHash, timingSafeEqual } from 'node:crypto';

const YEAR = 60 * 60 * 24 * 365;
const secret = () => process.env.JOURNAL_PASSWORD || '';
const sign = (exp) => createHmac('sha256', secret()).update('salt-lake-sips.' + exp).digest('hex');
const same = (a, b) => {
  const h = (x) => createHash('sha256').update(String(x)).digest();
  return timingSafeEqual(h(a), h(b));
};

export const json = (body, status = 200, headers = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers },
  });

export const ready = () =>
  Boolean(secret() && (process.env.BLOB_STORE_ID || process.env.BLOB_READ_WRITE_TOKEN));

export const passwordOk = (given) => Boolean(secret()) && typeof given === 'string' && same(given, secret());

export const loggedIn = (request) => {
  if (!secret()) return false;
  const m = /(?:^|;\s*)sips=(\d{1,12})\.([0-9a-f]{64})(?:;|$)/.exec(request.headers.get('cookie') || '');
  return Boolean(m) && Number(m[1]) > Date.now() / 1000 && same(m[2], sign(m[1]));
};

export const loginCookie = () => {
  const exp = Math.floor(Date.now() / 1000) + YEAR;
  return `sips=${exp}.${sign(exp)}; Path=/; Max-Age=${YEAR}; HttpOnly; Secure; SameSite=Strict`;
};
export const logoutCookie = 'sips=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict';

/* Writes must come from this site's own pages. */
export const sameSite = (request) => {
  const o = request.headers.get('origin');
  if (!o) return false;
  try { return new URL(o).host === (request.headers.get('x-forwarded-host') || request.headers.get('host')); } catch { return false; }
};

/* Returns a refusal, or null when the request may go ahead. */
export const guard = (request, write) => {
  if (!ready()) return json({ error: 'setup' }, 503);
  if (!loggedIn(request)) return json({ error: 'login' }, 401);
  if (write && !sameSite(request)) return json({ error: 'origin' }, 403);
  return null;
};
