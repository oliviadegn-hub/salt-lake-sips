import { createHmac, createHash, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { get, put } from '@vercel/blob';

/*
 * Two ways to set up a copy of this site:
 *   JOURNAL_PASSWORD  the owner chose the password in Vercel.
 *   INVITE_CODE       the owner makes a password on their first visit, using this code once.
 *                     It is stored scrambled in auth.json. Deleting that file from the
 *                     storage lets the code be used again (for a forgotten password).
 * PASSPORT_NAME (optional) puts a name on the passport page.
 */
const YEAR = 60 * 60 * 24 * 365;
const FILE = 'auth.json';
const fixed = () => process.env.JOURNAL_PASSWORD || '';
const invite = () => process.env.INVITE_CODE || '';
const same = (a, b) => {
  const h = (x) => createHash('sha256').update(String(x)).digest();
  return timingSafeEqual(h(a), h(b));
};
const scramble = (password, salt) => scryptSync(password.normalize('NFC'), salt, 32).toString('hex');

let saved = null;
let savedAt = 0;
const own = async () => {
  if (saved && Date.now() - savedAt < 5 * 60 * 1000) return saved;
  const r = await get(FILE, { access: 'private', useCache: false });
  saved = r && r.statusCode === 200 ? JSON.parse(await new Response(r.stream).text()) : null;
  savedAt = Date.now();
  return saved;
};

/* The key that signs login cookies. Empty when nobody can be logged in yet. */
const secret = async () => fixed() || (await own())?.key || '';
const sign = (key, exp) => createHmac('sha256', key).update('salt-lake-sips.' + exp).digest('hex');

export const json = (body, status = 200, headers = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers },
  });

export const ready = () =>
  Boolean((fixed() || invite()) && (process.env.BLOB_STORE_ID || process.env.BLOB_READ_WRITE_TOKEN));

export const claimed = async () => Boolean(await secret());

export const passwordOk = async (given) => {
  if (typeof given !== 'string' || given.length > 200) return false;
  if (fixed()) return same(given, fixed());
  const a = await own();
  return Boolean(a) && same(scramble(given, a.salt), a.hash);
};

export const inviteOk = (given) => !fixed() && Boolean(invite()) && typeof given === 'string' && same(given.trim(), invite().trim());

/* Saves the first password. Storage refuses if one is already there. */
export const claim = async (password) => {
  const salt = randomBytes(16).toString('hex');
  const a = { salt, hash: scramble(password, salt), key: randomBytes(32).toString('hex') };
  await put(FILE, JSON.stringify(a), { access: 'private', contentType: 'application/json', addRandomSuffix: false, allowOverwrite: false });
  saved = a;
  savedAt = Date.now();
};

export const loggedIn = async (request) => {
  const m = /(?:^|;\s*)sips=(\d{1,12})\.([0-9a-f]{64})(?:;|$)/.exec(request.headers.get('cookie') || '');
  if (!m || Number(m[1]) <= Date.now() / 1000) return false;
  const key = await secret();
  return Boolean(key) && same(m[2], sign(key, m[1]));
};

export const loginCookie = async () => {
  const exp = Math.floor(Date.now() / 1000) + YEAR;
  return `sips=${exp}.${sign(await secret(), exp)}; Path=/; Max-Age=${YEAR}; HttpOnly; Secure; SameSite=Strict`;
};
export const logoutCookie = 'sips=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict';

/* Writes must come from this site's own pages. */
export const sameSite = (request) => {
  const o = request.headers.get('origin');
  if (!o) return false;
  try { return new URL(o).host === (request.headers.get('x-forwarded-host') || request.headers.get('host')); } catch { return false; }
};

/* Returns a refusal, or null when the request may go ahead. */
export const guard = async (request, write) => {
  if (!ready()) return json({ error: 'setup' }, 503);
  try {
    if (!(await loggedIn(request))) return json({ error: 'login' }, 401);
  } catch (e) {
    console.error('auth', e);
    return json({ error: 'storage' }, 502);
  }
  if (write && !sameSite(request)) return json({ error: 'origin' }, 403);
  return null;
};
