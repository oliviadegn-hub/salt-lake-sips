import { json, ready, passwordOk, loggedIn, loginCookie, logoutCookie, sameSite } from '../lib/auth.js';

/* Slows down password guessing. Counts are per running copy of this function. */
const tries = new Map();

export function GET(request) {
  return json({ ready: ready(), loggedIn: ready() && loggedIn(request) });
}

export async function POST(request) {
  if (!ready()) return json({ error: 'setup' }, 503);
  if (!sameSite(request)) return json({ error: 'origin' }, 403);
  const ip = (request.headers.get('x-forwarded-for') || '').split(',')[0].trim() || 'unknown';
  const now = Date.now();
  if (tries.size > 5000) tries.clear();
  const t = tries.get(ip);
  if (t && t.n >= 8 && now - t.at < 15 * 60 * 1000) return json({ error: 'wait' }, 429);
  const { password } = await request.json().catch(() => ({}));
  if (!passwordOk(password)) {
    tries.set(ip, { n: t && now - t.at < 15 * 60 * 1000 ? t.n + 1 : 1, at: now });
    await new Promise((r) => setTimeout(r, 900));
    return json({ error: 'password' }, 401);
  }
  tries.delete(ip);
  return json({ ok: true }, 200, { 'Set-Cookie': loginCookie() });
}

export function DELETE(request) {
  if (!sameSite(request)) return json({ error: 'origin' }, 403);
  return json({ ok: true }, 200, { 'Set-Cookie': logoutCookie });
}
