import { json, ready, passwordOk, loggedIn, loginCookie, logoutCookie, sameSite, claimed, inviteOk, claim } from '../lib/auth.js';

/* Slows down guessing. Counts are per running copy of this function. */
const tries = new Map();
const WINDOW = 15 * 60 * 1000;
const name = () => (process.env.PASSPORT_NAME || '').trim().slice(0, 40);
const failed = (e) => {
  console.error('login', e);
  return json({ error: 'storage' }, 502);
};

export async function GET(request) {
  if (!ready()) return json({ ready: false, claimed: false, loggedIn: false, name: name() });
  try {
    return json({ ready: true, claimed: await claimed(), loggedIn: await loggedIn(request), name: name() });
  } catch (e) { return failed(e); }
}

export async function POST(request) {
  if (!ready()) return json({ error: 'setup' }, 503);
  if (!sameSite(request)) return json({ error: 'origin' }, 403);
  const ip = (request.headers.get('x-forwarded-for') || '').split(',')[0].trim() || 'unknown';
  const now = Date.now();
  if (tries.size > 5000) tries.clear();
  const t = tries.get(ip);
  if (t && t.n >= 8 && now - t.at < WINDOW) return json({ error: 'wait' }, 429);
  const wrong = async (error) => {
    tries.set(ip, { n: t && now - t.at < WINDOW ? t.n + 1 : 1, at: now });
    await new Promise((r) => setTimeout(r, 900));
    return json({ error }, 401);
  };
  const b = (await request.json().catch(() => null)) || {};
  try {
    if (b.newPassword !== undefined) {
      if (await claimed()) return json({ error: 'claimed' }, 409);
      if (!inviteOk(b.invite)) return await wrong('invite');
      if (typeof b.newPassword !== 'string' || b.newPassword.length < 8 || b.newPassword.length > 200) return json({ error: 'short' }, 400);
      try { await claim(b.newPassword); } catch (e) {
        if (/already exists/i.test(e?.message || '')) return json({ error: 'claimed' }, 409);
        throw e;
      }
    } else if (!(await passwordOk(b.password))) return await wrong('password');
    tries.delete(ip);
    return json({ ok: true }, 200, { 'Set-Cookie': await loginCookie() });
  } catch (e) { return failed(e); }
}

export function DELETE(request) {
  if (!sameSite(request)) return json({ error: 'origin' }, 403);
  return json({ ok: true }, 200, { 'Set-Cookie': logoutCookie });
}
