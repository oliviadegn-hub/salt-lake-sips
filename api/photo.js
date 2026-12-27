import { randomBytes } from 'node:crypto';
import { get, put, del } from '@vercel/blob';
import { json, guard } from '../lib/auth.js';
import { photoOk } from '../lib/journal.js';

const path = (id) => `photos/${id}.jpg`;
const idOf = (request) => new URL(request.url, 'http://x').searchParams.get('id');

export async function GET(request) {
  const no = await guard(request);
  if (no) return no;
  const id = idOf(request);
  if (!photoOk(id)) return json({ error: 'invalid' }, 400);
  try {
    const r = await get(path(id), { access: 'private' });
    if (!r || r.statusCode !== 200) return json({ error: 'missing' }, 404);
    return new Response(r.stream, {
      headers: {
        'Content-Type': 'image/jpeg',
        'X-Content-Type-Options': 'nosniff',
        'Cache-Control': 'private, max-age=31536000, immutable',
      },
    });
  } catch (e) { console.error('photo', e); return json({ error: 'storage' }, 502); }
}

export async function POST(request) {
  const no = await guard(request, true);
  if (no) return no;
  const b = Buffer.from(await request.arrayBuffer());
  if (b.length > 4 * 1024 * 1024) return json({ error: 'large' }, 413);
  if (b.length < 4 || b[0] !== 0xff || b[1] !== 0xd8 || b[2] !== 0xff) return json({ error: 'invalid' }, 400);
  const id = randomBytes(16).toString('hex');
  try {
    await put(path(id), b, { access: 'private', contentType: 'image/jpeg', addRandomSuffix: false });
    return json({ id });
  } catch (e) { console.error('photo', e); return json({ error: 'storage' }, 502); }
}

export async function DELETE(request) {
  const no = await guard(request, true);
  if (no) return no;
  const id = idOf(request);
  if (!photoOk(id)) return json({ error: 'invalid' }, 400);
  try { await del(path(id)); return json({ ok: true }); } catch (e) { console.error('photo', e); return json({ error: 'storage' }, 502); }
}
