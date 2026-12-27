import { json, guard } from '../lib/auth.js';
import { read, change, clean, idOk } from '../lib/journal.js';

const failed = (e) => {
  console.error('journal', e);
  return json({ error: 'storage' }, 502);
};

export async function GET(request) {
  const no = await guard(request);
  if (no) return no;
  try { return json({ docs: (await read()).docs }); } catch (e) { return failed(e); }
}

export async function POST(request) {
  const no = await guard(request, true);
  if (no) return no;
  const { op, id, doc } = await request.json().catch(() => ({}));
  if (!idOk(id)) return json({ error: 'invalid' }, 400);
  const d = op === 'set' ? clean(doc) : null;
  if (op !== 'delete' && !d) return json({ error: 'invalid' }, 400);
  try {
    return json({ docs: await change((docs) => { if (d) docs[id] = d; else delete docs[id]; }) });
  } catch (e) { return failed(e); }
}
