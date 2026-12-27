import { get, put } from '@vercel/blob';

const FILE = 'journal.json';

export const read = async () => {
  const r = await get(FILE, { access: 'private', useCache: false });
  if (!r || r.statusCode !== 200) return { docs: {}, etag: null };
  const j = JSON.parse(await new Response(r.stream).text());
  return { docs: j.docs || {}, etag: r.blob.etag };
};

/* Read, change, write back. If the other device saved in between, start again from its version. */
export const change = async (fn) => {
  for (let i = 0; ; i++) {
    const { docs, etag } = await read();
    fn(docs);
    try {
      await put(FILE, JSON.stringify({ version: 1, docs }), {
        access: 'private',
        contentType: 'application/json',
        addRandomSuffix: false,
        ...(etag ? { allowOverwrite: true, ifMatch: etag } : { allowOverwrite: false }),
      });
      return docs;
    } catch (e) {
      const clash = e?.name === 'BlobPreconditionFailedError' || /precondition|already exists/i.test(e?.message || '');
      if (!clash || i >= 3) throw e;
      await new Promise((r) => setTimeout(r, 150 * (i + 1)));
    }
  }
};

const text = (v, n) => (typeof v === 'string' ? v.slice(0, n) : '');
export const idOk = (id) => typeof id === 'string' && /^[es]_[\w-]{1,60}$/.test(id);
export const photoOk = (id) => typeof id === 'string' && /^[0-9a-f]{32}$/.test(id);

export const clean = (d) => {
  if (!d || typeof d !== 'object' || !/^[\w-]{1,60}$/.test(d.cafe || '')) return null;
  const date = /^\d{4}-\d\d-\d\d$/.test(d.date || '') ? d.date : '';
  const at = Number.isFinite(d.at) ? d.at : Date.now();
  if (d.kind === 'stamp') return { kind: 'stamp', cafe: d.cafe, date, at };
  if (d.kind !== 'entry') return null;
  return {
    kind: 'entry', cafe: d.cafe, date, at,
    item: text(d.item, 120),
    note: text(d.note, 4000),
    rating: Math.min(5, Math.max(0, Math.round(Number(d.rating) || 0))),
    photos: (Array.isArray(d.photos) ? d.photos : []).filter(photoOk).slice(0, 12),
  };
};
