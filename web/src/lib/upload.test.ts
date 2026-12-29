import { beforeEach, describe, expect, it, vi } from 'vitest';
import { Uploader } from './upload.svelte.js';

interface FakeOptions {
  fingerprint: (file: File, options: unknown) => Promise<string>;
  onSuccess: () => void;
  onError: (err: Error) => void;
  [k: string]: unknown;
}

// A stand-in for tus.Upload that records what the Uploader does with it.
const mocks = vi.hoisted(() => {
  class FakeUpload {
    started = false;
    aborted = false;
    options: FakeOptions;
    constructor(_file: File, options: FakeOptions) {
      this.options = options;
      mocks.instances.push(this);
    }
    findPreviousUploads() {
      return mocks.previous ?? Promise.resolve([]);
    }
    resumeFromPreviousUpload() {}
    start() {
      this.started = true;
    }
    abort() {
      this.aborted = true;
      return Promise.resolve();
    }
  }
  return {
    FakeUpload,
    instances: [] as InstanceType<typeof FakeUpload>[],
    previous: null as Promise<unknown[]> | null,
  };
});

vi.mock('tus-js-client', () => ({ Upload: mocks.FakeUpload }));

const flush = () => new Promise((r) => setTimeout(r, 0));

function file(name: string, size = 10) {
  return new File(['x'.repeat(size)], name, { lastModified: 1000 });
}

function picked(n: number) {
  return Array.from({ length: n }, (_, i) => ({ file: file(`f${i}.txt`), relativePath: '' }));
}

beforeEach(() => {
  mocks.instances.length = 0;
  mocks.previous = null;
});

describe('Uploader', () => {
  it('never starts an upload cancelled while looking for a previous one', async () => {
    let resolve!: (v: unknown[]) => void;
    mocks.previous = new Promise((r) => (resolve = r));
    const up = new Uploader('/api/uploads/');
    up.add(picked(1), '');
    expect(mocks.instances).toHaveLength(1);

    up.cancel(up.items[0].id);
    resolve([]);
    await flush();

    expect(mocks.instances[0].started).toBe(false);
    expect(up.items[0].status).toBe('cancelled');
    expect(up.running).toBe(0);
  });

  it('never creates an upload for a cancelled queued item', async () => {
    const up = new Uploader('/api/uploads/');
    up.add(picked(4), '');
    await flush();
    expect(mocks.instances).toHaveLength(3);

    up.cancel(up.items[3].id);
    mocks.instances[0].options.onSuccess();
    await flush();

    expect(mocks.instances).toHaveLength(3);
    expect(up.items[3].status).toBe('cancelled');
    expect(up.running).toBe(2);
  });

  it('keeps concurrency within 0..3 across cancel/success/error races', async () => {
    const up = new Uploader('/api/uploads/');
    const seen: number[] = [];
    const check = () => seen.push(up.running);
    up.add(picked(6), 'dir');
    await flush();
    check();
    expect(up.running).toBe(3);

    // Cancel a running upload, then its late callbacks arrive.
    up.cancel(up.items[0].id);
    check();
    mocks.instances[0].options.onSuccess();
    mocks.instances[0].options.onError(new Error('aborted'));
    check();
    expect(mocks.instances[0].aborted).toBe(true);
    expect(up.items[0].status).toBe('cancelled');
    expect(up.running).toBe(3);

    // Success followed by a cancel of the same item.
    mocks.instances[1].options.onSuccess();
    up.cancel(up.items[1].id);
    check();
    expect(up.items[1].status).toBe('done');

    // Error followed by a duplicate success callback.
    mocks.instances[2].options.onError(new Error('boom'));
    mocks.instances[2].options.onSuccess();
    check();
    expect(up.items[2].status).toBe('error');

    await flush();
    for (const inst of mocks.instances.slice(3)) inst.options.onSuccess();
    check();
    up.cancelAll();
    check();

    expect(mocks.instances).toHaveLength(6);
    expect(up.running).toBe(0);
    expect(Math.max(...seen)).toBeLessThanOrEqual(3);
    expect(Math.min(...seen)).toBeGreaterThanOrEqual(0);
    expect(up.busy).toBe(false);
  });

  it('notifies completion listeners until they unsubscribe', async () => {
    const up = new Uploader('/api/uploads/');
    const done: string[] = [];
    const off = up.onFileDone((item) => done.push(`${item.dir}/${item.relativePath}`));
    up.add(picked(2), 'a/b');
    await flush();
    mocks.instances[0].options.onSuccess();
    off();
    mocks.instances[1].options.onSuccess();
    expect(done).toEqual(['a/b/f0.txt']);
  });

  it('fingerprints by destination, relative path and share token', async () => {
    async function fingerprint(headers: Record<string, string>, dir: string, rel: string) {
      const up = new Uploader('/_upload/', headers);
      const f = file('same.txt');
      up.add([{ file: f, relativePath: rel }], dir);
      const inst = mocks.instances[mocks.instances.length - 1];
      return inst.options.fingerprint(f, inst.options);
    }
    const base = await fingerprint({}, 'a', 'x/same.txt');
    expect(await fingerprint({}, 'a', 'x/same.txt')).toBe(base);
    expect(await fingerprint({}, 'b', 'x/same.txt')).not.toBe(base);
    expect(await fingerprint({}, 'a', 'y/same.txt')).not.toBe(base);
    const shareA = await fingerprint({ 'X-Share-Token': 'aaa' }, 'a', 'x/same.txt');
    const shareB = await fingerprint({ 'X-Share-Token': 'bbb' }, 'a', 'x/same.txt');
    expect(shareA).not.toBe(base);
    expect(shareA).not.toBe(shareB);
    // It is kept in localStorage: the token itself is not in it.
    expect(shareA).not.toContain('aaa');
  });

  it('retries a failed upload, unless the server refused the file', async () => {
    const failed = (status?: number) =>
      Object.assign(new Error('failed'), {
        originalResponse: status
          ? { getStatus: () => status, getBody: () => 'ERR_FB_REJECTED: no such kind here' }
          : null,
      });
    const up = new Uploader('/api/uploads/');
    up.add(picked(2), '');
    await flush();
    const [a, b] = up.items;

    mocks.instances[0].options.onError(failed()); // the network
    expect(a.status).toBe('error');
    expect(up.canRetry(a.id)).toBe(true);
    mocks.instances[1].options.onError(failed(415)); // a refusal
    expect(b.error).toBe('no such kind here');
    expect(up.canRetry(b.id)).toBe(false);

    up.retry(a.id);
    await flush();
    expect(a.status).toBe('uploading');
    expect(a.error).toBeUndefined();
    expect(mocks.instances).toHaveLength(3);
    mocks.instances[2].options.onSuccess();
    expect(a.status).toBe('done');
    expect(up.canRetry(a.id)).toBe(false);
  });

  it('never sends again by itself what the server refused', async () => {
    // What tus-js-client gives its callbacks: the response, if there was one.
    const failed = (status?: number, body = '') =>
      Object.assign(new Error('failed'), {
        originalResponse: status ? { getStatus: () => status, getBody: () => body } : null,
      });
    const up = new Uploader('/api/uploads/');
    const outcome = async (err: Error) => {
      up.add(picked(1), '');
      await flush();
      const inst = mocks.instances[mocks.instances.length - 1];
      const again = (inst.options.onShouldRetry as (e: Error) => boolean)(err);
      inst.options.onError(err);
      return { again, offered: up.canRetry(up.items[up.items.length - 1].id) };
    };
    // Refused when its last byte arrived (it could not be stored): the server
    // has removed the upload, so "again" would be the whole file, and again
    // the same answer.
    const refused = 'ERR_FB_REJECTED: cannot store the file under this name\n';
    expect(await outcome(failed(409, refused))).toEqual({ again: false, offered: false });
    expect(await outcome(failed(403, 'ERR_FB_REJECTED: forbidden\n'))).toEqual({
      again: false,
      offered: false,
    });
    // The server could not tell (its database was away): not sent again
    // unasked, but the user may ask.
    expect(await outcome(failed(500, 'ERR_FB_REJECTED: internal error\n'))).toEqual({
      again: false,
      offered: true,
    });
    // The protocol's own conflicts, a proxy's errors and the network pass.
    const offset = 'ERR_MISMATCHED_OFFSET: mismatched offset\n';
    expect(await outcome(failed(409, offset))).toEqual({ again: true, offered: true });
    expect(await outcome(failed(423, 'ERR_UPLOAD_LOCKED: locked\n'))).toEqual({
      again: true,
      offered: true,
    });
    expect(await outcome(failed(502, '<html>bad gateway</html>'))).toEqual({
      again: true,
      offered: true,
    });
    expect(await outcome(failed())).toEqual({ again: true, offered: true });
    // Any other 4xx is a no.
    expect(await outcome(failed(413, 'ERR_MAX_SIZE_EXCEEDED: too large\n'))).toEqual({
      again: false,
      offered: false,
    });
  });
});

describe('Uploader with an upload bucket', () => {
  // What the server answers to the requests of r2upload.ts, by operation.
  let asked: string[];
  let answers: Record<string, { status: number; body: unknown }>;

  beforeEach(() => {
    asked = [];
    answers = {};
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        const op = url.replace(/^.*\//, '').replace(/\?.*$/, '');
        asked.push(op);
        const { status, body } = answers[op] ?? { status: 404, body: { error: 'not found' } };
        return { ok: status < 300, status, json: async () => body };
      })
    );
    return () => vi.unstubAllGlobals();
  });

  const settle = async () => {
    for (let i = 0; i < 5; i++) await flush();
  };

  it('sends a file larger than the bucket takes to the server itself', async () => {
    const up = new Uploader('/api/uploads/');
    up.r2 = { base: '/api/r2/', threshold: 5, max: 20 };
    up.add([{ file: file('small.bin', 4), relativePath: '' }], '');
    up.add([{ file: file('huge.bin', 21), relativePath: '' }], '');
    await settle();
    // Neither was offered to the bucket.
    expect(asked).toEqual([]);
    expect(mocks.instances).toHaveLength(2);
    expect(up.items.map((i) => i.status)).toEqual(['uploading', 'uploading']);
    // One that fits is.
    answers.begin = { status: 400, body: { error: 'invalid file name' } };
    up.add([{ file: file('fits.bin', 20), relativePath: '' }], '');
    await settle();
    expect(asked).toEqual(['begin']);
    expect(mocks.instances).toHaveLength(2);
    // (A refusal of the file itself is one, on either way in.)
    expect(up.items[2].status).toBe('error');
    expect(up.items[2].error).toBe('invalid file name');
    expect(up.canRetry(up.items[2].id)).toBe(false);
  });

  it('falls back to the server itself when the bucket turns a file away', async () => {
    const up = new Uploader('/_upload/', { 'X-Share-Token': 't' });
    // The page was not told the most the bucket takes (an older server).
    up.r2 = { base: '/_r2/', threshold: 5 };
    answers.begin = {
      status: 413,
      body: {
        error: 'this file is larger than the upload buffer takes',
        code: 'r2_too_large',
        max_bytes: 20,
      },
    };
    up.add([{ file: file('huge.bin', 30), relativePath: '' }], '');
    await settle();
    expect(asked).toEqual(['begin']);
    expect(mocks.instances).toHaveLength(1);
    expect(mocks.instances[0].started).toBe(true);
    expect(up.items[0].status).toBe('uploading');
    expect(up.running).toBe(1);
    mocks.instances[0].options.onSuccess();
    expect(up.items[0].status).toBe('done');
    expect(up.running).toBe(0);
    // It has learnt the size, and does not ask for the next such file.
    expect(up.r2).toEqual({ base: '/_r2/', threshold: 5, max: 20 });
    up.add([{ file: file('huge2.bin', 30), relativePath: '' }], '');
    await settle();
    expect(asked).toEqual(['begin']);
    expect(mocks.instances).toHaveLength(2);

    // No room in the bucket now: the same, for this file only.
    answers.begin = {
      status: 503,
      body: { error: 'too many large uploads are in progress, try again later', code: 'r2_busy' },
    };
    up.add([{ file: file('now.bin', 10), relativePath: '' }], '');
    await settle();
    expect(asked).toEqual(['begin', 'begin']);
    expect(mocks.instances).toHaveLength(3);
    expect(up.items[2].status).toBe('uploading');
    expect(up.r2).toEqual({ base: '/_r2/', threshold: 5, max: 20 });
    // Cancelled like any upload to the server.
    up.cancel(up.items[2].id);
    expect(mocks.instances[2].aborted).toBe(true);
    expect(up.running).toBe(1);
  });

  it('goes on to the server itself with a file that it began to send there', async () => {
    const stored = new Map<string, string>();
    vi.stubGlobal('localStorage', {
      get length() {
        return stored.size;
      },
      key: (i: number) => [...stored.keys()][i] ?? null,
      getItem: (k: string) => stored.get(k) ?? null,
      setItem: (k: string, v: string) => void stored.set(k, v),
      removeItem: (k: string) => void stored.delete(k),
    });
    const up = new Uploader('/api/uploads/');
    up.r2 = { base: '/api/r2/', threshold: 5 };
    answers.begin = { status: 503, body: { error: 'busy', code: 'r2_busy' } };
    const f = file('big.bin', 10);
    up.add([{ file: f, relativePath: '' }], 'docs');
    await settle();
    expect(asked).toEqual(['begin']);
    expect(mocks.instances).toHaveLength(1);
    // tus-js-client remembers the upload once the server has made it; then it failed.
    const print = await mocks.instances[0].options.fingerprint(f, {});
    stored.set(`tus::${print}::1`, '{}');
    mocks.instances[0].options.onError(new Error('network'));
    expect(up.canRetry(up.items[0].id)).toBe(true);
    // Tried again, it is not begun anew in the bucket, which has room by now:
    // the server holds what it has of it.
    answers.begin = { status: 200, body: { id: 'x', part_size: 5, parts: 2 } };
    up.retry(up.items[0].id);
    await settle();
    expect(asked).toEqual(['begin']);
    expect(mocks.instances).toHaveLength(2);
    expect(mocks.instances[1].started).toBe(true);
  });
});
