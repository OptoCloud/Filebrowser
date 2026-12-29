import { beforeEach, describe, expect, it, vi } from 'vitest';
import { R2Error, notForBucket, uploadViaR2 } from './r2upload.js';

// The server's side of an upload, as a list of answers given in order to the
// requests made of it; what was asked is kept.
let asked: string[];
let answers: { op: string; status?: number; body: unknown }[];
let stored: Map<string, string>;

beforeEach(() => {
  asked = [];
  answers = [];
  stored = new Map();
  vi.stubGlobal('localStorage', {
    getItem: (k: string) => stored.get(k) ?? null,
    setItem: (k: string, v: string) => void stored.set(k, v),
    removeItem: (k: string) => void stored.delete(k),
  });
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string) => {
      const op = url.replace(/^.*\//, '').replace(/\?.*$/, '');
      asked.push(op);
      const next = answers.shift();
      if (!next || next.op !== op) throw new Error(`unexpected ${op}, want ${next?.op}`);
      const status = next.status ?? 200;
      return { ok: status < 300, status, json: async () => next.body };
    })
  );
  return () => vi.unstubAllGlobals();
});

function options(progress: string[] = []) {
  return {
    base: '/api/r2/',
    headers: {},
    file: new File(['0123456789'], 'video.bin'),
    dir: 'docs',
    relativePath: 'video.bin',
    resumeKey: 'fbr2|test',
    signal: new AbortController().signal,
    onProgress: () => {},
    onFinishing: () => void progress.push('finishing'),
    onSending: () => void progress.push('sending'),
  };
}

const status = (state: string, more: object = {}) => ({
  op: 'status',
  body: { state, part_size: 10, parts: 1, ...more },
});

describe('uploadViaR2', () => {
  it('keeps a pending upload when the resume lookup fails temporarily', async () => {
    stored.set('fbr2|test', 'up1');
    answers = [{ op: 'status', status: 503, body: { error: 'unavailable' } }];
    await expect(uploadViaR2(options())).rejects.toMatchObject({ status: 503 });
    expect(asked).toEqual(['status']);
    expect(stored.get('fbr2|test')).toBe('up1');
  });

  it('completes again an upload that the server put back to being sent', async () => {
    // Taken up again while the server did not know what became of its
    // completion; the bucket then turns out to have refused it.
    stored.set('fbr2|test', 'up1');
    answers = [
      status('completing'),
      status('uploading', { have: [1] }),
      { op: 'complete', body: { state: 'uploaded' } },
      status('done', { name: 'video (1).bin' }),
    ];
    const progress: string[] = [];
    await expect(uploadViaR2(options(progress))).resolves.toBe('video (1).bin');
    // The part the bucket has is not sent again.
    expect(asked).toEqual(['status', 'status', 'complete', 'status']);
    expect(progress).toEqual(['finishing', 'sending', 'finishing']);
    expect(stored.has('fbr2|test')).toBe(false);
  });

  it('does not wait for ever on an upload that is put back twice', async () => {
    stored.set('fbr2|test', 'up1');
    answers = [
      status('completing'),
      status('uploading', { have: [1] }),
      { op: 'complete', body: { state: 'uploaded' } },
      status('uploading', { have: [1] }),
    ];
    const err = await uploadViaR2(options()).catch((e) => e);
    expect(err).toBeInstanceOf(R2Error);
    // An error that may pass: the upload can be tried again, from where it is.
    expect(err.status).toBe(502);
    expect(asked).toEqual(['status', 'status', 'complete', 'status']);
    expect(stored.get('fbr2|test')).toBe('up1');
  });

  it('says so when the completion is refused again', async () => {
    stored.set('fbr2|test', 'up1');
    answers = [
      status('completing'),
      status('uploading', { have: [1] }),
      { op: 'complete', status: 502, body: { error: 'the upload could not be completed' } },
    ];
    const err = await uploadViaR2(options()).catch((e) => e);
    expect(err).toBeInstanceOf(R2Error);
    expect(err.status).toBe(502);
    expect(err.message).toBe('the upload could not be completed');
  });

  it('tells a file the bucket does not take from one the server refuses', async () => {
    answers = [
      {
        op: 'begin',
        status: 413,
        body: { error: 'too large for the buffer', code: 'r2_too_large', max_bytes: 5 },
      },
    ];
    const large = await uploadViaR2(options()).catch((e) => e);
    expect(notForBucket(large)).toBe(true);
    expect(large.max_bytes).toBe(5);
    answers = [{ op: 'begin', status: 503, body: { error: 'busy', code: 'r2_busy' } }];
    expect(notForBucket(await uploadViaR2(options()).catch((e) => e))).toBe(true);
    answers = [{ op: 'begin', status: 413, body: { error: 'quota exceeded' } }];
    expect(notForBucket(await uploadViaR2(options()).catch((e) => e))).toBe(false);
    // Nothing was begun, so nothing is remembered.
    expect(stored.size).toBe(0);
  });
});
