import { errorMessage, get, qs } from '#lib/api.js';
import { LatestRequest } from '#lib/latest.js';
import type { Entry } from '#lib/types.js';

export function createSearch(
  folder: () => string,
  clearSelection: () => void,
  setError: (msg: string) => void
) {
  let query = $state('');
  let results = $state<Entry[] | null>(null);
  let truncated = $state(false);
  let searching = $state(false);
  let searchingFor = '';
  const searchReq = new LatestRequest();
  async function runSearch(e?: Event) {
    e?.preventDefault();
    const q = query.trim();
    if (q.length < 2) {
      searchReq.abort();
      searching = false;
      results = null;
      return;
    }
    // Submitted again for the same query: the running search will answer.
    if (e && searching && q === searchingFor) return;
    const signal = searchReq.next();
    searching = true;
    searchingFor = q;
    setError('');
    try {
      const r = await get<{ results: Entry[]; truncated: boolean }>(
        '/api/search' + qs({ q, path: folder() }),
        { signal }
      );
      if (signal.aborted) return;
      results = r.results;
      truncated = r.truncated;
      clearSelection();
    } catch (x) {
      if (signal.aborted) return;
      setError(errorMessage(x));
    }
    searching = false;
  }

  function clearSearch() {
    searchReq.abort();
    searching = false;
    query = '';
    results = null;
    clearSelection();
  }
  return {
    runSearch,
    clearSearch,
    get query() {
      return query;
    },
    set query(q: string) {
      query = q;
    },
    get results() {
      return results;
    },
    get searching() {
      return searching;
    },
    get truncated() {
      return truncated;
    },
  };
}
