<script lang="ts">
  import type { ResolvedPathname } from '$app/types';
  import type { Entry } from '#lib/types.js';
  import type { SortKey } from '#lib/sort.js';
  import { formatDate, formatSize, parentPath } from '#lib/format.js';
  import EntryIcon from '#lib/components/EntryIcon.svelte';

  let {
    entries,
    selected,
    sortKey,
    sortAsc,
    setSort,
    entryHref,
    onEntryClick,
    toggle,
    results,
    folderSizes,
    toggleAll,
  }: {
    entries: Entry[];
    selected: ReadonlySet<string>;
    sortKey: SortKey;
    sortAsc: boolean;
    setSort: (key: SortKey) => void;
    entryHref: (e: Entry) => ResolvedPathname;
    onEntryClick: (e: Entry, ev: MouseEvent) => void;
    toggle: (e: Entry, i: number, ev: MouseEvent) => void;
    results: Entry[] | null;
    folderSizes: Record<string, number> | null;
    toggleAll: () => void;
  } = $props();
  const ariaSort = (k: SortKey) =>
    sortKey !== k ? undefined : sortAsc ? ('ascending' as const) : ('descending' as const);
  const folderCount = $derived(entries.filter((e) => e.is_dir).length);
</script>

<div class="table-wrap">
  <table class="data files">
    <thead>
      <tr>
        <th class="cb">
          <input
            type="checkbox"
            checked={selected.size > 0 && selected.size === entries.length}
            onchange={toggleAll}
            aria-label="Select all"
          />
        </th>
        <th aria-sort={ariaSort('name')}>
          <button class="ghost small sort" onclick={() => setSort('name')}>
            Name {sortKey === 'name' ? (sortAsc ? '▲' : '▼') : ''}
          </button>
        </th>
        <th class="num hide-mobile" aria-sort={ariaSort('size')}>
          <button class="ghost small sort" onclick={() => setSort('size')}>
            Size {sortKey === 'size' ? (sortAsc ? '▲' : '▼') : ''}
          </button>
        </th>
        <th class="hide-mobile" aria-sort={ariaSort('mtime')}>
          <button class="ghost small sort" onclick={() => setSort('mtime')}>
            Modified {sortKey === 'mtime' ? (sortAsc ? '▲' : '▼') : ''}
          </button>
        </th>
      </tr>
    </thead>
    <tbody>
      {#each entries as e, i (e.path)}
        {#if i === 0 || i === folderCount}
          <tr class="group">
            <th colspan="4">
              {e.is_dir ? 'Folders' : 'Files'} · {e.is_dir
                ? folderCount
                : entries.length - folderCount}
            </th>
          </tr>
        {/if}
        <tr class:sel={selected.has(e.path)}>
          <td class="cb">
            <input
              type="checkbox"
              checked={selected.has(e.path)}
              onclick={(ev) => toggle(e, i, ev)}
              aria-label={'Select ' + e.name}
            />
          </td>
          <td>
            <a
              class="name"
              href={entryHref(e)}
              data-entry
              data-sveltekit-reset={e.is_dir ? undefined : 'false'}
              onclick={(ev) => onEntryClick(e, ev)}
            >
              <EntryIcon entry={e} />
              <span class="label">
                {e.name}
                {#if results !== null}<span class="muted small path">
                    {parentPath(e.path) || 'Home'}
                  </span>{/if}
              </span>
            </a>
          </td>
          <td class="num muted hide-mobile">
            {e.is_dir
              ? folderSizes && results === null && folderSizes[e.name] !== undefined
                ? formatSize(folderSizes[e.name])
                : ''
              : formatSize(e.size)}
          </td>
          <td class="muted hide-mobile">{formatDate(e.mtime)}</td>
        </tr>
      {/each}
    </tbody>
  </table>
</div>

<style>
  .files .group th {
    background: var(--bg);
    padding: 0.6rem 0.9rem;
    font-size: 0.8rem;
    color: var(--accent);
  }
  .files td,
  .files th {
    padding-top: 0.25rem;
    padding-bottom: 0.25rem;
  }
  .cb {
    width: 2.2rem;
  }
  .num {
    text-align: right;
    white-space: nowrap;
  }
  th.num .sort {
    margin-left: auto;
  }
  .sort {
    padding: 0.2rem 0.3rem;
    font-weight: 600;
    color: var(--muted);
  }
  tr.sel td {
    background: var(--accent-soft);
  }
  .name {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    padding: 0.35rem 0.2rem;
    border-radius: var(--radius);
    color: var(--text);
    text-decoration: none;
  }
  .name:hover {
    background: var(--surface-2);
  }
  .name .label {
    display: flex;
    flex-direction: column;
    word-break: break-word;
  }
  /* Rows far below the fold are not laid out until scrolled near. */
  .files tbody tr {
    content-visibility: auto;
    contain-intrinsic-size: auto 2.6rem;
  }
</style>
