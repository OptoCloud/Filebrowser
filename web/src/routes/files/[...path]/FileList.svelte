<script lang="ts">
  import type { ResolvedPathname } from '$app/types';
  import type { Entry } from '#lib/types.js';
  import type { SortKey } from '#lib/sort.js';
  import { formatDate, formatSize, parentPath, kindOf } from '#lib/format.js';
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
  const types = {
    dir: 'Folder',
    image: 'Image',
    video: 'Video',
    audio: 'Audio',
    pdf: 'PDF',
    archive: 'Archive',
    text: 'Text',
    model: '3D model',
    file: 'File',
  };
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
            indeterminate={selected.size > 0 && selected.size < entries.length}
            onchange={toggleAll}
            aria-label="Select all"
          />
        </th>
        <th aria-sort={ariaSort('name')}>
          <button class="ghost small sort" onclick={() => setSort('name')}>
            Name {sortKey === 'name' ? (sortAsc ? '▲' : '▼') : ''}
          </button>
        </th>
        <th class="kind">Type</th>
        <th class="num hide-mobile" aria-sort={ariaSort('size')}>
          <button class="ghost small sort" onclick={() => setSort('size')}>
            Size {sortKey === 'size' ? (sortAsc ? '▲' : '▼') : ''}
          </button>
        </th>
        <th class="date hide-mobile" aria-sort={ariaSort('mtime')}>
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
            <th colspan="2">
              {e.is_dir ? 'Folders' : 'Files'} · {e.is_dir
                ? folderCount
                : entries.length - folderCount}
            </th>
            <td class="kind"></td>
            <td class="hide-mobile"></td>
            <td class="hide-mobile"></td>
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
              title={e.name}
              href={entryHref(e)}
              data-entry
              data-sveltekit-reset={e.is_dir ? undefined : 'false'}
              onclick={(ev) => onEntryClick(e, ev)}
            >
              <EntryIcon entry={e} size={18} />
              <span class="label">
                <span>{e.name}</span>
                {#if results !== null}<span class="muted small path">
                    {parentPath(e.path) || 'Home'}
                  </span>{/if}
              </span>
            </a>
          </td>
          <td class="muted kind">{types[kindOf(e)]}</td>
          <td class="num muted hide-mobile">
            {e.is_dir
              ? folderSizes && results === null && folderSizes[e.name] !== undefined
                ? formatSize(folderSizes[e.name])
                : ''
              : formatSize(e.size)}
          </td>
          <td class="date muted hide-mobile">{formatDate(e.mtime)}</td>
        </tr>
      {/each}
    </tbody>
  </table>
</div>

<style>
  .table-wrap {
    container-type: inline-size;
    overflow: visible;
  }
  table.files {
    table-layout: fixed;
    border: 0;
    border-collapse: separate;
    border-spacing: 0;
    border-radius: 0;
    overflow: visible;
    background: var(--bg);
    font-size: 0.875rem;
  }
  .files thead {
    position: sticky;
    top: 0;
    z-index: 2;
  }
  .files thead th {
    background: var(--surface);
    border-right: 1px solid var(--border);
    text-align: left;
  }
  .files th,
  .files td {
    padding: 0.15rem 0.8rem;
    height: 34px;
    border-bottom: 1px solid #ffffff09;
  }
  .files thead th {
    height: 36px;
    border-bottom: 1px solid var(--border);
  }
  .files .group th,
  .files .group td {
    background: #151724;
    color: var(--accent);
    height: 29px;
    font-size: 0.76rem;
    letter-spacing: 0.02em;
    padding-left: 1.05rem;
  }
  .files .cb {
    width: 43px;
    padding: 0;
    text-align: right;
  }
  .cb input {
    width: 14px;
    height: 14px;
    vertical-align: middle;
    cursor: pointer;
  }
  .kind {
    width: 13%;
  }
  .date {
    width: 190px;
  }
  .files .num {
    text-align: right;
    width: 108px;
  }
  .num,
  .date {
    white-space: nowrap;
    font-variant-numeric: tabular-nums;
  }
  td.muted {
    font-size: 0.815rem;
  }
  th.num .sort {
    margin-left: auto;
  }
  button.sort {
    padding: 0.2rem 0;
    color: var(--muted);
    font-weight: 550;
  }
  th:not([aria-sort='none'])[aria-sort] button {
    color: var(--text);
  }
  tr.sel td {
    background: var(--accent-soft);
  }
  .name {
    display: flex;
    align-items: center;
    gap: 0.65rem;
    color: var(--text);
    padding: 0.2rem 0;
    border-radius: 3px;
    text-decoration: none;
    scroll-margin-top: 44px;
  }
  .name:hover {
    color: var(--accent);
  }
  .label {
    display: grid;
    min-width: 0;
  }
  .label span {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .files tbody tr:not(.group) {
    content-visibility: auto;
    contain-intrinsic-size: auto 34px;
  }
  @container (max-width: 760px) {
    .kind {
      display: none;
    }
  }
  @container (max-width: 690px) {
    .date {
      width: 172px;
    }
    .files .num {
      width: 90px;
    }
    td.date,
    td.num {
      font-size: 0.76rem;
    }
  }
  @media (max-width: 850px) {
    .files thead {
      position: static;
    }
    .files td {
      height: 44px;
    }
    .cb input {
      width: 17px;
      height: 17px;
    }
  }
</style>
