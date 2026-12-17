<script lang="ts">
  import type { ResolvedPathname } from '$app/types';
  import type { Entry } from '#lib/types.js';
  import type { SortKey } from '#lib/sort.js';
  import { qs } from '#lib/api.js';
  import EntryThumb from '#lib/components/EntryThumb.svelte';

  let {
    entries,
    selected,
    sortKey,
    sortAsc,
    setSort,
    entryHref,
    onEntryClick,
    toggle,
  }: {
    entries: Entry[];
    selected: ReadonlySet<string>;
    sortKey: SortKey;
    sortAsc: boolean;
    setSort: (key: SortKey) => void;
    entryHref: (e: Entry) => ResolvedPathname;
    onEntryClick: (e: Entry, ev: MouseEvent) => void;
    toggle: (e: Entry, i: number, ev: MouseEvent) => void;
  } = $props();
</script>

<div class="sortbar row small">
  <span class="muted">Sort:</span>
  <button class="small ghost" class:on={sortKey === 'name'} onclick={() => setSort('name')}>
    Name
  </button>
  <button class="small ghost" class:on={sortKey === 'size'} onclick={() => setSort('size')}>
    Size
  </button>
  <button class="small ghost" class:on={sortKey === 'mtime'} onclick={() => setSort('mtime')}>
    Date
  </button>
  <span>{sortAsc ? 'â–²' : 'â–¼'}</span>
</div>
<div class="grid">
  {#each entries as e, i (e.path)}
    <div class="tile" class:sel={selected.has(e.path)}>
      <input
        class="tcb"
        type="checkbox"
        checked={selected.has(e.path)}
        onclick={(ev) => toggle(e, i, ev)}
        aria-label={'Select ' + e.name}
      />
      <a
        class="tbtn"
        href={entryHref(e)}
        title={e.name}
        data-entry
        data-sveltekit-reset={e.is_dir ? undefined : 'false'}
        onclick={(ev) => onEntryClick(e, ev)}
      >
        <EntryThumb entry={e} src={'/api/thumb' + qs({ path: e.path, v: e.mtime })} />
        <div class="tname">{e.name}</div>
      </a>
    </div>
  {/each}
</div>

<style>
  .sortbar .on {
    background: var(--accent-soft);
    color: var(--accent);
  }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(150px, 1fr));
    gap: 0.75rem;
  }
  .sortbar {
    margin-bottom: 0.5rem;
  }
  .tile {
    position: relative;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    overflow: hidden;
  }
  .tile.sel {
    outline: 2px solid var(--accent);
  }
  .tcb {
    position: absolute;
    top: 0.4rem;
    left: 0.4rem;
    z-index: 2;
  }
  .tbtn {
    display: block;
    color: var(--text);
    text-decoration: none;
  }
  .tbtn:focus-visible {
    outline-offset: -2px;
  }
  .tile {
    content-visibility: auto;
    contain-intrinsic-size: auto 190px;
  }
  .tname {
    padding: 0.4rem 0.5rem;
    font-size: 0.85rem;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    text-align: left;
  }
  @media (max-width: 640px) {
    .grid {
      grid-template-columns: repeat(auto-fill, minmax(110px, 1fr));
    }
  }
</style>
