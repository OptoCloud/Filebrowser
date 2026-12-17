<script lang="ts">
  import type { ResolvedPathname } from '$app/types';
  import type { Entry } from '#lib/types.js';
  import type { SortKey } from '#lib/sort.js';
  import { qs } from '#lib/api.js';
  import EntrySections from '#lib/components/EntrySections.svelte';
  import { formatSize, parentPath } from '#lib/format.js';
  import EntryThumb from '#lib/components/EntryThumb.svelte';

  let {
    entries,
    folderSizes,
    searching,
    selected,
    sortKey,
    sortAsc,
    setSort,
    entryHref,
    onEntryClick,
    toggle,
  }: {
    entries: Entry[];
    folderSizes: Record<string, number> | null;
    searching: boolean;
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
  <span>{sortAsc ? '▲' : '▼'}</span>
</div>
<EntrySections {entries}>
  {#snippet children(e, i)}
    <div class="tile" class:folder={e.is_dir} class:sel={selected.has(e.path)}>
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
        <EntryThumb
          entry={e}
          size={e.is_dir ? 30 : 52}
          src={'/api/thumb' + qs({ path: e.path, v: e.mtime })}
        />
        <div class="caption">
          <b>{e.name}</b>
          {#if searching}<small>{parentPath(e.path) || 'My files'}</small>
          {:else if !e.is_dir}<small>{formatSize(e.size)}</small>
          {:else if folderSizes?.[e.name] !== undefined}<small>
              {formatSize(folderSizes[e.name])}
            </small>{/if}
        </div>
      </a>
    </div>
  {/snippet}
</EntrySections>

<style>
  .sortbar .on {
    background: var(--accent-soft);
    color: var(--accent);
  }
  .sortbar {
    gap: 0.15rem;
  }
  .tile {
    position: relative;
    border-radius: 14px;
    overflow: hidden;
    background: var(--surface);
    border: 1px solid var(--border);
    content-visibility: auto;
    contain-intrinsic-size: auto 240px;
  }
  .tile:hover {
    border-color: var(--accent);
    background: var(--surface-2);
  }
  .tile.sel {
    outline: 2px solid var(--accent);
    background: var(--accent-soft);
  }
  .folder {
    contain-intrinsic-size: auto 76px;
    --folder-color: #86a8ff;
  }
  .folder:nth-child(5n + 2) {
    --folder-color: #ffc064;
  }
  .folder:nth-child(5n + 3) {
    --folder-color: #ae95ff;
  }
  .folder:nth-child(5n + 4) {
    --folder-color: #56d5bd;
  }
  .folder:nth-child(5n) {
    --folder-color: #ff998b;
  }
  .tcb {
    position: absolute;
    right: 0.55rem;
    top: 0.55rem;
    z-index: 1;
    cursor: pointer;
  }
  .folder .tcb {
    top: 50%;
    transform: translateY(-50%);
    margin-block: 0;
  }
  @media (hover: hover) {
    .tile:not(:hover, :focus-within, .sel) .tcb {
      opacity: 0;
    }
  }
  .tbtn {
    display: block;
    text-decoration: none;
    color: var(--text);
    height: 100%;
  }
  .tbtn:focus-visible {
    outline-offset: -3px;
  }
  .caption {
    padding: 0.8rem 1rem;
    min-width: 0;
    font-size: 0.93rem;
  }
  .caption b,
  .caption small {
    display: block;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .caption b {
    font-weight: 590;
  }
  .caption small {
    color: var(--muted);
    margin-top: 0.25rem;
  }
  .folder .tbtn {
    display: flex;
    align-items: center;
    gap: 0.75rem;
    min-height: 74px;
    padding: 0.75rem 2.3rem 0.75rem 1rem;
  }
  .folder .caption {
    padding: 0;
  }
  @media (max-width: 640px) {
    .folder .tbtn {
      gap: 0.4rem;
      padding-left: 0.55rem;
      min-height: 60px;
    }
    .caption {
      padding: 0.65rem;
    }
  }
</style>
