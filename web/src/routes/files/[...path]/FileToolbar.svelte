<script lang="ts">
  import { tick } from 'svelte';
  import Icon from '#lib/components/Icon.svelte';
  import { filesHref } from '#lib/nav.js';
  let {
    crumbs,
    refresh,
    query = $bindable(),
    runSearch,
    searching,
    readOnly,
  }: {
    refresh: () => Promise<void>;
    crumbs: { path: string; name: string }[];
    query: string;
    runSearch: (event: Event) => void;
    searching: boolean;
    readOnly: boolean;
  } = $props();

  let expanded = $state(false);
  let searchInput = $state<HTMLInputElement>();
  let draft = $state('');
  let toggle: HTMLButtonElement;
  export async function focusSearch() {
    if (!expanded) draft = query;
    expanded = true;
    await tick();
    searchInput?.focus();
  }
  function closeSearch() {
    expanded = false;
    toggle.focus();
  }
</script>

<div class="toolbar">
  {#if expanded}
    <form
      class="search"
      role="search"
      onsubmit={(event) => {
        query = draft;
        runSearch(event);
        if (query.trim().length >= 2) closeSearch();
      }}
    >
      <Icon name="search" size={19} />
      <input
        type="search"
        placeholder="Search by name…"
        bind:value={draft}
        bind:this={searchInput}
        aria-label="Search"
        onkeydown={(event) => {
          if (event.key === 'Escape') {
            event.preventDefault();
            closeSearch();
          }
        }}
      />
      <button class="icon" aria-label="Search" title="Search" disabled={searching}>
        <Icon name="next" size={20} />
      </button>
    </form>
  {:else}
    {#if crumbs.length}
      <a
        class="up"
        href={filesHref(crumbs.at(-2)?.path ?? '')}
        aria-label="Up one folder"
        title="Up one folder (Alt+↑)"
      >
        <Icon name="parent" size={17} />
      </a>
    {:else}<button class="icon" disabled aria-label="Up one folder">
        <Icon name="parent" size={17} />
      </button>{/if}
    <button class="icon" onclick={refresh} aria-label="Refresh" title="Refresh">
      <Icon name="refresh" size={17} />
    </button>
    <nav class="crumbs" aria-label="Breadcrumbs">
      <a href={filesHref('')}><Icon name="folder" size={17} /> My files</a>
      {#each crumbs as c (c.path)}
        <Icon name="next" size={14} />
        <a href={filesHref(c.path)} title={c.name}>{c.name}</a>
      {/each}
      {#if readOnly}<span class="badge">read-only</span>{/if}
    </nav>
  {/if}
  <button
    class="icon"
    title={expanded ? 'Close search (Esc)' : 'Search (/)'}
    aria-keyshortcuts="/"
    bind:this={toggle}
    aria-label="Toggle search"
    aria-expanded={expanded}
    onclick={() => (expanded ? closeSearch() : focusSearch())}
  >
    <Icon name={expanded ? 'close' : 'search'} size={19} />
  </button>
</div>

<style>
  .toolbar,
  .crumbs,
  .crumbs a,
  .search,
  .up {
    display: flex;
    align-items: center;
  }
  .toolbar {
    gap: 0.3rem;
    padding: 0.68rem 1rem;
    background: var(--bg);
    border-bottom: 1px solid var(--border);
  }
  .up,
  .toolbar button {
    justify-content: center;
    width: 32px;
    height: 32px;
    color: var(--muted);
    border-radius: 6px;
    flex-shrink: 0;
  }
  .up:hover,
  .toolbar button:hover:not(:disabled) {
    background: var(--bg);
    color: var(--text);
  }
  .crumbs,
  .search {
    flex: 1;
    min-height: 34px;
    min-width: 0;
    font-size: 0.94rem;
    color: var(--muted);
  }
  .crumbs {
    border-left: 1px solid var(--border);
    flex-wrap: wrap;
    gap: 0.15rem;
    padding: 0.1rem 0.35rem;
    margin: 0 0.45rem;
  }
  .crumbs a {
    color: var(--muted);
    gap: 0.4rem;
    padding: 0.25rem 0.4rem;
    overflow-wrap: anywhere;
    min-width: 0;
  }
  .crumbs a:last-of-type {
    color: var(--text);
    font-weight: 600;
  }
  .crumbs a:hover {
    background: var(--bg);
    border-radius: 5px;
    text-decoration: none;
  }
  .search {
    padding-left: 0.4rem;
    color: var(--accent);
    box-shadow: inset 0 -1px var(--accent);
  }
  .search input {
    flex: 1;
    background: none;
    border: 0;
    padding: 0.3rem 0.6rem;
  }
  .search input:focus-visible {
    outline: none;
  }
  @media (max-width: 640px) {
    .toolbar {
      padding: 0.55rem 0.7rem;
      gap: 0.4rem;
    }
    .crumbs {
      margin: 0;
    }
    .search input {
      font-size: 16px;
    }
  }
</style>
