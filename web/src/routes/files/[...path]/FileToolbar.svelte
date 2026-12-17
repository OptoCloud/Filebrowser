<script lang="ts">
  import Icon from '#lib/components/Icon.svelte';
  import { filesHref } from '#lib/nav.js';
  let {
    crumbs,
    query = $bindable(),
    searchInput = $bindable(),
    runSearch,
    searching,
    readOnly,
  }: {
    crumbs: { path: string; name: string }[];
    query: string;
    searchInput: HTMLInputElement | undefined;
    runSearch: (event: Event) => void;
    searching: boolean;
    readOnly: boolean;
  } = $props();
</script>

<div class="toolbar">
  <nav class="crumbs" aria-label="Breadcrumbs">
    <a href={filesHref('')}><Icon name="folder" size={17} /> My files</a>
    {#each crumbs as c (c.path)}
      <span class="muted">/</span>
      <a href={filesHref(c.path)}>{c.name}</a>
    {/each}
    {#if readOnly}<span class="badge">read-only</span>{/if}
  </nav>
  <form class="search" onsubmit={runSearch}>
    <input
      type="search"
      placeholder="Search names…"
      bind:value={query}
      bind:this={searchInput}
      aria-label="Search"
      aria-keyshortcuts="/"
    />
    <button class="icon" aria-label="Search" disabled={searching}>
      <Icon name="search" size={18} />
    </button>
  </form>
</div>

<style>
  .toolbar {
    display: flex;
    gap: 1rem;
    align-items: center;
    flex-wrap: wrap;
    padding-bottom: 1rem;
    border-bottom: 1px solid var(--border);
  }
  .crumbs {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.3rem;
    flex: 1;
    font-size: 0.9rem;
    overflow-wrap: anywhere;
    min-width: 0;
  }
  .crumbs a {
    display: inline-flex;
    align-items: center;
    gap: 0.4rem;
    color: var(--text);
    font-weight: 500;
  }
  .search {
    display: flex;
    align-items: center;
    gap: 0.2rem;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 0 0.3rem;
  }
  .search input {
    width: 270px;
    border: none;
    background: transparent;
    font-size: 0.9rem;
  }
  @media (max-width: 640px) {
    .search,
    .search input {
      width: 100%;
    }
  }
</style>
