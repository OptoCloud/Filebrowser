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

  let trailWidth = $state(0);
  const path = $derived([{ name: 'My files', path: '' }, ...crumbs]);
  // Reserve room for the current folder first, then add its nearest parents.
  let widths = $state<number[]>([]);
  const visible = $derived.by(() => {
    let remaining = trailWidth;
    for (let i = path.length - 1; i >= 0; i--) {
      remaining -= (widths[i] ?? Infinity) + (i ? 14 : 0);
      if (remaining < (i ? 32 : 0)) {
        return Math.max(1, path.length - i - 1);
      }
    }
    return path.length;
  });
  const collapsed = $derived(path.length > visible);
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
      <div class="trail" bind:clientWidth={trailWidth}>
        <div class="measure" aria-hidden="true">
          {#each path as c, i (c.path)}
            <span bind:offsetWidth={widths[i]}>
              {#if !c.path}<Icon name="folder" size={17} />{/if}
              {c.name}
            </span>
          {/each}
        </div>
        {#if collapsed}
          <button
            class="icon"
            popovertarget="folder-path"
            aria-label="Show folder path"
            title="Show folder path"
          >
            <Icon name="more" size={18} />
          </button>
          <div id="folder-path" popover="auto">
            {#each path as c (c.path)}
              <a
                href={filesHref(c.path)}
                aria-current={c === path.at(-1) ? 'page' : undefined}
                onclick={(event) => event.currentTarget.parentElement?.hidePopover()}
              >
                <Icon name="folder" size={16} /><span>{c.name}</span>
              </a>
            {/each}
          </div>
        {/if}
        {#each path.slice(-visible) as c, i (c.path)}
          {#if collapsed || i > 0}<Icon name="next" size={14} />{/if}
          <a
            href={filesHref(c.path)}
            title={c.name}
            aria-current={c === path.at(-1) ? 'page' : undefined}
          >
            {#if !c.path}<Icon name="folder" size={17} />{/if}
            <span><bdi>{c.name}</bdi></span>
          </a>
        {/each}
      </div>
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
  .trail,
  .crumbs a,
  .search,
  .up {
    display: flex;
    align-items: center;
  }
  .toolbar {
    gap: 0.3rem;
    flex: 1 1 260px;
    min-width: 0;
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
    white-space: nowrap;
    gap: 0.15rem;
    padding: 0.1rem 0.35rem;
    margin: 0 0.45rem;
  }
  .measure > span,
  .crumbs a {
    color: var(--muted);
    gap: 0.4rem;
    padding: 0.25rem 0.4rem;
    text-decoration: none;
    min-width: 0;
  }
  .trail {
    flex: 1;
    min-width: 0;
  }
  .trail > a span {
    overflow: hidden;
    text-overflow: ellipsis;
    /* Keep the end of a long name visible. The bdi preserves its reading order. */
    direction: rtl;
  }
  .measure {
    position: absolute;
    visibility: hidden;
    overflow: hidden;
    width: 0;
    height: 0;
  }
  .measure > span {
    display: flex;
    width: max-content;
  }
  .measure > span:last-child {
    font-weight: 600;
  }
  .trail button {
    anchor-name: --trail;
  }

  #folder-path {
    inset: auto;
    position-anchor: --trail;
    top: 3rem;
    left: 1rem;
    top: anchor(bottom, 3rem);
    left: min(anchor(left, 1rem), calc(100vw - min(300px, 80vw) - 1rem));
    margin: 0.35rem 0 0;
    width: min(300px, 80vw);
    max-height: 55dvh;
    padding: 0.35rem;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    box-shadow: var(--shadow);
    white-space: normal;
    overflow-wrap: anywhere;
  }
  #folder-path a {
    padding: 0.55rem;
  }
  .crumbs a[aria-current] {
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
