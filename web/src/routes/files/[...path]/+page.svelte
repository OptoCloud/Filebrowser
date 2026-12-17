<script lang="ts">
  import { untrack } from 'svelte';
  import FileDetails from './FileDetails.svelte';
  import FileToolbar from './FileToolbar.svelte';
  import FileGrid from './FileGrid.svelte';
  import FileList from './FileList.svelte';
  import FileDialogs from './FileDialogs.svelte';
  import { createSelection } from './selection.js';
  import { createSearch } from './search.svelte.js';
  import { goto, invalidate } from '$app/navigation';
  import { page } from '$app/state';
  import { download, errorMessage, get, post, postForm, qs } from '#lib/api.js';
  import { pathCrumbs, formatSize, parentPath } from '#lib/format.js';
  import { filesHref, previewHref } from '#lib/nav.js';
  import { PREF, loadPref, savePref } from '#lib/prefs.js';
  import { type SortKey, sortEntries } from '#lib/sort.js';
  import { isTyping, moveTarget, gridTarget } from '#lib/listkeys.js';
  import type { Entry } from '#lib/types.js';
  import type { PageProps } from './$types';
  import { appUploader, filesFromDrop, filesFromInput } from '#lib/upload.svelte.js';
  import Icon from '#lib/components/Icon.svelte';
  import Preview from '#lib/components/Preview.svelte';

  // The listing comes from the load function (+page.ts), so it is there
  // before the folder is shown.
  let { data }: PageProps = $props();
  const path = $derived(data.path);
  const listing = $derived(data.listing);
  const err = $derived(data.loadError);
  let actionErr = $state('');

  let view = $state<'list' | 'grid'>(loadPref(PREF.view, 'list') as 'list' | 'grid');
  let details = $state(loadPref(PREF.details, '0') === '1');
  let pane: HTMLDivElement;
  function toggleDetails() {
    details = !details;
    savePref(PREF.details, details ? '1' : '0');
  }
  let sortKey = $state<SortKey>(loadPref(PREF.sortKey, 'name') as SortKey);
  let sortAsc = $state(loadPref(PREF.sortAsc, '1') === '1');
  const { selected, toggle, toggleAll, clear } = createSelection(() => entries);
  const search = createSearch(
    () => path,
    clear,
    (msg) => (actionErr = msg)
  );
  const { runSearch, clearSearch } = search;
  const results = $derived(search.results);

  // Path of the previewed file (an index would jump when the listing
  // changes). Opening one is a shallow navigation: it adds a history entry
  // with the file in its state and in the address, without leaving the
  // listing, so Back closes the preview and the address opens it again.
  // A history entry without that state is one that was really navigated to,
  // and its address says what is open.
  const previewPath = $derived(
    page.state.preview !== undefined ? page.state.preview : page.url.searchParams.get('preview')
  );
  // Whether the preview added a history entry of its own that closing can go back over.
  let previewPushed = false;
  let mkdirOpen = $state(false);
  let newName = $state('');
  let renameEntry = $state<Entry | null>(null);
  let moveOpen = $state(false);
  let shareEntry = $state<Entry | null>(null);
  let confirmDelete = $state(false);
  // Sizes of the folders here, by name, once asked for (the listing cannot say).
  let folderSizes = $state<Record<string, number> | null>(null);
  let sizesPartial = $state(false);
  // The file whose earlier versions (from snapshots) are shown.
  let versionsOf = $state<Entry | null>(null);
  let dragging = $state(0);

  let fileInput: HTMLInputElement | undefined = $state();
  let dirInput: HTMLInputElement | undefined = $state();
  let toolbar: FileToolbar;
  let more = $state(false);
  let browser: HTMLElement | undefined = $state();

  async function refresh() {
    folderSizes = null;
    await reload();
    if (results !== null) await runSearch();
  }
  const reload = () => invalidate('app:files');

  $effect(() => {
    void path;

    untrack(() => {
      clearSearch();
      folderSizes = null;
    });
    // Leaving the folder drops its pending search.
    return clearSearch;
  });

  $effect(() => {
    void path;
    void results;
    pane.scrollTop = 0;
  });

  // Uploads outlive this page (see appUploader); refresh when one lands here.
  $effect(() => {
    let reloadTimer: ReturnType<typeof setTimeout> | undefined;
    const off = appUploader.onFileDone((item) => {
      if (item.dir !== path) return;
      clearTimeout(reloadTimer);
      reloadTimer = setTimeout(reload, 400);
    });
    return () => {
      off();
      clearTimeout(reloadTimer);
    };
  });

  const writable = $derived(listing?.permission === 'write');
  const entries = $derived(sortEntries(results ?? listing?.entries ?? [], sortKey, sortAsc));
  const crumbs = $derived(pathCrumbs(path));
  const selection = $derived(entries.filter((e) => selected.has(e.path)));
  const showSizes = $derived(
    !selection.length && results === null && entries.some((e) => e.is_dir)
  );
  const showShareFolder = $derived(!selection.length && writable && results === null && !!path);
  // In a traverse-only directory every child is a grant root (or leads to one).
  const canModify = $derived(results !== null || listing?.permission === 'write');
  const canModifySelection = $derived(selection.length > 0 && canModify);

  function setSort(k: SortKey) {
    if (sortKey === k) sortAsc = !sortAsc;
    else {
      sortKey = k;
      sortAsc = k === 'name';
    }
    savePref(PREF.sortKey, sortKey);
    savePref(PREF.sortAsc, sortAsc ? '1' : '0');
  }

  function setView(v: 'list' | 'grid') {
    view = v;
    savePref(PREF.view, v);
  }

  const entryHref = (e: Entry) => (e.is_dir ? filesHref(e.path) : previewHref(path, e.path));

  function showPreview(p: string | null, replace = false) {
    if (p === null) return closePreview();
    if (!replace) previewPushed = true;
    void goto(previewHref(path, p), { replace, shallow: true, state: { preview: p } });
  }

  function closePreview() {
    if (previewPath === null) return;
    if (previewPushed) {
      previewPushed = false;
      history.back();
    } else void goto(filesHref(path), { replace: true, shallow: true, state: { preview: null } });
  }

  // Entries are links, so they open in a new tab, copy and preload like any
  // other; a plain click on a file opens its preview over the listing.
  function onEntryClick(e: Entry, ev: MouseEvent) {
    if (e.is_dir || ev.button !== 0 || ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.altKey) return;
    ev.preventDefault();
    showPreview(e.path);
  }

  // Keyboard: arrows move between entries, Enter opens (they are links),
  // Space selects, Delete and F2 act, Ctrl+A selects all, / searches.
  function onkeydown(ev: KeyboardEvent) {
    const t = ev.target as HTMLElement | null;
    if (
      ev.defaultPrevented ||
      !t ||
      !browser ||
      document.querySelector('dialog[open], #folder-path:popover-open')
    )
      return;
    if (isTyping(t)) return;
    const els = Array.from(browser.querySelectorAll<HTMLElement>('[data-entry]'));
    const at = els.indexOf(document.activeElement as HTMLElement);
    const plain = !(ev.ctrlKey || ev.metaKey || ev.altKey);
    const move = plain
      ? view === 'grid'
        ? gridTarget(ev.key, at, els)
        : moveTarget(ev.key, at, els.length, 1)
      : null;
    let handled = true;
    if (ev.altKey && ev.key === 'ArrowUp' && path) void goto(filesHref(parentPath(path)));
    else if (ev.key === '/') void toolbar.focusSearch();
    else if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === 'a')
      entries.forEach((e) => selected.add(e.path));
    else if (!plain) handled = false;
    else if (move !== null) els[move]?.focus();
    else if (ev.key === ' ' && at >= 0) toggle(entries[at], at, ev);
    else if (ev.key === 'Escape' && selected.size) clear();
    else if ((ev.key === 'Delete' || ev.key === 'F2') && canModify) {
      // On the selection, or else on the entry the keyboard is at.
      if (!selected.size && at >= 0) selected.add(entries[at].path);
      if (ev.key === 'Delete' && selected.size) confirmDelete = true;
      else if (ev.key === 'F2' && selected.size === 1) {
        renameEntry = entries.find((e) => selected.has(e.path)) ?? null;
        newName = renameEntry?.name ?? '';
      } else handled = false;
    } else handled = false;
    if (handled) ev.preventDefault();
  }

  async function act(fn: () => Promise<unknown>) {
    actionErr = '';
    try {
      await fn();
    } catch (e) {
      actionErr = errorMessage(e);
    }
    await reload();
    if (results !== null) await runSearch();
  }

  async function loadFolderSizes() {
    actionErr = '';
    try {
      const r = await get<{ sizes: Record<string, number>; partial: boolean }>(
        '/api/files/sizes' + qs({ path })
      );
      folderSizes = r.sizes;
      sizesPartial = r.partial;
    } catch (e) {
      actionErr = errorMessage(e);
    }
  }

  async function mkdir(e: Event) {
    e.preventDefault();
    const name = newName.trim();
    mkdirOpen = false;
    newName = '';
    if (name) await act(() => post('/api/files/mkdir', { path, name }));
  }

  async function rename(e: Event) {
    e.preventDefault();
    const ent = renameEntry;
    const name = newName.trim();
    renameEntry = null;
    newName = '';
    if (ent && name && name !== ent.name)
      await act(() => post('/api/files/rename', { path: ent.path, name }));
  }

  async function moveTo(dest: string) {
    const paths = selection.map((e) => e.path);
    moveOpen = false;
    clear();
    await act(() => post('/api/files/move', { paths, dest }));
  }

  async function remove() {
    const paths = selection.map((e) => e.path);
    confirmDelete = false;
    clear();
    await act(() => post('/api/files/delete', { paths }));
  }

  function downloadSelection() {
    const sel = selection;
    if (sel.length === 1 && !sel[0].is_dir)
      download('/api/files/download' + qs({ path: sel[0].path }));
    else postForm('/api/files/zip', { paths: sel.map((e) => e.path) });
  }

  function onDragEnter(e: DragEvent) {
    if (!writable || !e.dataTransfer?.types.includes('Files')) return;
    e.preventDefault();
    dragging++;
  }
  function onDragOver(e: DragEvent) {
    if (writable && e.dataTransfer?.types.includes('Files')) e.preventDefault();
  }
  function onDragLeave() {
    dragging = Math.max(0, dragging - 1);
  }
  async function onDrop(e: DragEvent) {
    dragging = 0;
    if (!writable || !e.dataTransfer) return;
    e.preventDefault();
    const files = await filesFromDrop(e.dataTransfer);
    if (files.length) appUploader.add(files, path);
  }

  function pick(input: HTMLInputElement | undefined) {
    if (!input) return;
    const files = filesFromInput(input.files);
    if (files.length) appUploader.add(files, path);
    input.value = '';
  }
</script>

<svelte:head><title>{crumbs.at(-1)?.name ?? 'Files'}</title></svelte:head>

<svelte:window {onkeydown} />

<div
  class="browser"
  role="region"
  aria-label="File browser"
  bind:this={browser}
  ondragenter={onDragEnter}
  ondragover={onDragOver}
  ondragleave={onDragLeave}
  ondrop={onDrop}
>
  <header>
    <FileToolbar
      {refresh}
      {crumbs}
      bind:query={search.query}
      bind:this={toolbar}
      {runSearch}
      searching={search.searching}
      readOnly={listing?.permission === 'read'}
    />

    <div class="actions row" class:more>
      {#if selection.length}
        <span class="small"><strong>{selection.length}</strong> selected</span>
        <button class="small" onclick={downloadSelection}>
          <Icon name="download" size={16} />Download
        </button>
        {#if selection.length === 1 && !selection[0].is_dir && page.data.me?.snapshots}
          <button class="small" onclick={() => (versionsOf = selection[0])}>Versions</button>
        {/if}
        {#if canModifySelection}
          {#if selection.length === 1}
            <button
              class="small"
              onclick={() => ((renameEntry = selection[0]), (newName = selection[0].name))}
            >
              <Icon name="edit" size={16} />Rename
            </button>
            <button class="small" onclick={() => (shareEntry = selection[0])}>
              <Icon name="share" size={16} />Share
            </button>
          {/if}
          <button class="small" onclick={() => (moveOpen = true)}>
            <Icon name="move" size={16} />Move
          </button>
          <button class="small danger" onclick={() => (confirmDelete = true)}>
            <Icon name="trash" size={16} />Delete
          </button>
        {/if}
        <button class="small ghost" onclick={() => clear()}>Clear</button>
      {:else if writable && results === null}
        <button class="small primary" onclick={() => fileInput?.click()}>
          <Icon name="upload" size={16} />Upload
        </button>
        <button class="small hide-mobile" onclick={() => dirInput?.click()}>
          <Icon name="upload" size={16} />Upload folder
        </button>
        <button class="small" onclick={() => ((mkdirOpen = true), (newName = ''))}>
          <Icon name="newfolder" size={16} />New folder
        </button>
      {/if}
      {#if showSizes || view === 'grid' || showShareFolder}
        <button
          class="icon disclosure"
          aria-label="More options"
          aria-expanded={more}
          onclick={() => (more = !more)}
        >
          <Icon name={more ? 'close' : 'more'} size={20} />
        </button>
      {/if}
      {#if showShareFolder}
        <button
          class="small extra"
          onclick={() =>
            (shareEntry = {
              name: crumbs.at(-1)?.name ?? 'Home',
              path,
              is_dir: true,
              size: 0,
              mtime: '',
            })}
        >
          <Icon name="share" size={16} />Share folder
        </button>
      {/if}
      {#if showSizes}
        <button
          class="small extra"
          onclick={loadFolderSizes}
          title="Adds up what each folder holds; large folders take a while"
        >
          {folderSizes && sizesPartial ? 'Keep counting' : 'Folder sizes'}
        </button>
      {/if}
      <span class="spacer"></span>
      {#if view === 'grid'}
        <div class="sort extra">
          <select
            aria-label="Sort by"
            value={sortKey}
            onchange={(e) => setSort(e.currentTarget.value as SortKey)}
          >
            <option value="name">Name</option><option value="size">Size</option><option
              value="mtime"
            >
              Modified
            </option>
          </select>
          <button
            class="icon"
            aria-label={sortAsc ? 'Sort descending' : 'Sort ascending'}
            onclick={() => setSort(sortKey)}
          >
            <Icon name={sortAsc ? 'up' : 'down'} size={16} />
          </button>
        </div>
      {/if}
      <div class="seg">
        <button
          class="icon"
          class:on={view === 'list'}
          onclick={() => setView('list')}
          aria-label="List view"
          aria-pressed={view === 'list'}
        >
          <Icon name="list" size={18} />
        </button>
        <button
          class="icon"
          class:on={view === 'grid'}
          onclick={() => setView('grid')}
          aria-label="Grid view"
          aria-pressed={view === 'grid'}
        >
          <Icon name="grid" size={18} />
        </button>
      </div>
      <button
        class="icon details"
        class:on={details}
        aria-label="Details pane"
        title="Details pane"
        aria-pressed={details}
        onclick={toggleDetails}
      >
        <Icon name="pane" size={18} />
      </button>
    </div>
  </header>
  <input type="file" multiple hidden bind:this={fileInput} onchange={() => pick(fileInput)} />
  <input
    type="file"
    multiple
    webkitdirectory
    hidden
    bind:this={dirInput}
    onchange={() => pick(dirInput)}
  />

  {#if results !== null}
    <div class="notice row" role="status">
      <span>
        {results.length} result{results.length === 1 ? '' : 's'} for "{search.query}"{search.truncated
          ? ' (truncated)'
          : ''}
      </span>
      <span class="spacer"></span>
      <button class="small" onclick={clearSearch}>Clear search</button>
    </div>
  {/if}
  {#if actionErr}<div class="error" role="alert">{actionErr}</div>{/if}

  <div class="workspace">
    <div class="pane" class:grid={view === 'grid'} bind:this={pane}>
      {#if err}
        <div class="error" role="alert">{err}</div>
      {:else if entries.length === 0}
        <div class="empty muted">
          {#if results !== null}No matches.{:else if writable}This folder is empty. Drop files here
            to upload.{:else}This folder is empty.{/if}
        </div>
      {:else if view === 'list'}
        <FileList
          {entries}
          {selected}
          {sortKey}
          {sortAsc}
          {setSort}
          {entryHref}
          {onEntryClick}
          {toggle}
          {results}
          {folderSizes}
          {toggleAll}
        />
      {:else}
        <FileGrid
          {folderSizes}
          searching={results !== null}
          {entries}
          {selected}
          {entryHref}
          {onEntryClick}
          {toggle}
        />
      {/if}
    </div>
    {#if details}<FileDetails
        {selection}
        folder={results !== null ? 'Search results' : (crumbs.at(-1)?.name ?? 'My files')}
        count={entries.length}
        close={toggleDetails}
      />{/if}
  </div>
  <footer>
    <span>{entries.length} {entries.length === 1 ? 'item' : 'items'}</span>
    {#if selection.length}
      <span>{selection.length} selected</span>
      {#if selection.every((e) => !e.is_dir)}<span>
          {formatSize(selection.reduce((sum, e) => sum + e.size, 0))}
        </span>{/if}
    {/if}
    <span class="spacer"></span>
    {#if listing}<span>
        {writable ? 'Read & write' : listing.permission === 'read' ? 'Read only' : 'Limited access'}
      </span>{/if}
  </footer>
  {#if dragging > 0}
    <div class="dropzone">
      <div>
        <Icon name="upload" size={48} />
        <p>Drop to upload here</p>
      </div>
    </div>
  {/if}
</div>

{#if previewPath !== null}
  <Preview
    {entries}
    bind:path={() => previewPath, (p) => showPreview(p, true)}
    onclose={closePreview}
  />
{/if}

<FileDialogs
  bind:mkdirOpen
  bind:renameEntry
  bind:newName
  bind:moveOpen
  bind:shareEntry
  bind:versionsOf
  bind:confirmDelete
  {path}
  {selection}
  {mkdir}
  {rename}
  {moveTo}
  {remove}
/>

<style>
  .browser {
    position: relative;
    display: flex;
    flex-direction: column;
    min-width: 0;
  }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.4rem 0.75rem;
    padding: 0.62rem 0.85rem;
    background: var(--surface);
    border-bottom: 1px solid var(--border);
  }
  .actions {
    gap: 0.3rem;
    max-width: 100%;
  }
  @media (min-width: 851px) {
    .actions {
      margin-left: auto;
    }
    .actions .spacer {
      flex: none;
      width: 1px;
      height: 20px;
      background: var(--border);
      margin: 0 0.35rem;
    }
  }
  .actions button.small {
    font-size: 0.83rem;
    padding: 0.43rem 0.58rem;
    border-radius: 6px;
    font-weight: 520;
  }
  .actions button.small:not(.primary) {
    border-color: transparent;
  }
  .actions .disclosure {
    display: none;
  }
  .actions button.small:not(.primary):not(:hover) {
    background: transparent;
  }
  .seg,
  .sort {
    display: flex;
    align-items: center;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 7px;
    padding: 2px;
  }
  .sort select {
    padding: 0.25rem 0.45rem;
    font-size: 0.82rem;
    background: var(--surface);
    border: none;
    border-radius: 5px;
  }
  .actions button.icon {
    border-radius: 5px;
    color: var(--muted);
    padding: 0.25rem 0.4rem;
  }
  .actions button.on {
    background: var(--accent-soft);
    color: var(--accent);
  }
  .workspace {
    display: flex;
    flex: 1;
    min-height: 0;
    min-width: 0;
  }
  .pane {
    flex: 1;
    min-width: 0;
  }
  .pane.grid {
    padding: 1rem 1.2rem 2rem;
  }
  footer {
    display: flex;
    gap: 1rem;
    align-items: center;
    background: var(--surface);
    border-top: 1px solid var(--border);
    padding: 0.42rem 1rem;
    font-size: 0.78rem;
    color: var(--muted);
    font-variant-numeric: tabular-nums;
  }
  @media (min-width: 851px) {
    .browser {
      height: 100dvh;
    }
    .pane {
      overflow: auto;
      scrollbar-width: thin;
      scrollbar-color: var(--border) transparent;
    }
  }
  @media (max-width: 1100px) {
    .actions .details {
      display: none;
    }
  }
  @media (max-width: 850px) {
    header {
      padding: 0.5rem;
    }
    .actions {
      width: 100%;
    }
    .actions button.small {
      min-height: 36px;
    }
    .pane.grid {
      padding: 0.75rem;
    }
    .actions button.icon {
      padding: 0.45rem;
    }
    footer {
      gap: 0.55rem;
      flex-wrap: wrap;
    }
  }
  @media (max-width: 640px) {
    .actions .disclosure {
      display: inline-flex;
    }
    .actions:not(.more) .extra {
      display: none;
    }
    .actions .extra {
      order: 1;
    }
    .actions.more::after {
      content: '';
      flex-basis: 100%;
      border-top: 1px solid var(--border);
    }
    .actions button.small {
      padding-inline: 0.4rem;
    }
  }
  .empty {
    text-align: center;
    padding: 4rem 1rem;
    border: 2px dashed var(--border);
    border-radius: var(--radius);
  }
  .dropzone {
    position: fixed;
    inset: 0;
    background: rgba(37, 99, 235, 0.15);
    border: 3px dashed var(--accent);
    display: flex;
    align-items: center;
    justify-content: center;
    pointer-events: none;
    z-index: 45;
    color: var(--accent);
    text-align: center;
    font-weight: 600;
  }
</style>
