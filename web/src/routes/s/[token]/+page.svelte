<script lang="ts">
  import { untrack } from 'svelte';
  import { goto } from '$app/navigation';
  import { page } from '$app/state';
  import { ApiError, errorMessage, get, post, qs } from '#lib/api.js';
  import { modal } from '#lib/dialog.js';
  import { formatDate, formatSize, isViewableImage, kindOf, pathCrumbs } from '#lib/format.js';
  import { LatestRequest } from '#lib/latest.js';
  import { shareHref } from '#lib/nav.js';
  import type { Entry, ShareInfo } from '#lib/types.js';
  import EntryIcon from '#lib/components/EntryIcon.svelte';
  import EntrySections from '#lib/components/EntrySections.svelte';
  import EntryThumb from '#lib/components/EntryThumb.svelte';
  import Icon from '#lib/components/Icon.svelte';
  import DropUpload from './DropUpload.svelte';

  // The layout re-creates this page when the token changes, so it is fixed per instance.
  const token = page.params.token ?? '';
  const base = '/s/' + encodeURIComponent(token);
  const sub = $derived(page.url.searchParams.get('path') ?? '');

  let info = $state<ShareInfo | null>(null);
  let fatal = $state('');
  let password = $state('');
  let pwErr = $state('');
  let busy = $state(false);

  let entries = $state<Entry[]>([]);
  let listErr = $state('');
  let listLoading = $state(false);
  const listReq = new LatestRequest();
  let preview = $state<Entry | null>(null);

  // Inline previews count against a download limit, so do not load them unasked.
  let showPreview = $state(false);
  async function loadInfo() {
    fatal = '';
    try {
      info = await get<ShareInfo>(base + '/api/info');
    } catch (e) {
      fatal = !(e instanceof ApiError)
        ? errorMessage(e)
        : e.status === 404
          ? 'This link is invalid or has expired.'
          : e.code === 'in_use'
            ? 'This link has already been opened in another browser, and works only there.'
            : errorMessage(e);
    }
  }

  async function loadList(p: string) {
    const signal = listReq.next();
    listErr = '';
    listLoading = true;
    try {
      const r = await get<{ path: string; entries: Entry[] | null }>(
        base + '/api/list' + qs({ path: p }),
        { signal }
      );
      if (signal.aborted) return;
      entries = r.entries ?? [];
    } catch (e) {
      if (signal.aborted) return;
      listErr = errorMessage(e);
      entries = [];
    }
    listLoading = false;
  }

  $effect(() => {
    void untrack(loadInfo);
    return () => listReq.abort();
  });

  const unlocked = $derived(!!info && (!info.needs_password || info.unlocked));

  $effect(() => {
    const p = sub;
    if (info && unlocked && info.kind === 'download' && info.is_dir)
      void untrack(() => loadList(p));
  });

  async function unlock(e: Event) {
    e.preventDefault();
    busy = true;
    pwErr = '';
    try {
      await post(base + '/api/unlock', { password });
      password = '';
      await loadInfo();
    } catch (x) {
      pwErr = errorMessage(x);
    } finally {
      busy = false;
    }
  }

  function openDir(p: string) {
    void goto(shareHref(token, p));
  }

  function fileURL(p: string, inline = false) {
    return base + '/file' + qs({ path: p || undefined, inline });
  }

  const crumbs = $derived(pathCrumbs(sub));

  // The folder as a gallery: the preview steps through the files that have
  // one, with the arrow keys or a swipe.
  const viewable = $derived(
    entries.filter((e) => {
      const k = kindOf(e);
      return (
        !e.is_dir &&
        ((k === 'image' && isViewableImage(e.mime)) ||
          k === 'video' ||
          k === 'audio' ||
          k === 'pdf')
      );
    })
  );
  const previewAt = $derived(preview ? viewable.findIndex((e) => e.path === preview?.path) : -1);
  function step(d: number) {
    if (previewAt < 0 || viewable.length < 2) return;
    preview = viewable[(previewAt + d + viewable.length) % viewable.length];
  }
  function onkeydown(e: KeyboardEvent) {
    const t = e.target as HTMLElement | null;
    if (!preview || (t && ['INPUT', 'VIDEO', 'AUDIO'].includes(t.tagName))) return;
    if (e.key === 'ArrowLeft') step(-1);
    else if (e.key === 'ArrowRight') step(1);
  }
  let touchX = 0;
  function onTouchEnd(e: TouchEvent) {
    const dx = (e.changedTouches[0]?.clientX ?? touchX) - touchX;
    if (Math.abs(dx) > 60) step(dx < 0 ? 1 : -1);
  }
</script>

<svelte:head><title>{info?.name || 'Shared files'}</title></svelte:head>

<svelte:window {onkeydown} />

{#snippet media(p: string, name: string, mime: string | undefined, autoplay: boolean)}
  {@const k = kindOf({ is_dir: false, mime })}
  {#if k === 'image' && isViewableImage(mime)}
    <img src={fileURL(p, true)} alt={name} />
  {:else if k === 'video'}
    <!-- svelte-ignore a11y_media_has_caption -->
    <video controls {autoplay} playsinline preload="metadata" src={fileURL(p, true)}></video>
  {:else if k === 'audio'}
    <audio controls {autoplay} preload="metadata" src={fileURL(p, true)}></audio>
  {:else if k === 'pdf'}
    <iframe src={fileURL(p, true)} title={name}></iframe>
  {/if}
{/snippet}

<div class="share">
  {#if fatal}
    <div class="card center">
      <Icon name="lock" size={40} />
      <h1>Link unavailable</h1>
      <p class="muted">{fatal}</p>
    </div>
  {:else if !info}
    <p class="muted center">Loading…</p>
  {:else if !unlocked}
    <div class="card center narrow">
      <Icon name="lock" size={40} />
      <h1>Password protected</h1>
      <p class="muted">Enter the password you were given to open this link.</p>
      <form onsubmit={unlock}>
        <!-- svelte-ignore a11y_autofocus -->
        <input
          type="password"
          bind:value={password}
          placeholder="Password"
          required
          autofocus
          autocomplete="off"
        />
        <button class="primary" disabled={busy}>Unlock</button>
      </form>
      {#if pwErr}<div class="error" role="alert">{pwErr}</div>{/if}
    </div>
  {:else if info.kind === 'upload'}
    <DropUpload {token} {info} onuploaded={() => void loadInfo()} />
  {:else if !info.is_dir}
    {@const k = kindOf({ is_dir: false, mime: info.mime })}
    <div class="card file">
      <div class="row">
        <EntryIcon entry={{ is_dir: false, mime: info.mime }} size={28} />
        <div>
          <h1 class="fname">{info.title || info.name}</h1>
          <span class="muted small">
            {formatSize(info.size)} · expires {formatDate(info.expires_at)}
            {#if info.downloads_left !== undefined}
              · {info.downloads_left} downloads left{/if}
          </span>
        </div>
        <span class="spacer"></span>
        <a class="btn primary" href={fileURL('')} rel="external" download>
          <Icon name="download" size={16} />Download
        </a>
      </div>
      {#if info.note}<p class="note">{info.note}</p>{/if}
      <div class="media">
        {#if info.downloads_left !== undefined && !showPreview && (k === 'image' || k === 'video' || k === 'audio' || k === 'pdf')}
          <p class="center"><button onclick={() => (showPreview = true)}>Show preview</button></p>
          <p class="center muted small">Previewing uses one of the remaining downloads.</p>
        {:else}
          {@render media('', info.name, info.mime, false)}
        {/if}
      </div>
    </div>
  {:else}
    <div class="head row">
      <nav class="crumbs">
        <button class="ghost small" onclick={() => openDir('')}>
          <Icon name="folder" size={18} />{info.name}
        </button>
        {#each crumbs as c (c.path)}
          <span class="muted">/</span>
          <button class="ghost small" onclick={() => openDir(c.path)}>{c.name}</button>
        {/each}
      </nav>
      <span class="spacer"></span>
      <a
        class="btn primary small"
        href={base + '/zip' + qs({ paths: sub ? [sub] : undefined })}
        rel="external"
        download
      >
        <Icon name="download" size={16} />Download {sub ? 'folder' : 'all'}
      </a>
    </div>
    {#if info.title}<h1 class="stitle">{info.title}</h1>{/if}
    {#if info.note}<p class="note">{info.note}</p>{/if}
    <p class="muted small">
      Shared folder · expires {formatDate(info.expires_at)}{info.downloads_left !== undefined
        ? ` · ${info.downloads_left} downloads left`
        : ''}
    </p>
    {#if listErr}<div class="error" role="alert">{listErr}</div>{/if}
    {#if entries.length}<EntrySections {entries}>
        {#snippet children(e)}
          <div class="tile">
            <button
              class="ghost tbtn"
              class:folder={e.is_dir}
              onclick={() => (e.is_dir ? openDir(e.path) : (preview = e))}
              title={e.name}
            >
              <EntryThumb
                entry={e}
                src={base + '/thumb' + qs({ path: e.path })}
                size={e.is_dir ? 30 : 48}
              />
              <div class="tname">{e.name}</div>
              <div class="tsize muted small">{e.is_dir ? '' : formatSize(e.size)}</div>
            </button>
          </div>
        {/snippet}
      </EntrySections>{:else}
      {#if listLoading}<p class="muted">Loading…</p>
      {:else if !listErr}<p class="muted">This folder is empty.</p>{/if}
    {/if}
  {/if}
</div>

{#if preview}
  {@const k = kindOf(preview)}
  <dialog class="viewer" aria-label={preview.name} {@attach modal(() => (preview = null))}>
    <header class="row">
      <strong class="oname">{preview.name}</strong>
      <span class="spacer"></span>
      <a class="btn small" href={fileURL(preview.path)} rel="external" download>
        <Icon name="download" size={16} />Download
      </a>
      <button class="icon" aria-label="Close" onclick={() => (preview = null)}>
        <Icon name="close" />
      </button>
    </header>
    <div
      class="ostage"
      role="group"
      aria-label="Preview"
      ontouchstart={(e) => (touchX = e.touches[0]?.clientX ?? 0)}
      ontouchend={onTouchEnd}
    >
      {#if previewAt >= 0 && viewable.length > 1}
        <button class="icon nav prev" aria-label="Previous" onclick={() => step(-1)}>
          <Icon name="prev" size={28} />
        </button>
        <button class="icon nav next" aria-label="Next" onclick={() => step(1)}>
          <Icon name="next" size={28} />
        </button>
      {/if}
      {#if (k === 'image' && isViewableImage(preview.mime)) || k === 'video' || k === 'audio' || k === 'pdf'}
        {@render media(preview.path, preview.name, preview.mime, true)}
      {:else}
        <div class="center">
          <p>No preview available.</p>
          <a class="btn primary" href={fileURL(preview.path)} rel="external" download>
            Download ({formatSize(preview.size)})
          </a>
        </div>
      {/if}
    </div>
  </dialog>
{/if}

<style>
  .share {
    max-width: 1100px;
    margin: 0 auto;
    padding: 1.5rem 1rem 4rem;
  }
  .center {
    text-align: center;
  }
  .narrow {
    max-width: 420px;
    margin: 3rem auto;
  }
  .narrow form {
    display: flex;
    gap: 0.5rem;
    justify-content: center;
    margin-top: 1rem;
  }
  h1 {
    margin: 0.5rem 0;
  }
  .note {
    white-space: pre-line;
    overflow-wrap: anywhere;
  }
  .stitle {
    margin: 0.5rem 0 0.2rem;
  }
  .nav {
    position: absolute;
    top: 50%;
    transform: translateY(-50%);
    z-index: 2;
    color: #eee;
    background: rgba(0, 0, 0, 0.35);
    border-radius: 50%;
  }
  .nav.prev {
    left: 0.5rem;
  }
  .nav.next {
    right: 0.5rem;
  }
  .fname {
    font-size: 1.15rem;
    margin: 0;
    word-break: break-word;
  }
  .media {
    margin-top: 1rem;
  }
  .media img,
  .media video {
    width: 100%;
    aspect-ratio: 16 / 9;
    background: #000;
    max-width: 100%;
    max-height: 75vh;
    display: block;
    margin: 0 auto;
    border-radius: var(--radius);
  }
  .media audio {
    width: 100%;
  }
  .media iframe {
    width: 100%;
    height: 80vh;
    border: 1px solid var(--border);
    border-radius: var(--radius);
  }
  .head {
    margin-bottom: 0.25rem;
  }
  .crumbs {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.1rem;
  }
  .tbtn.folder {
    display: flex;
    align-items: center;
    padding: 1rem;
    gap: 0.4rem;
    min-height: 74px;
  }
  .folder .tname {
    padding: 0;
    min-width: 0;
  }
  .folder .tsize {
    display: none;
  }
  .tile {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    overflow: hidden;
  }
  .tbtn {
    display: block;
    width: 100%;
    padding: 0;
    border: none;
    border-radius: 0;
    white-space: normal;
    text-align: left;
  }
  .tname {
    padding: 0.4rem 0.5rem 0;
    font-size: 0.85rem;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .tsize {
    padding: 0 0.5rem 0.4rem;
  }
  .viewer header {
    padding: 0.5rem 0.75rem;
    flex-wrap: nowrap;
  }
  .oname {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .ostage {
    position: relative;
    flex: 1;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 0.75rem;
    min-height: 0;
  }
  .ostage img,
  .ostage video {
    max-width: 100%;
    max-height: 100%;
    object-fit: contain;
  }
  .ostage audio {
    width: min(600px, 100%);
  }
  .ostage iframe {
    width: 100%;
    height: 100%;
    border: none;
    background: #fff;
  }
</style>
