<script lang="ts">
  import { page } from '$app/state';
  import { del, errorMessage, get, qs } from '#lib/api.js';
  import { formatDate, formatSize, parentPath } from '#lib/format.js';
  import { filesHref } from '#lib/nav.js';
  import { LatestRequest } from '#lib/latest.js';
  import type { Share, ShareName } from '#lib/types.js';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import Modal from '#lib/components/Modal.svelte';

  let shares = $state<Share[]>([]);
  let loaded = $state(false);
  let err = $state('');
  let all = $state(false);
  let showInactive = $state(false);
  let revoking = $state<Share | null>(null);
  const req = new LatestRequest();

  const isAdmin = $derived(page.data.me?.user.role === 'admin');
  const visible = $derived(showInactive ? shares : shares.filter((s) => s.active));

  // Toggling "All users" quickly must not let the older response win.
  async function load() {
    const signal = req.next();
    err = '';
    try {
      const list = await get<Share[] | null>('/api/shares' + qs({ all }), { signal });
      if (signal.aborted) return;
      shares = list ?? [];
    } catch (e) {
      if (signal.aborted) return;
      err = errorMessage(e);
    }
    loaded = true;
  }

  $effect(() => {
    void all;
    void load();
    return () => req.abort();
  });

  async function revoke() {
    const s = revoking;
    revoking = null;
    if (!s) return;
    try {
      await del('/api/shares/' + s.id);
    } catch (e) {
      err = errorMessage(e);
    }
    void load();
  }

  // A link name stays with the user who last used it, also after that user
  // is deleted. An administrator can let one go so that it can be used again.
  let releasing = $state(false);
  let releaseName = $state('');
  let releaseErr = $state('');
  let released = $state('');
  let releaseBusy = $state(false);

  function openRelease() {
    releasing = true;
    releaseName = releaseErr = released = '';
  }

  async function release(e: Event) {
    e.preventDefault();
    releaseErr = released = '';
    releaseBusy = true;
    try {
      const slug = releaseName.trim().toLowerCase();
      const r = await del<{ name: ShareName }>(
        '/api/admin/share-names/' + encodeURIComponent(slug)
      );
      const n = r.name;
      released = `Released “${n.slug}”. It was kept for ${n.owner ?? 'a user who was deleted'} until ${formatDate(n.held_until)}.`;
      releaseName = '';
    } catch (x) {
      releaseErr = errorMessage(x);
    } finally {
      releaseBusy = false;
    }
  }

  function status(s: Share): string {
    if (s.revoked_at) return 'revoked';
    if (new Date(s.expires_at).getTime() < Date.now()) return 'expired';
    if (s.max_downloads > 0 && s.download_count >= s.max_downloads) return 'used up';
    // Made with an API token that has since been revoked or has expired.
    if (s.ended === 'token') return 'token ended';
    // Its owner no longer has write access to what it shares.
    if (s.ended === 'access') return 'no access';
    return s.active ? 'active' : 'ended';
  }
</script>

<svelte:head><title>Shares</title></svelte:head>

<div class="page">
  <div class="row head">
    <h1>Shared links</h1>
    <span class="spacer"></span>
    <label class="inline small">
      <input type="checkbox" bind:checked={showInactive} /> Show expired/revoked
    </label>
    {#if isAdmin}<label class="inline small">
        <input type="checkbox" bind:checked={all} /> All users
      </label>
      <button class="small" onclick={openRelease}>Release a link name</button>{/if}
  </div>
  <p class="muted small">
    Links are shown only once, when created. Create a share from the file browser.
  </p>
  {#if err}<div class="error" role="alert">{err}</div>{/if}
  {#if !loaded}
    <p class="muted">Loading…</p>
  {:else if !visible.length}
    <p class="muted">No shares.</p>
  {:else}
    <div class="table-wrap">
      <table class="data">
        <thead>
          <tr>
            <th>Item</th>
            {#if all}<th>Owner</th>{/if}
            <th>Type</th>
            <th>Status</th>
            <th class="hide-mobile">Expires</th>
            <th class="hide-mobile">Used</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {#each visible as s (s.id)}
            <tr>
              <td>
                <a href={filesHref(s.is_dir ? s.path : parentPath(s.path))}>{s.name}</a>
                {#if s.has_password}<span class="badge">password</span>{/if}
                {#if s.token_id}<span class="badge">API token</span>{/if}
                <div class="muted small">
                  /{s.path}{s.slug ? ` · link name “${s.slug}”` : ''}{s.title
                    ? ` · ${s.title}`
                    : ''}
                </div>
              </td>
              {#if all}<td>{s.owner}</td>{/if}
              <td>{s.kind === 'upload' ? 'Upload' : 'Download'}</td>
              <td>
                <span class="badge" class:ok={s.active} class:bad={!s.active}>{status(s)}</span>
              </td>
              <td class="hide-mobile small">{formatDate(s.expires_at)}</td>
              <td class="hide-mobile">
                {s.kind === 'download'
                  ? `${s.download_count}${s.max_downloads ? ' / ' + s.max_downloads : ''}`
                  : `${s.upload_files}${s.max_files ? ' / ' + s.max_files : ''} files, ${formatSize(s.upload_bytes)}`}
              </td>
              <td>
                {#if !s.revoked_at}<button class="small danger" onclick={() => (revoking = s)}>
                    Revoke
                  </button>{/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</div>

{#if revoking}
  <ConfirmDialog
    title="Revoke link?"
    confirmLabel="Revoke"
    onconfirm={revoke}
    onclose={() => (revoking = null)}
  >
    <p>The link for "{revoking.name}" will stop working immediately.</p>
  </ConfirmDialog>
{/if}

{#if releasing}
  <Modal title="Release a link name" onclose={() => (releasing = false)}>
    <form id="release-form" onsubmit={release}>
      <p class="small muted">
        A link name stays with the user who last used it for a year after its link was due to
        expire, and for up to 30 days after that user is deleted. Releasing it lets anyone put it on
        a new link: links with this name that are still in circulation will then lead there. A name
        that a working link is using cannot be released; revoke the link first.
      </p>
      <label class="field">
        Link name
        <input
          bind:value={releaseName}
          required
          minlength="3"
          maxlength="64"
          placeholder="e.g. team-uploads"
          autocomplete="off"
        />
      </label>
      {#if releaseErr}<div class="error" role="alert">{releaseErr}</div>{/if}
      {#if released}<div class="notice" role="status">{released}</div>{/if}
    </form>
    {#snippet footer()}
      <button onclick={() => (releasing = false)}>Close</button>
      <button class="danger solid" type="submit" form="release-form" disabled={releaseBusy}>
        Release
      </button>
    {/snippet}
  </Modal>
{/if}

<style>
  .head h1 {
    margin: 0;
  }
  .head {
    margin-bottom: 0.5rem;
  }
</style>
