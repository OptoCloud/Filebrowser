<script lang="ts">
  import '../app.css';
  import { resolve } from '$app/paths';
  import { page } from '$app/state';
  import { formatSize } from '#lib/format.js';
  import { logout } from '#lib/api.js';
  import { filesHref } from '#lib/nav.js';
  import { siteName } from '#lib/site.js';
  import { appUploader, forgetUploads } from '#lib/upload.svelte.js';
  import Icon from '#lib/components/Icon.svelte';
  import UploadPanel from '#lib/components/UploadPanel.svelte';

  let { data, children } = $props();

  const me = $derived(data.me);
  const folders = $derived(page.data.listing?.entries?.filter((e) => e.is_dir).slice(0, 6) ?? []);
  // With an upload bucket on the server, large files go through it.
  $effect(() => {
    appUploader.r2 =
      me?.r2_threshold !== undefined
        ? { base: '/api/r2/', threshold: me.r2_threshold, max: me.r2_max_bytes }
        : null;
  });
  const shareMode = $derived(page.url.pathname.startsWith('/s/'));
  let menuOpen = $state(false);

  function signOut() {
    appUploader.cancelAll();
    appUploader.clearFinished();
    forgetUploads();
    void logout();
  }

  // Closing the tab would abort running uploads (only ever started on the app origin).
  function onbeforeunload(e: BeforeUnloadEvent) {
    if (appUploader.busy) e.preventDefault();
  }

  function onkeydown(e: KeyboardEvent) {
    if (e.key === 'Escape' && menuOpen) menuOpen = false;
  }

  function active(prefix: string) {
    const p = page.url.pathname;
    return p === prefix || p.startsWith(prefix + '/');
  }
</script>

{#if shareMode || !me}
  {@render children()}
{:else}
  <nav class="top">
    <a class="brand" href={filesHref('')}><Icon name="folder" size={22} /> {siteName}</a>
    <button
      class="icon menu-btn"
      onclick={() => (menuOpen = !menuOpen)}
      aria-label="Menu"
      aria-expanded={menuOpen}
      aria-controls="main-menu"
    >
      <Icon name="menu" />
    </button>
    <div class="links" id="main-menu" class:open={menuOpen}>
      {#if !me.restricted && !me.must_change_password}
        <a href={filesHref('')} class:active={active('/files')} onclick={() => (menuOpen = false)}>
          <Icon name="folder" /> My files
        </a>
        <a
          href={resolve('/shares')}
          class:active={active('/shares')}
          onclick={() => (menuOpen = false)}
        >
          <Icon name="share" /> Shares
        </a>
        <a
          href={resolve('/trash')}
          class:active={active('/trash')}
          onclick={() => (menuOpen = false)}
        >
          <Icon name="trash" /> Trash
        </a>
        <span class="caption">Workspace</span>
        <a
          href={resolve('/settings')}
          class:active={active('/settings')}
          onclick={() => (menuOpen = false)}
        >
          <Icon name="settings" />Settings
        </a>
        {#if me.user.role === 'admin'}
          <a
            href={resolve('/admin')}
            class:active={active('/admin')}
            onclick={() => (menuOpen = false)}
          >
            <Icon name="shield" /> Admin
          </a>
        {/if}
        {#if folders.length}
          <span class="caption">Folders here</span>
          {#each folders as folder (folder.path)}
            <a class="folder" href={filesHref(folder.path)} onclick={() => (menuOpen = false)}>
              <Icon name="folder" size={17} /><span>{folder.name}</span>
            </a>
          {/each}
        {/if}
      {/if}
      <span class="spacer"></span>
      {#if me.user.quota_bytes > 0 && me.usage_bytes !== undefined}
        <div class="storage">
          <Icon name="storage" size={16} /> Storage
          <meter min="0" max={me.user.quota_bytes} value={me.usage_bytes} aria-label="Storage used"
          ></meter>
          <div class="muted small">
            {formatSize(me.usage_bytes)} of {formatSize(me.user.quota_bytes)} used
          </div>
        </div>
      {/if}
      <div class="account">
        <a
          href={resolve('/settings')}
          class:active={active('/settings')}
          onclick={() => (menuOpen = false)}
        >
          <span class="avatar">{me.user.username.slice(0, 1).toUpperCase()}</span>
          <span>
            {me.user.username}<small>{me.user.role === 'admin' ? 'Administrator' : 'Member'}</small>
          </span>
        </a>
        <button class="icon" onclick={signOut} aria-label="Log out" title="Log out">
          <Icon name="logout" size={18} />
        </button>
      </div>
    </div>
  </nav>
  <div class="workspace">{@render children()}</div>
  <UploadPanel uploader={appUploader} />
{/if}

<svelte:window {onbeforeunload} {onkeydown} />

<style>
  .top {
    background: var(--surface);
    border-right: 1px solid var(--border);
    position: fixed;
    inset: 0 auto 0 0;
    width: 208px;
    display: flex;
    flex-direction: column;
    padding: 1rem 0.7rem 0.65rem;
    overflow: auto;
    z-index: 30;
  }
  .workspace {
    margin-left: 208px;
  }
  .brand,
  .links a,
  .account {
    display: flex;
    align-items: center;
    gap: 0.75rem;
    min-width: 0;
  }
  .brand {
    padding: 0 0.65rem;
    margin-bottom: 1.35rem;
    color: var(--text);
    font-size: 1.18rem;
    letter-spacing: -0.045em;
    font-weight: 750;
    overflow-wrap: anywhere;
  }
  .links {
    display: flex;
    flex: 1;
    flex-direction: column;
    gap: 0.1rem;
  }
  .links a {
    color: var(--muted);
    border-radius: 7px;
    font-size: 0.88rem;
    font-weight: 550;
    padding: 0.5rem 0.7rem;
  }
  .links a:hover {
    color: var(--text);
    background: var(--surface-2);
    text-decoration: none;
  }
  .links a.active {
    color: var(--accent);
    background: var(--accent-soft);
  }
  .caption {
    font-size: 0.7rem;
    font-weight: 650;
    text-transform: uppercase;
    letter-spacing: 0.12em;
    color: var(--muted);
    margin: 1rem 0.7rem 0.35rem;
  }
  .links .folder span,
  .account a span:last-child {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .folder :global(svg) {
    color: #819dff;
  }
  .folder:nth-of-type(3n) :global(svg) {
    color: #ffbb55;
  }
  .folder:nth-of-type(3n + 1) :global(svg) {
    color: #ae94ff;
  }
  .account {
    border-top: 1px solid var(--border);
    padding-top: 0.6rem;
    margin-top: 0.65rem;
    gap: 0;
  }
  .account a {
    flex: 1;
    padding: 0.5rem;
    color: var(--text);
  }
  .avatar {
    display: grid;
    place-items: center;
    border-radius: 50%;
    width: 32px;
    height: 32px;
    flex-shrink: 0;
    background: var(--accent-soft);
    color: var(--accent);
  }
  small {
    display: block;
    color: var(--muted);
    font-weight: 400;
  }
  .storage {
    padding: 1rem 0.65rem 0;
    font-size: 0.87rem;
  }
  meter {
    display: block;
    width: 100%;
    margin: 0.45rem 0;
    accent-color: var(--accent);
  }
  meter::-webkit-meter-optimum-value {
    background: var(--accent);
  }
  .menu-btn {
    display: none;
  }
  @media (min-width: 851px) {
    .links .folder {
      margin-left: 1.15rem;
      border-left: 1px solid var(--border);
      border-radius: 0;
      padding: 0.4rem 0.65rem;
    }
    .links .folder:hover {
      border-color: var(--accent);
    }
  }
  @media (max-width: 850px) {
    .workspace {
      margin: 0;
    }
    .top {
      position: sticky;
      inset: 0 0 auto;
      width: 100%;
      padding: 0.8rem;
      flex-flow: row wrap;
      justify-content: space-between;
      align-items: center;
      max-height: 90dvh;
      border-bottom: 1px solid var(--border);
    }
    .brand {
      margin: 0;
      max-width: 80%;
    }
    .menu-btn {
      display: flex;
    }
    .links {
      display: none;
      flex-basis: 100%;
      padding-top: 0.75rem;
    }
    .links a {
      min-height: 42px;
    }
    .links.open {
      display: flex;
    }
    .links .spacer {
      display: none;
    }
  }
</style>
