<script lang="ts">
  import { qs } from '#lib/api.js';
  import { formatSize, formatDate, parentPath } from '#lib/format.js';
  import type { Entry } from '#lib/types.js';
  import EntryThumb from '#lib/components/EntryThumb.svelte';
  import Icon from '#lib/components/Icon.svelte';
  let {
    selection,
    folder,
    count,
    close,
  }: { selection: Entry[]; folder: string; count: number; close: () => void } = $props();
  const item = $derived(selection.length === 1 ? selection[0] : undefined);
  const fileBytes = $derived(selection.reduce((total, e) => total + (e.is_dir ? 0 : e.size), 0));
</script>

<aside aria-label="Details">
  <div class="row">
    <strong>Details</strong><span class="spacer"></span><button
      class="icon"
      aria-label="Close details"
      onclick={close}
    >
      <Icon name="close" size={16} />
    </button>
  </div>
  {#if item}
    <div class="preview">
      <EntryThumb
        entry={item}
        src={'/api/thumb' + qs({ path: item.path, v: item.mtime })}
        size={52}
      />
    </div>
    <h2>{item.name}</h2>
    <dl>
      <dt>Location</dt>
      <dd>{parentPath(item.path) || 'My files'}</dd>
      <dt>Type</dt>
      <dd>{item.is_dir ? 'Folder' : item.mime || 'File'}</dd>
      {#if !item.is_dir}<dt>Size</dt>
        <dd>{formatSize(item.size)}</dd>{/if}
      <dt>Modified</dt>
      <dd>{formatDate(item.mtime)}</dd>
    </dl>
  {:else if selection.length}
    <h2>{selection.length} selected</h2>
    <dl>
      <dt>Folders</dt>
      <dd>{selection.filter((e) => e.is_dir).length}</dd>
      <dt>Files</dt>
      <dd>{selection.filter((e) => !e.is_dir).length}</dd>
      <dt>Selected files only</dt>
      <dd>{formatSize(fileBytes)}</dd>
    </dl>
  {:else}
    <h2>{folder}</h2>
    <p class="muted">{count} {count === 1 ? 'item' : 'items'}</p>
    <p class="muted">Select an item using its checkbox or press Space to see its details.</p>
  {/if}
</aside>

<style>
  aside {
    width: 250px;
    flex-shrink: 0;
    background: var(--surface);
    border-left: 1px solid var(--border);
    padding: 0.85rem 1rem;
    overflow: auto;
    font-size: 0.87rem;
    overflow-wrap: anywhere;
  }
  .preview {
    margin: 1rem 0;
    background: var(--surface-2);
    border-radius: 9px;
    overflow: hidden;
  }
  .preview :global(.thumb.folder) {
    padding: 1.75rem;
  }
  h2 {
    font-size: 1rem;
    margin: 1rem 0 0.25rem;
  }
  dl {
    margin-top: 1.1rem;
    border-top: 1px solid var(--border);
  }
  dt {
    color: var(--muted);
    font-size: 0.8rem;
    margin-top: 1rem;
  }
  dd {
    margin: 0.2rem 0;
  }
  @media (max-width: 1100px) {
    aside {
      display: none;
    }
  }
</style>
