<script lang="ts">
  import type { Entry } from '#lib/types.js';
  import ConfirmDialog from '#lib/components/ConfirmDialog.svelte';
  import FolderPicker from '#lib/components/FolderPicker.svelte';
  import Modal from '#lib/components/Modal.svelte';
  import ShareDialog from '#lib/components/ShareDialog.svelte';
  import VersionsDialog from '#lib/components/VersionsDialog.svelte';

  let {
    mkdirOpen = $bindable(),
    renameEntry = $bindable(),
    newName = $bindable(),
    moveOpen = $bindable(),
    shareEntry = $bindable(),
    versionsOf = $bindable(),
    confirmDelete = $bindable(),
    path,
    selection,
    mkdir,
    rename,
    moveTo,
    remove,
  }: {
    mkdirOpen: boolean;
    renameEntry: Entry | null;
    newName: string;
    moveOpen: boolean;
    shareEntry: Entry | null;
    versionsOf: Entry | null;
    confirmDelete: boolean;
    path: string;
    selection: Entry[];
    mkdir: (e: Event) => void;
    rename: (e: Event) => void;
    moveTo: (dest: string) => Promise<void>;
    remove: () => Promise<void>;
  } = $props();
</script>

{#if mkdirOpen}
  <Modal title="New folder" onclose={() => (mkdirOpen = false)}>
    <form id="mkdir-form" onsubmit={mkdir}>
      <!-- svelte-ignore a11y_autofocus -->
      <input
        class="full"
        bind:value={newName}
        placeholder="Folder name"
        required
        maxlength="255"
        autofocus
      />
    </form>
    {#snippet footer()}
      <button onclick={() => (mkdirOpen = false)}>Cancel</button>
      <button class="primary" type="submit" form="mkdir-form">Create</button>
    {/snippet}
  </Modal>
{/if}

{#if renameEntry}
  <Modal title="Rename" onclose={() => (renameEntry = null)}>
    <form id="rename-form" onsubmit={rename}>
      <!-- svelte-ignore a11y_autofocus -->
      <input class="full" bind:value={newName} required maxlength="255" autofocus />
    </form>
    {#snippet footer()}
      <button onclick={() => (renameEntry = null)}>Cancel</button>
      <button class="primary" type="submit" form="rename-form">Rename</button>
    {/snippet}
  </Modal>
{/if}

{#if moveOpen}
  <FolderPicker
    title="Move {selection.length} item{selection.length === 1 ? '' : 's'} toâ€¦"
    start={path}
    exclude={selection.filter((e) => e.is_dir).map((e) => e.path)}
    onpick={moveTo}
    onclose={() => (moveOpen = false)}
  />
{/if}

{#if versionsOf}
  <VersionsDialog entry={versionsOf} onclose={() => (versionsOf = null)} />
{/if}

{#if shareEntry}
  <ShareDialog entry={shareEntry} onclose={() => (shareEntry = null)} />
{/if}

{#if confirmDelete}
  <ConfirmDialog
    title="Move to trash?"
    confirmLabel="Move to trash"
    onconfirm={remove}
    onclose={() => (confirmDelete = false)}
  >
    <p>
      {selection.length === 1 ? `"${selection[0].name}"` : `${selection.length} items`} will be moved
      to the trash. You can restore {selection.length === 1 ? 'it' : 'them'} from the Trash page.
    </p>
  </ConfirmDialog>
{/if}

<style>
  .full {
    width: 100%;
  }
</style>
