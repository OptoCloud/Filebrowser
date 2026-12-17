<script lang="ts">
  import type { Snippet } from 'svelte';
  import type { Entry } from '#lib/types.js';
  let { entries, children }: { entries: Entry[]; children: Snippet<[Entry, number]> } = $props();
  const groups = $derived.by(() => {
    const folders: Entry[] = [],
      files: Entry[] = [];
    for (const e of entries) (e.is_dir ? folders : files).push(e);
    return [
      { title: 'Folders', items: folders, offset: 0 },
      { title: 'Files', items: files, offset: folders.length },
    ];
  });
</script>

{#each groups as group (group.title)}
  {#if group.items.length}
    <h2 class="group-heading">{group.title}<span>{group.items.length}</span></h2>
    <div class="tiles" class:folders={group.title === 'Folders'}>
      {#each group.items as entry, i (entry.path)}
        {@render children(entry, group.offset + i)}
      {/each}
    </div>
  {/if}
{/each}

<style>
  .group-heading {
    margin: 0.95rem 0 0.65rem;
    font-size: 0.89rem;
  }
  .group-heading:first-child {
    margin-top: 0;
  }
  .tiles {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(min(100%, 246px), 1fr));
    gap: 0.78rem;
  }
  .folders {
    grid-template-columns: repeat(auto-fill, minmax(min(100%, 184px), 1fr));
    gap: 0.6rem;
  }
  @media (max-width: 640px) {
    .tiles {
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 0.65rem;
    }
  }
  @media (max-width: 350px) {
    .tiles {
      grid-template-columns: 1fr;
    }
  }
</style>
