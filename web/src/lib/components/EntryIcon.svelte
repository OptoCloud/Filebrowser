<script lang="ts">
  import { kindOf } from '#lib/format.js';
  import Icon from './Icon.svelte';

  let { entry, size = 20 }: { entry: { is_dir: boolean; mime?: string }; size?: number } = $props();

  // Icon names match the kinds, except for folders.
  const name = $derived(entry.is_dir ? 'folder' : kindOf(entry));
</script>

<span data-kind={name} class="ic" class:dir={entry.is_dir}><Icon {name} {size} /></span>

<style>
  .ic {
    color: var(--muted);
    display: inline-flex;
  }
  .ic[data-kind='pdf'] {
    color: #ff8e96;
  }
  .ic[data-kind='archive'] {
    color: #edbb75;
  }
  .ic[data-kind='image'] {
    color: #78baff;
  }
  .ic[data-kind='audio'] {
    color: #ed98d0;
  }
  .ic[data-kind='video'] {
    color: #7edcc8;
  }
  .ic.dir {
    color: var(--folder-color, #a394ff);
  }
</style>
