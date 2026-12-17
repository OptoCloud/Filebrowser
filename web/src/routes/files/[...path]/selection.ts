import type { Entry } from '#lib/types.js';
import { SvelteSet } from 'svelte/reactivity';

export function createSelection(current: () => Entry[]) {
  const selected = new SvelteSet<string>();
  let anchor = -1;
  function clear() {
    anchor = -1;
    selected.clear();
  }
  function toggle(e: Entry, i: number, ev: Pick<MouseEvent, 'shiftKey'>) {
    const entries = current();
    if (ev.shiftKey && anchor >= 0 && anchor < entries.length) {
      const [a, b] = anchor < i ? [anchor, i] : [i, anchor];
      for (let j = a; j <= b; j++) selected.add(entries[j].path);
    } else if (selected.has(e.path)) selected.delete(e.path);
    else selected.add(e.path);
    anchor = i;
  }

  function toggleAll() {
    const entries = current();
    if (selected.size === entries.length) clear();
    else entries.forEach((e) => selected.add(e.path));
  }
  return { selected, toggle, toggleAll, clear };
}
