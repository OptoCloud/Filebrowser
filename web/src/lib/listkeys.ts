/** Keyboard movement through a list or grid of entries. */

/** Whether the key press belongs to a field the user is typing in. */
export function isTyping(target: HTMLElement): boolean {
  return (
    target.isContentEditable ||
    target.tagName === 'TEXTAREA' ||
    target.tagName === 'SELECT' ||
    (target.tagName === 'INPUT' && (target as HTMLInputElement).type !== 'checkbox')
  );
}

// Folder and file grids have independent column widths. Move to the nearest
// column in the next visual row, including across a section boundary.
export function gridTarget(key: string, at: number, els: HTMLElement[]): number | null {
  if (at < 0 || (key !== 'ArrowUp' && key !== 'ArrowDown'))
    return moveTarget(key, at, els.length, 2);
  const delta = key === 'ArrowDown' ? 1 : -1;
  const origin = els[at].getBoundingClientRect();
  let i = at + delta;
  while (els[i] && Math.abs(els[i].getBoundingClientRect().top - origin.top) < 1) i += delta;
  if (!els[i]) return at;
  const top = els[i].getBoundingClientRect().top;
  let best = i,
    distance = Infinity;
  for (; els[i]; i += delta) {
    const rect = els[i].getBoundingClientRect();
    if (Math.abs(rect.top - top) >= 1) break;
    const d = Math.abs(rect.left + rect.width / 2 - origin.left - origin.width / 2);
    if (d < distance) {
      distance = d;
      best = i;
    }
  }
  return best;
}

/**
 * Where a movement key leads from position `at` (-1: nowhere yet) among
 * `count` entries laid out `columns` to a row, or null if the key is not a
 * movement. Left and right only move in a grid.
 */
export function moveTarget(key: string, at: number, count: number, columns: number): number | null {
  if (!count) return null;
  const clamp = (i: number) => Math.max(0, Math.min(count - 1, i));
  switch (key) {
    case 'ArrowDown':
      return at < 0 ? 0 : clamp(at + columns);
    case 'ArrowUp':
      return at < 0 ? 0 : clamp(at - columns);
    case 'ArrowRight':
      return columns > 1 ? clamp(at + 1) : null;
    case 'ArrowLeft':
      return columns > 1 ? clamp(at - 1) : null;
    case 'Home':
      return 0;
    case 'End':
      return count - 1;
  }
  return null;
}
