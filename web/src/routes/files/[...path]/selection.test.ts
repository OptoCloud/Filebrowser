import { expect, it } from 'vitest';
import { createSelection } from './selection.js';

const entries = ['a', 'b', 'c'].map((path) => ({
  name: path,
  path,
  is_dir: false,
  size: 0,
  mtime: '',
}));

it('selects a backwards range and resets its anchor on clear', () => {
  const s = createSelection(() => entries);
  s.toggle(entries[2], 2, { shiftKey: false });
  s.toggle(entries[0], 0, { shiftKey: true });
  expect(s.selected.size).toBe(3);
  s.clear();
  s.toggle(entries[1], 1, { shiftKey: true });
  expect([...s.selected]).toEqual(['b']);
});

it('uses the current listing when selecting all', () => {
  let listing = entries;
  const s = createSelection(() => listing);
  s.toggleAll();
  expect(s.selected.size).toBe(3);
  s.toggleAll();
  expect(s.selected.size).toBe(0);
  listing = entries.slice(1);
  s.toggleAll();
  expect([...s.selected]).toEqual(['b', 'c']);
});
