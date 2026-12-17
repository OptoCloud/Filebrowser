<script lang="ts">
  import { copyText } from '#lib/api.js';
  import Icon from './Icon.svelte';
  import { highlight, languageOf } from '#lib/highlight.js';

  // Text with syntax highlighting where the file name gives a language.
  let { name, text }: { name: string; text: string } = $props();

  let html = $state<string | null>(null);
  let wrap = $state(false);
  let size = $state(14);
  let query = $state('');
  let line = $state<number | undefined>();
  let status = $state('');
  let copied = $state('');
  let offset = -1;
  let source: HTMLElement;
  let scroll: HTMLDivElement;
  const value = $derived(text.replace(/\r\n?/g, '\n'));
  // Large previews use a single plain text node, with no element per line.
  const lines = $derived.by(() => {
    let count = 0;
    for (let i = 0; i < value.length; i++) if (value[i] === '\n') count++;
    return count + (value.endsWith('\n') ? 0 : 1);
  });
  const numbers = $derived(
    !wrap && lines <= 20000 ? Array.from({ length: lines }, (_, i) => i + 1).join('\n') : ''
  );
  async function copy() {
    copied = (await copyText(text)) ? 'Copied' : 'Copy failed';
  }
  function jump() {
    if (!line || line < 1 || line > lines) return;
    let start = 0;
    for (let i = 1; i < line; i++) start = value.indexOf('\n', start) + 1;
    const end = value.indexOf('\n', start);
    reveal(start, end < 0 ? value.length : Math.max(start + 1, end));
    status = 'Line ' + line;
  }
  function find(backwards = false) {
    if (!query) return;
    const pos = backwards
      ? value.lastIndexOf(query, offset <= 0 ? value.length : offset - 1)
      : value.indexOf(query, offset + 1);
    offset = pos >= 0 ? pos : backwards ? value.lastIndexOf(query) : value.indexOf(query);
    if (offset < 0) {
      status = 'No matches';
      return;
    }
    reveal(offset, offset + query.length);
    let row = 1;
    for (let i = 0; i < offset; i++) if (value[i] === '\n') row++;
    status = 'Line ' + row;
  }
  // Map plain-text offsets to the highlighter's nested spans without
  // interpreting search strings or file content as markup.
  function reveal(start: number, end: number) {
    const walker = document.createTreeWalker(source, NodeFilter.SHOW_TEXT);
    const range = document.createRange();
    let base = 0;
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      const limit = base + (node.textContent?.length ?? 0);
      if (start >= base && start < limit) range.setStart(node, start - base);
      if (end <= limit) {
        range.setEnd(node, end - base);
        const selection = window.getSelection();
        selection?.removeAllRanges();
        selection?.addRange(range);
        const target = range.getBoundingClientRect();
        const viewport = scroll.getBoundingClientRect();
        scroll.scrollTop += target.top - viewport.top - viewport.height / 3;
        scroll.scrollLeft += target.left - viewport.left - 95;
        return;
      }
      base = limit;
    }
  }

  $effect(() => {
    const [n, t] = [name, value];
    query = '';
    status = '';
    copied = '';
    offset = -1;
    line = undefined;
    scroll.scrollTop = scroll.scrollLeft = 0;
    html = null;
    let stale = false;
    highlight(n, t)
      .then((h) => {
        if (!stale) html = h;
      })
      .catch(() => {});
    return () => {
      stale = true;
    };
  });
</script>

<div class="code">
  <div class="bar">
    <span class="language">{languageOf(name) ?? 'Plain text'}</span>
    <span class="muted small">{lines} {lines === 1 ? 'line' : 'lines'}</span>
    <form
      onsubmit={(e) => {
        e.preventDefault();
        find();
      }}
    >
      <input
        type="search"
        aria-label="Find in file"
        placeholder="Find in file"
        bind:value={query}
        oninput={() => {
          offset = -1;
          status = '';
        }}
        onkeydown={(e) => {
          if (e.key === 'Enter' && e.shiftKey) {
            e.preventDefault();
            find(true);
          }
        }}
      />
      <button
        type="button"
        class="icon"
        aria-label="Previous match"
        disabled={!query}
        onclick={() => find(true)}
      >
        <Icon name="up" size={16} />
      </button>
      <button class="icon" aria-label="Next match" disabled={!query}>
        <Icon name="down" size={16} />
      </button>
    </form>
    <form
      onsubmit={(e) => {
        e.preventDefault();
        jump();
      }}
    >
      <input
        type="number"
        min="1"
        max={Math.max(1, lines)}
        placeholder="Line"
        aria-label="Go to line"
        bind:value={line}
      />
      <button class="icon" aria-label="Go to line" disabled={!line}>
        <Icon name="next" size={16} />
      </button>
    </form>
    <span class="muted small" role="status">{status}</span>
    <span class="spacer"></span>
    <button
      class="small ghost"
      aria-label="Decrease font size"
      disabled={size <= 11}
      onclick={() => size--}
    >
      A−
    </button>
    <button
      class="small ghost"
      aria-label="Increase font size"
      disabled={size >= 24}
      onclick={() => size++}
    >
      A+
    </button>
    <button class="small" aria-pressed={wrap} onclick={() => (wrap = !wrap)}>Wrap</button>
    <button class="small" onclick={copy}><Icon name="copy" size={15} />{copied || 'Copy'}</button>
  </div>
  <div class="scroll" bind:this={scroll} style:font-size={size + 'px'}>
    {#if numbers}<pre class="gutter" aria-hidden="true">{numbers}</pre>{/if}
    <!-- eslint-disable-next-line svelte/no-at-html-tags -- only highlight.js output, which escapes source text -->
    <pre class="source" class:wrap bind:this={source}>{#if html !== null}<code>{@html html}</code
        >{:else}<code>{value}</code>{/if}</pre>
  </div>
</div>

<style>
  .code {
    width: 100%;
    height: 100%;
    display: flex;
    flex-direction: column;
    background: #11131f;
    color: #e3e6fa;
    border-radius: 14px;
    border: 1px solid var(--border);
    overflow: hidden;
  }
  .bar,
  form {
    display: flex;
    align-items: center;
    gap: 0.45rem;
  }
  .bar {
    flex-wrap: wrap;
    gap: 0.45rem;
    padding: 0.72rem 1rem;
    border-bottom: 1px solid var(--border);
    background: var(--surface);
  }
  .language {
    font-size: 0.8rem;
    font-weight: 650;
    color: var(--accent);
    background: var(--accent-soft);
    border-radius: 6px;
    padding: 0.32rem 0.55rem;
    text-transform: uppercase;
  }
  form {
    background: var(--bg);
    border-radius: 8px;
    border: 1px solid var(--border);
    gap: 0;
    min-width: 0;
  }
  input {
    width: 10rem;
    background: none;
    font-size: 0.85rem;
    border: none;
  }
  input[type='number'] {
    width: 5.4rem;
  }
  [aria-pressed='true'] {
    color: var(--accent);
    background: var(--accent-soft);
  }
  .scroll {
    flex: 1;
    min-height: 0;
    overflow: auto;
    display: flex;
    align-items: flex-start;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    line-height: 1.7;
  }
  pre,
  code {
    font: inherit;
    margin: 0;
    tab-size: 4;
  }
  .gutter {
    position: sticky;
    left: 0;
    text-align: right;
    background: #171927;
    color: #9098bb;
    min-width: 4.3em;
    min-height: 100%;
    padding: 1.15em 1em;
    user-select: none;
    border-right: 1px solid var(--border);
  }
  .source {
    padding: 1.15em 1.4em;
    flex: 1;
  }
  .source.wrap {
    min-width: 0;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }
  .code :global(::selection) {
    background: #654fc0;
    color: white;
  }
  @media (max-width: 650px) {
    .bar {
      padding: 0.45rem;
      gap: 0.3rem;
    }
    .bar .spacer {
      display: none;
    }
    .gutter {
      min-width: 3em;
      padding-inline: 0.5em;
    }
    .source {
      padding-inline: 0.7em;
    }
    input {
      width: 8rem;
    }
  }
  .code :global(.hljs-comment),
  .code :global(.hljs-quote),
  .code :global(.hljs-meta) {
    color: var(--muted);
    font-style: italic;
  }
  .code :global(.hljs-keyword),
  .code :global(.hljs-selector-tag),
  .code :global(.hljs-literal),
  .code :global(.hljs-built_in),
  .code :global(.hljs-doctag) {
    color: #c792ea;
  }
  .code :global(.hljs-string),
  .code :global(.hljs-regexp),
  .code :global(.hljs-addition),
  .code :global(.hljs-attribute) {
    color: #a5d6a7;
  }
  .code :global(.hljs-number),
  .code :global(.hljs-symbol),
  .code :global(.hljs-bullet),
  .code :global(.hljs-variable),
  .code :global(.hljs-template-variable) {
    color: #f6b26b;
  }
  .code :global(.hljs-title),
  .code :global(.hljs-section),
  .code :global(.hljs-name),
  .code :global(.hljs-selector-id),
  .code :global(.hljs-selector-class) {
    color: #82aaff;
  }
  .code :global(.hljs-type),
  .code :global(.hljs-attr),
  .code :global(.hljs-params) {
    color: #7fdbca;
  }
  .code :global(.hljs-deletion) {
    color: #ef9a9a;
  }
  .code :global(.hljs-emphasis) {
    font-style: italic;
  }
  .code :global(.hljs-strong) {
    font-weight: 600;
  }
</style>
