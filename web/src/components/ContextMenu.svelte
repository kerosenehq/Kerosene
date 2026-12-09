<script lang="ts" module>
  import type { IconName } from '../lib/icons';
  export interface MenuItem {
    label: string;
    icon: IconName;
    run: () => void;
    danger?: boolean;
    hint?: string;
  }
</script>

<script lang="ts">
  import { onMount, tick } from 'svelte';
  import Icon from './Icon.svelte';

  let { x, y, items, onClose }: { x: number; y: number; items: (MenuItem | null)[]; onClose: () => void } = $props();

  let menu: HTMLDivElement | undefined = $state();
  let left = $state(0);
  let top = $state(0);

  onMount(async () => {
    left = x;
    top = y;
    await tick();
    const r = menu!.getBoundingClientRect();
    if (left + r.width > innerWidth - 8) left = Math.max(8, innerWidth - r.width - 8);
    if (top + r.height > innerHeight - 8) top = Math.max(8, innerHeight - r.height - 8);
    menu!.querySelector<HTMLButtonElement>('button')?.focus();
  });

  function pick(item: MenuItem) {
    onClose();
    item.run();
  }

  function key(e: KeyboardEvent) {
    const buttons = Array.from(menu?.querySelectorAll<HTMLButtonElement>('button') ?? []);
    const i = buttons.indexOf(document.activeElement as HTMLButtonElement);
    if (e.key === 'ArrowDown') buttons[(i + 1) % buttons.length]?.focus();
    else if (e.key === 'ArrowUp') buttons[(i - 1 + buttons.length) % buttons.length]?.focus();
    else if (e.key === 'Escape') onClose();
    else return;
    e.preventDefault();
    e.stopPropagation();
  }
</script>

<svelte:window onresize={onClose} onblur={onClose} />

<div class="backdrop" role="presentation" onclick={onClose} oncontextmenu={(e) => (e.preventDefault(), onClose())}></div>
<div class="menu pop" bind:this={menu} role="menu" tabindex="-1" style:left="{left}px" style:top="{top}px" onkeydown={key}>
  {#each items as item, i (i)}
    {#if item}
      <button role="menuitem" class:danger={item.danger} onclick={() => pick(item)}>
        <Icon name={item.icon} size={18} />
        <span>{item.label}</span>
        {#if item.hint}<kbd>{item.hint}</kbd>{/if}
      </button>
    {:else}
      <hr />
    {/if}
  {/each}
</div>

<style>
  .backdrop {
    position: fixed;
    inset: 0;
    z-index: 55;
  }
  .menu {
    position: fixed;
    right: auto;
    z-index: 56;
    min-width: 224px;
    padding: 6px;
    background: var(--sheet);
    border-radius: 14px;
    box-shadow: var(--shadow-pop);
    outline: none;
    transform-origin: top left;
  }
  button {
    width: 100%;
    display: flex;
    align-items: center;
    gap: 11px;
    height: 38px;
    padding: 0 10px;
    border-radius: 9px;
    text-align: left;
    color: var(--ink);
  }
  button :global(.ic) {
    color: var(--ink-2);
  }
  button:hover,
  button:focus-visible {
    background: var(--hover);
    outline: none;
  }
  span {
    flex: 1;
  }
  .danger,
  .danger :global(.ic) {
    color: var(--danger);
  }
  hr {
    height: 0;
    border: 0;
    border-top: 1px solid var(--line);
    margin: 5px 4px;
  }
</style>
