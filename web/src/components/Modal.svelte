<script lang="ts">
  import type { Snippet } from 'svelte';

  let { title, onClose, children, wide = false }: { title: string; onClose: () => void; children: Snippet; wide?: boolean } = $props();
  const id = `m-${Math.random().toString(36).slice(2)}`;
</script>

<svelte:window onkeydown={(e) => e.key === 'Escape' && (e.stopPropagation(), onClose())} />

<div class="scrim" role="presentation" onclick={onClose}></div>
<div class="modal" class:wide role="dialog" aria-modal="true" aria-labelledby={id}>
  <h2 {id}>{title}</h2>
  {@render children()}
</div>

<style>
  .scrim {
    position: fixed;
    inset: 0;
    z-index: 60;
    background: rgba(10, 11, 13, 0.48);
    backdrop-filter: blur(3px);
  }
  .modal {
    position: fixed;
    z-index: 61;
    top: 16%;
    left: 50%;
    transform: translateX(-50%);
    width: min(440px, calc(100vw - 32px));
    max-height: 74vh;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 14px;
    padding: 24px;
    background: var(--sheet);
    color: var(--ink);
    border-radius: var(--r-sheet);
    box-shadow: var(--shadow-pop);
    animation: modalin 0.18s var(--ease);
  }
  /* Opened from the viewer (z-index 80), e.g. "Add to album". */
  :global(body:has(.viewer)) .scrim {
    z-index: 90;
  }
  :global(body:has(.viewer)) .modal {
    z-index: 91;
  }
  @keyframes modalin {
    from {
      opacity: 0;
      transform: translateX(-50%) scale(0.97) translateY(-6px);
    }
  }
  .modal.wide {
    width: min(560px, calc(100vw - 32px));
    top: 11%;
    max-height: 78vh;
  }
  h2 {
    margin: 0;
    font-size: 19px;
    font-weight: 600;
    letter-spacing: -0.015em;
    overflow-wrap: anywhere;
  }
  :global(.modal .buttons) {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    margin-top: 4px;
  }
  :global(.modal .field),
  :global(.modal input[type='password']),
  :global(.modal input[type='text']) {
    height: 42px;
    padding: 0 14px;
    border: 0;
    border-radius: var(--r-ctl);
    background: var(--hover);
    box-shadow: inset 0 0 0 1px var(--line-2);
    color: var(--ink);
    font-size: 15px;
    outline: none;
    transition: box-shadow 0.15s, background 0.15s;
  }
  :global(.modal .field:focus),
  :global(.modal input[type='password']:focus),
  :global(.modal input[type='text']:focus) {
    background: var(--sheet);
    box-shadow: inset 0 0 0 1.5px var(--ink);
  }
  :global(.modal .error) {
    margin: 0;
    color: var(--danger);
    font-size: 13.5px;
  }
  :global(.modal .body) {
    margin: 0;
    color: var(--ink-2);
    line-height: 1.5;
  }
</style>
