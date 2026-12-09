<script lang="ts">
  import { toasts } from '../lib/toast.svelte';
  import Icon from './Icon.svelte';
</script>

<div class="toasts" aria-live="polite">
  {#each toasts.items as item (item.id)}
    <div class="toast" class:error={item.error} role={item.error ? 'alert' : 'status'}>
      <span>{item.text}</span>
      {#if item.action}
        <button type="button" class="act" onclick={() => (toasts.dismiss(item.id), item.action!.run())}>{item.action.label}</button>
      {/if}
      <button type="button" class="dismiss" aria-label="Dismiss" onclick={() => toasts.dismiss(item.id)}>
        <Icon name="x" size={16} />
      </button>
    </div>
  {/each}
</div>

<style>
  .toasts {
    position: fixed;
    left: 50%;
    bottom: 24px;
    transform: translateX(-50%);
    z-index: 70;
    display: flex;
    flex-direction: column;
    gap: 8px;
    width: min(460px, calc(100vw - 24px));
    pointer-events: none;
  }
  .toast {
    pointer-events: auto;
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 8px 8px 8px 18px;
    background: var(--btn-bg);
    color: var(--btn-ink);
    border-radius: 999px;
    box-shadow: var(--shadow-pop);
    font-size: 13.5px;
    animation: toastin 0.22s var(--ease);
  }
  @keyframes toastin {
    from {
      opacity: 0;
      transform: translateY(8px);
    }
  }
  .toast.error {
    background: var(--danger);
    color: #fff;
  }
  span {
    flex: 1;
    overflow-wrap: anywhere;
  }
  .act {
    color: inherit;
    font-weight: 600;
    padding: 5px 10px;
    border-radius: 999px;
    background: color-mix(in srgb, currentColor 14%, transparent);
  }
  .act:hover {
    background: color-mix(in srgb, currentColor 22%, transparent);
  }
  .dismiss {
    display: grid;
    place-items: center;
    width: 30px;
    height: 30px;
    border-radius: 999px;
    color: inherit;
    opacity: 0.72;
  }
  .dismiss:hover {
    opacity: 1;
    background: color-mix(in srgb, currentColor 14%, transparent);
  }
  @media (max-width: 760px) {
    .toasts {
      bottom: calc(90px + env(safe-area-inset-bottom));
    }
  }
</style>
