<script lang="ts">
  import { t } from '../lib/strings';
  import Modal from './Modal.svelte';

  let {
    title,
    body,
    confirmLabel,
    danger = false,
    onConfirm,
    onClose,
  }: { title: string; body: string; confirmLabel: string; danger?: boolean; onConfirm: () => Promise<void>; onClose: () => void } = $props();

  let busy = $state(false);

  async function confirm() {
    busy = true;
    try {
      await onConfirm();
    } finally {
      busy = false;
      onClose();
    }
  }
</script>

<Modal {title} {onClose}>
  <p class="body">{body}</p>
  <div class="buttons">
    <button class="btn" onclick={onClose}>{t.cancel}</button>
    <!-- svelte-ignore a11y_autofocus -->
    <button class="btn primary" class:danger onclick={confirm} disabled={busy} autofocus>{confirmLabel}</button>
  </div>
</Modal>

<style>
  .danger {
    background: var(--danger);
    color: #fff;
  }
  .danger:hover {
    background: color-mix(in srgb, var(--danger) 85%, black);
  }
</style>
