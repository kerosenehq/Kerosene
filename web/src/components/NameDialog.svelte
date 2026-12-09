<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { t } from '../lib/strings';
  import Modal from './Modal.svelte';

  let {
    title,
    initial = '',
    placeholder,
    submitLabel,
    onSubmit,
    onClose,
  }: {
    title: string;
    initial?: string;
    placeholder: string;
    submitLabel: string;
    onSubmit: (name: string) => Promise<string | null>;
    onClose: () => void;
  } = $props();

  let name = $state(untrack(() => initial));
  let error = $state('');
  let busy = $state(false);
  let input: HTMLInputElement | undefined = $state();

  onMount(() => {
    input?.focus();
    // Select the name without its extension, like a file manager.
    const dot = initial.lastIndexOf('.');
    input?.setSelectionRange(0, dot > 0 ? dot : initial.length);
  });

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    const n = name.trim();
    if (!n || busy) return;
    busy = true;
    error = (await onSubmit(n)) ?? '';
    busy = false;
    if (!error) onClose();
  }
</script>

<Modal {title} {onClose}>
  <form onsubmit={submit} class="form">
    <input class="field" bind:this={input} bind:value={name} {placeholder} maxlength="255" spellcheck="false" />
    {#if error}<p class="error" role="alert">{error}</p>{/if}
    <div class="buttons">
      <button type="button" class="btn" onclick={onClose}>{t.cancel}</button>
      <button type="submit" class="btn primary" disabled={!name.trim() || busy || name.trim() === initial}>{submitLabel}</button>
    </div>
  </form>
</Modal>

<style>
  .form {
    display: flex;
    flex-direction: column;
    gap: 14px;
  }
</style>
