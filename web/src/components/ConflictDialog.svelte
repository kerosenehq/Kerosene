<script lang="ts">
  // An upload whose name is taken: Replace (the old content becomes a
  // version), Keep both (" (1)"), or Skip, optionally for the rest.
  import type { ConflictChoice } from '../lib/uploads.svelte';
  import { t } from '../lib/strings';
  import Modal from './Modal.svelte';

  let {
    name,
    left,
    onChoose,
  }: { name: string; left: number; onChoose: (choice: ConflictChoice, all: boolean) => void } = $props();

  let all = $state(false);
</script>

<Modal title={t.conflictTitle} onClose={() => onChoose('skip', false)}>
  <p class="body">{t.conflictBody(name)}</p>
  <p class="hint">{t.conflictReplaceHint}</p>
  {#if left > 0}
    <label class="all">
      <input type="checkbox" bind:checked={all} />
      {t.conflictApplyAll(left)}
    </label>
  {/if}
  <div class="buttons">
    <button type="button" class="btn" data-choice="skip" onclick={() => onChoose('skip', all)}>{t.conflictSkip}</button>
    <button type="button" class="btn" data-choice="keep" onclick={() => onChoose('keep', all)}>{t.conflictKeepBoth}</button>
    <!-- svelte-ignore a11y_autofocus -->
    <button type="button" class="btn primary" data-choice="replace" autofocus onclick={() => onChoose('replace', all)}>
      {t.conflictReplace}
    </button>
  </div>
</Modal>

<style>
  .body {
    margin: 0;
    overflow-wrap: anywhere;
  }
  .hint {
    margin: 0;
    font-size: 13px;
    color: var(--muted);
  }
  .all {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 13px;
  }
  .buttons {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    flex-wrap: wrap;
  }
</style>
