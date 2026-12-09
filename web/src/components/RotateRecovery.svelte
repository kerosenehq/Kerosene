<script lang="ts">
  // Settings → New recovery phrase.
  // Proves the current password (plus WebAuthn PRF hardware factor when slot 6
  // is present), rotates the recovery slot and verifier inside the key worker,
  // displays the 24 words in a numbered grid with no copy button, checks 3
  // random words back, and wipes every word on close.
  import { onDestroy, onMount } from 'svelte';
  import { api } from '../lib/api';
  import { t } from '../lib/strings';
  import { toasts } from '../lib/toast.svelte';
  import { vault } from '../lib/vault';
  import { evaluateHardwareFactor } from '../lib/webauthn';
  import Modal from './Modal.svelte';

  let { onClose }: { onClose: () => void } = $props();

  type Step = 'auth' | 'show' | 'verify';
  let step = $state<Step>('auth');
  let current = $state('');
  let hwActive = $state(false);
  let busy = $state(false);
  let error = $state('');
  let words = $state<string[]>([]);
  let picks = $state<number[]>([]);
  let answers = $state<[string, string, string]>(['', '', '']);

  onMount(() => {
    void api
      .status()
      .then((s) => (hwActive = !!s.hw_factor))
      .catch(() => {});
  });

  function pickThree(): number[] {
    const idxs = Array.from({ length: 24 }, (_, i) => i);
    const rb = new Uint8Array(24);
    crypto.getRandomValues(rb);
    for (let i = 23; i > 0; i--) {
      const j = rb[i] % (i + 1);
      [idxs[i], idxs[j]] = [idxs[j], idxs[i]];
    }
    return idxs.slice(0, 3).sort((a, b) => a - b);
  }

  function wipeState() {
    current = '';
    if (words.length) words.fill('');
    words = [];
    picks = [];
    answers[0] = '';
    answers[1] = '';
    answers[2] = '';
    answers = ['', '', ''];
  }

  function handleClose() {
    wipeState();
    onClose();
  }

  onDestroy(wipeState);

  async function submitAuth(e: Event) {
    e.preventDefault();
    if (!current || busy) return;
    error = '';
    busy = true;
    let hwSecret: Uint8Array | null = null;
    try {
      const s = await api.status();
      if (!s.params) throw new Error('Vault parameters unavailable.');
      let res: { words: string[] };
      if (s.hw_factor) {
        hwSecret = await evaluateHardwareFactor(s.hw_factor);
        res = await vault.call<{ words: string[] }>('rotateRecovery', {
          params: s.params,
          current,
          currentHwSecret: hwSecret.slice(),
        });
      } else {
        res = await vault.call<{ words: string[] }>('rotateRecovery', {
          params: s.params,
          current,
        });
      }
      words = res.words;
      picks = pickThree();
      answers = ['', '', ''];
      step = 'show';
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
    } finally {
      hwSecret?.fill(0);
      current = '';
      busy = false;
    }
  }

  function submitVerify(e: Event) {
    e.preventDefault();
    const ok = picks.every((wordIdx, i) => answers[i].trim().toLowerCase() === words[wordIdx]);
    if (!ok) {
      answers = ['', '', ''];
      error = t.recoveryCheckMismatch;
      step = 'show';
      return;
    }
    toasts.show(t.recoveryRotatedToast, { ms: 7000 });
    handleClose();
  }
</script>

<Modal title={t.newRecoveryPhrase} onClose={handleClose}>
  {#if step === 'auth'}
    <form onsubmit={submitAuth}>
      <p class="muted">{t.rotateRecoveryIntro}</p>
      <label>
        {t.currentPassword}
        <input type="password" autocomplete="current-password" bind:value={current} disabled={busy} required />
      </label>
      {#if hwActive}<p class="muted">{t.hw2faRotateRecoveryHint}</p>{/if}
      {#if error}<p class="error" role="alert">{error}</p>{/if}
      <div class="buttons">
        <button type="button" class="btn" onclick={handleClose} disabled={busy}>{t.close}</button>
        <button type="submit" class="btn primary" disabled={busy || !current}>
          {busy ? t.rotatingRecovery : t.generateNewRecovery}
        </button>
      </div>
    </form>
  {:else if step === 'show'}
    <div class="box">
      <p class="warn">{t.recoveryActiveWarning}</p>
      {#if error}<p class="error" role="alert">{error}</p>{/if}
      <ol class="word-grid" aria-label={t.newRecoveryPhrase}>
        {#each words as word, i}
          <li class="word-cell" data-word-index={i + 1}>
            <span class="word-num">{i + 1}.</span>
            <span class="word-val">{word}</span>
          </li>
        {/each}
      </ol>
      <div class="buttons">
        <button type="button" class="btn" onclick={handleClose}>{t.close}</button>
        <button
          type="button"
          class="btn primary"
          onclick={() => {
            error = '';
            answers = ['', '', ''];
            step = 'verify';
          }}
        >
          {t.recoveryWrittenDown}
        </button>
      </div>
    </div>
  {:else}
    <form onsubmit={submitVerify} autocomplete="off">
      <p class="muted">{t.recoveryCheckIntro}</p>
      {#each picks as wordIdx, i}
        <label>
          {t.recoveryCheckWord(wordIdx + 1)}
          <input
            type="text"
            autocomplete="off"
            autocapitalize="none"
            spellcheck="false"
            data-check-word={wordIdx + 1}
            bind:value={answers[i]}
            required
          />
        </label>
      {/each}
      <div class="buttons">
        <button
          type="button"
          class="btn"
          onclick={() => {
            error = '';
            step = 'show';
          }}
        >
          {t.recoveryShowAgain}
        </button>
        <button type="submit" class="btn primary" disabled={answers.some((a) => !a.trim())}>
          {t.recoveryConfirm}
        </button>
      </div>
    </form>
  {/if}
</Modal>

<style>
  .box,
  form {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  label {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .muted {
    margin: 0;
    color: var(--muted);
  }
  .warn {
    color: var(--warn, #c80);
    margin: 0;
  }
  .error {
    color: var(--danger, #d33);
    margin: 0;
  }
  .word-grid {
    list-style: none;
    margin: 0;
    padding: 10px;
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 6px 10px;
    border-radius: 10px;
    background: var(--ground, rgba(128, 128, 128, 0.08));
    border: 1px solid var(--line-2, rgba(128, 128, 128, 0.2));
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 13px;
  }
  .word-cell {
    display: flex;
    align-items: baseline;
    gap: 6px;
    padding: 3px 6px;
  }
  .word-num {
    color: var(--ink-3, var(--muted));
    min-width: 24px;
    text-align: right;
    user-select: none;
  }
  .word-val {
    color: var(--ink);
    font-weight: 500;
  }
  .buttons {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
  @media (max-width: 520px) {
    .word-grid {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }
</style>
