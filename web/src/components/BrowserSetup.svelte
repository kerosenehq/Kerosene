<script lang="ts">
  // First-run browser vault setup (when GET /api/status returns setup: true).
  // Checks the CA fingerprint, validates the one-time setup code, builds the
  // vault header + initial roots inside the WebAssembly key worker at the full
  // Argon2id cost, posts them atomically to /api/setup, unlocks, and requires
  // the user to confirm 3 words of the 24-word recovery phrase before entering.
  import { onDestroy, onMount } from 'svelte';
  import { api, ApiError } from '../lib/api';
  import { sha256Hex } from '../lib/sha256';
  import { t } from '../lib/strings';
  import { vault } from '../lib/vault';
  import Logo from './Logo.svelte';

  let {
    version = '',
    onComplete,
  }: {
    version?: string;
    onComplete: () => Promise<void> | void;
  } = $props();

  type Step = 'code' | 'password' | 'recovery-show' | 'recovery-verify';
  let step = $state<Step>('code');

  const frag = new URLSearchParams(location.hash.slice(1));
  const expectedFp = (frag.get('fp') ?? '').toLowerCase().replace(/[^0-9a-f]/g, '');
  const initialCode = (frag.get('code') ?? '').trim();

  let fpStatus = $state<'checking' | 'match' | 'mismatch' | 'manual' | 'failed'>('checking');
  let actualFp = $state('');

  let code = $state(initialCode);
  let password = $state('');
  let repeat = $state('');
  let generated = $state('');
  let weak = $state<{ bits: number; aim: number } | null>(null);
  let keepWeak = $state(false);

  let words = $state<string[]>([]);
  let picks = $state<number[]>([]);
  let answers = $state<[string, string, string]>(['', '', '']);

  let busy = $state(false);
  let error = $state('');
  let alreadyCreated = $state(false);

  const pretty = (hex: string) => hex.toUpperCase().match(/../g)?.join(':') ?? '';
  let trustHref = $derived(actualFp ? `/setup#fp=${actualFp}` : '/setup');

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

  function wipeSecrets() {
    code = '';
    password = '';
    repeat = '';
    generated = '';
    if (words.length) words.fill('');
    words = [];
    picks = [];
    answers[0] = '';
    answers[1] = '';
    answers[2] = '';
    answers = ['', '', ''];
  }

  onDestroy(wipeSecrets);

  onMount(async () => {
    // Scrub the setup code from the URL bar and history immediately.
    if (location.hash) {
      try {
        history.replaceState(null, '', location.pathname + location.search);
      } catch {
        /* ignore */
      }
    }
    try {
      const pem = await (await fetch('/ca.crt', { cache: 'no-store' })).text();
      const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
      const der = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
      actualFp = await sha256Hex(der);
      fpStatus = !expectedFp ? 'manual' : actualFp === expectedFp ? 'match' : 'mismatch';
    } catch {
      fpStatus = 'failed';
    }
  });

  $effect(() => {
    const pw = password;
    if (!pw) {
      weak = null;
      return;
    }
    void vault
      .call<{ bits: number; weakBelow: number }>('passwordBits', { password: pw })
      .then((r) => {
        if (pw === password) weak = r.bits < r.weakBelow ? { bits: r.bits, aim: r.weakBelow } : null;
      })
      .catch(() => {});
  });

  async function generatePassphrase() {
    const r = await vault.call<{ passphrase: string }>('passphrase');
    generated = r.passphrase;
    password = r.passphrase;
    repeat = '';
    keepWeak = false;
  }

  async function submitCode(e: Event) {
    e.preventDefault();
    if (busy || fpStatus === 'mismatch' || !code.trim()) return;
    error = '';
    alreadyCreated = false;
    busy = true;
    try {
      await api.checkSetupCode(code.trim());
      step = 'password';
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 401) error = t.browserSetupWrongCode;
        else if (err.status === 429) error = t.browserSetupTooManyAttempts;
        else if (err.status === 404) {
          alreadyCreated = true;
          error = t.browserSetupAlreadyCreated;
        } else if (err.message.includes('invalid setup code')) error = t.browserSetupInvalidCode;
        else error = err.message;
      } else {
        error = err instanceof Error ? err.message : String(err);
      }
    } finally {
      busy = false;
    }
  }

  async function submitPassword(e: Event) {
    e.preventDefault();
    if (busy) return;
    error = '';
    alreadyCreated = false;
    if (password !== repeat) {
      error = t.browserSetupPasswordsDiffer;
      return;
    }
    if (weak && !keepWeak) return;
    busy = true;
    try {
      const res = await api.setupVault(code.trim(), password);
      code = '';
      password = '';
      repeat = '';
      generated = '';
      words = res.words;
      picks = pickThree();
      answers = ['', '', ''];
      step = 'recovery-show';
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 401) {
          error = t.browserSetupWrongCode;
          step = 'code';
        } else if (err.status === 429) {
          error = t.browserSetupTooManyAttempts;
          step = 'code';
        } else if (err.status === 404) {
          alreadyCreated = true;
          error = t.browserSetupAlreadyCreated;
        } else {
          error = err.message;
        }
      } else {
        error = err instanceof Error ? err.message : String(err);
      }
    } finally {
      busy = false;
    }
  }

  async function submitVerify(e: Event) {
    e.preventDefault();
    if (busy) return;
    const ok = picks.every((wordIdx, i) => answers[i].trim().toLowerCase() === words[wordIdx]);
    if (!ok) {
      answers = ['', '', ''];
      error = t.recoveryCheckMismatch;
      step = 'recovery-show';
      return;
    }
    busy = true;
    wipeSecrets();
    try {
      await onComplete();
    } finally {
      busy = false;
    }
  }
</script>

<div class="setup-page">
  <div class="setup">
    <header>
      <Logo width={40} small />
      {#if version}<span class="ver">v{version}</span>{/if}
    </header>

    {#if step === 'code'}
      <h1>{t.browserSetupTitle}</h1>
      <p class="intro">{t.browserSetupIntro}</p>

      <div class="check {fpStatus}" role="status">
        {#if fpStatus === 'checking'}{t.setupChecking}
        {:else if fpStatus === 'match'}✓ {t.setupMatch}
        {:else if fpStatus === 'mismatch'}✕ {t.setupMismatch}
        {:else if fpStatus === 'manual'}{t.browserSetupManualFp}
        {:else}{t.setupFailed}{/if}
      </div>
      {#if actualFp}
        <p class="fp"><span>{t.fingerprint}</span><code>{pretty(actualFp)}</code></p>
      {/if}
      <p class="trust-hint"><a href={trustHref}>{t.browserSetupTrustLink}</a></p>

      <form onsubmit={submitCode} autocomplete="off">
        <label>
          {t.browserSetupCodeLabel}
          <input
            type="text"
            autocomplete="off"
            autocapitalize="characters"
            spellcheck="false"
            placeholder="XXXXX-XXXXX-XXXXX-XXXXX-XXXXXX"
            data-testid="setup-code-input"
            bind:value={code}
            disabled={busy || fpStatus === 'mismatch'}
            required
          />
        </label>
        <p class="muted hint">
          <!-- Commands go in <code> so the "--" in "--rm" is not drawn as a dash by the UI font. -->
          {#each t.browserSetupCodeHint.split('`') as part, i}{#if i % 2}<code>{part}</code>{:else}{part}{/if}{/each}
        </p>
        {#if error}<p class="error" role="alert">{error}</p>{/if}
        <div class="buttons">
          {#if alreadyCreated}
            <button type="button" class="btn primary" onclick={() => location.reload()}>{t.browserSetupReload}</button>
          {:else}
            <button
              type="submit"
              class="btn primary"
              data-testid="setup-code-submit"
              disabled={busy || fpStatus === 'mismatch' || !code.trim()}
            >
              {busy ? t.browserSetupCheckingCode : t.browserSetupContinue}
            </button>
          {/if}
        </div>
      </form>
    {:else if step === 'password'}
      <h1>{t.browserSetupTitle}</h1>
      <form onsubmit={submitPassword}>
        <label>
          {t.browserSetupPasswordLabel}
          <input
            type={generated ? 'text' : 'password'}
            autocomplete="new-password"
            data-testid="setup-password"
            bind:value={password}
            disabled={busy}
            required
          />
        </label>
        <button
          type="button"
          class="btn"
          data-testid="setup-generate-passphrase"
          onclick={generatePassphrase}
          disabled={busy}
        >
          {t.generatePassphrase}
        </button>
        {#if generated}<p class="muted">{t.passphraseHint}</p>{/if}
        <label>
          {t.browserSetupRepeatPassword}
          <input
            type="password"
            autocomplete="new-password"
            data-testid="setup-password-repeat"
            bind:value={repeat}
            disabled={busy}
            required
          />
        </label>
        {#if weak}
          <p class="warn">{t.weakPassword(weak.bits, weak.aim)}</p>
          <label class="check-row">
            <input type="checkbox" data-testid="setup-keep-weak" bind:checked={keepWeak} disabled={busy} />
            {t.keepWeak}
          </label>
        {/if}
        {#if busy}<p class="muted" role="status">{t.browserSetupCreating}</p>{/if}
        {#if error}<p class="error" role="alert">{error}</p>{/if}
        <div class="buttons">
          {#if alreadyCreated}
            <button type="button" class="btn primary" onclick={() => location.reload()}>{t.browserSetupReload}</button>
          {:else}
            <button
              type="button"
              class="btn"
              onclick={() => {
                error = '';
                step = 'code';
              }}
              disabled={busy}
            >
              {t.back}
            </button>
            <button
              type="submit"
              class="btn primary"
              data-testid="setup-create-submit"
              disabled={busy || !password || !repeat || (weak !== null && !keepWeak)}
            >
              {busy ? t.browserSetupCreatingShort : t.browserSetupCreate}
            </button>
          {/if}
        </div>
      </form>
    {:else if step === 'recovery-show'}
      <h1>{t.browserSetupRecoveryTitle}</h1>
      <div class="box">
        <p class="warn">{t.browserSetupRecoveryWarning}</p>
        {#if error}<p class="error" role="alert">{error}</p>{/if}
        <ol class="word-grid" aria-label={t.recoveryPhrase}>
          {#each words as word, i}
            <li class="word-cell" data-word-index={i + 1}>
              <span class="word-num">{i + 1}.</span>
              <span class="word-val">{word}</span>
            </li>
          {/each}
        </ol>
        <div class="buttons">
          <button
            type="button"
            class="btn primary"
            data-testid="setup-recovery-written"
            onclick={() => {
              error = '';
              answers = ['', '', ''];
              step = 'recovery-verify';
            }}
          >
            {t.recoveryWrittenDown}
          </button>
        </div>
      </div>
    {:else}
      <h1>{t.browserSetupRecoveryTitle}</h1>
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
              disabled={busy}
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
              step = 'recovery-show';
            }}
            disabled={busy}
          >
            {t.recoveryShowAgain}
          </button>
          <button
            type="submit"
            class="btn primary"
            data-testid="setup-recovery-confirm"
            disabled={busy || answers.some((a) => !a.trim())}
          >
            {t.browserSetupOpenVault}
          </button>
        </div>
      </form>
    {/if}
  </div>
</div>

<style>
  .setup-page {
    height: 100%;
    overflow: auto;
    padding: 32px 16px 48px;
    background: var(--ground);
  }
  .setup {
    max-width: 560px;
    margin: 0 auto;
    padding: 32px 32px 36px;
    background: var(--sheet);
    border-radius: var(--r-sheet);
    box-shadow: var(--shadow-sheet);
  }
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 20px;
  }
  .ver {
    font-size: 12.5px;
    color: var(--ink-3);
  }
  h1 {
    font-size: 26px;
    font-weight: 600;
    letter-spacing: -0.025em;
    margin: 0 0 10px;
  }
  .intro {
    color: var(--ink-2);
    line-height: 1.5;
    margin: 0 0 16px;
  }
  .check {
    border-radius: 14px;
    padding: 14px 16px;
    margin: 0 0 10px;
    background: var(--hover);
    line-height: 1.45;
  }
  .check.match {
    background: color-mix(in srgb, var(--ok) 15%, var(--hover));
  }
  .check.mismatch,
  .check.failed {
    background: color-mix(in srgb, var(--danger) 18%, var(--hover));
    color: var(--danger);
    font-weight: 600;
  }
  .fp {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 13px;
    color: var(--ink-3);
    margin: 0 0 8px;
  }
  .fp code {
    word-break: break-all;
    color: var(--ink);
  }
  .trust-hint {
    margin: 0 0 18px;
    font-size: 13px;
  }
  .trust-hint a {
    color: var(--ink-2);
  }
  .box,
  form {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  label {
    display: flex;
    flex-direction: column;
    gap: 6px;
    font-size: 14px;
    font-weight: 500;
  }
  label.check-row {
    flex-direction: row;
    align-items: center;
    gap: 8px;
    font-weight: 400;
  }
  input[type='text'],
  input[type='password'] {
    font: inherit;
    padding: 10px 12px;
    border-radius: 10px;
    border: 1px solid var(--line);
    background: var(--ground);
    color: var(--ink);
  }
  .muted {
    margin: 0;
    color: var(--ink-3);
    font-size: 13px;
    line-height: 1.45;
  }
  .warn {
    color: var(--warn, #c80);
    margin: 0;
    line-height: 1.45;
  }
  .error {
    color: var(--danger, #d33);
    margin: 0;
    line-height: 1.45;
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
    margin-top: 6px;
  }
  @media (max-width: 520px) {
    .word-grid {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }
  .hint code {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 0.92em;
    font-variant-ligatures: none;
  }
</style>
