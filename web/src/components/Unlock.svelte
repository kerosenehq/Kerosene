<script lang="ts">
  import { api, ApiError, type HwFactorPublic } from '../lib/api';
  import { t } from '../lib/strings';
  import { evaluateHardwareFactor } from '../lib/webauthn';
  import logoFull from '../assets/logo.png';
  import Icon from './Icon.svelte';

  let {
    onUnlocked,
    notice = '',
    params,
    hwFactor = null,
    version = '',
  }: {
    onUnlocked: () => void;
    notice?: string;
    params: string | null;
    hwFactor?: HwFactorPublic | null;
    version?: string;
  } = $props();

  type Stage = 'idle' | 'deriving' | 'opened' | 'leaving';

  let password = $state('');
  let recoveryMode = $state(false);
  let recoveryPhrase = $state('');
  let stage = $state<Stage>('idle');
  let error = $state('');
  /** The underlying message, as a tooltip on the error. */
  let detail = $state('');
  let statusText = $state('');
  let statusSwapping = $state(false);
  let swapTimer: ReturnType<typeof setTimeout> | null = null;
  let pwInput: HTMLInputElement | undefined = $state();
  let recoveryInput: HTMLTextAreaElement | undefined = $state();

  const reducedMotion = () => typeof matchMedia === 'function' && matchMedia('(prefers-reduced-motion: reduce)').matches;
  const wait = (ms: number) => (reducedMotion() ? Promise.resolve() : new Promise<void>((r) => setTimeout(r, ms)));

  function setStatus(next: string, immediate = false) {
    if (swapTimer) {
      clearTimeout(swapTimer);
      swapTimer = null;
    }
    if (immediate || reducedMotion()) {
      statusSwapping = false;
      statusText = next;
      return;
    }
    statusSwapping = true;
    swapTimer = setTimeout(() => {
      swapTimer = null;
      statusText = next;
      statusSwapping = false;
    }, 180);
  }

  let displayStatus = $derived(error || statusText || notice || t.unlockHint);

  async function submit(e?: Event) {
    e?.preventDefault();
    if (stage !== 'idle') return;
    if (recoveryMode ? !recoveryPhrase.trim() : !password) return;
    stage = 'deriving';
    error = '';
    detail = '';
    let hwSecret: Uint8Array | undefined;
    try {
      if (!params) throw new ApiError(409, 'no parameters');
      if (recoveryMode) {
        setStatus(t.unlockStatusChecking);
        await api.unlockRecovery(recoveryPhrase, params);
        recoveryPhrase = '';
      } else {
        if (hwFactor) {
          setStatus(t.hw2faWaitingKey);
          hwSecret = await evaluateHardwareFactor(hwFactor);
        }
        setStatus(t.unlockStatusDeriving);
        const stateTimer = setTimeout(() => {
          if (stage === 'deriving') setStatus(t.unlockStatusChecking);
        }, 1100);
        try {
          await api.unlock(password, params, hwSecret);
        } finally {
          clearTimeout(stateTimer);
        }
        password = '';
      }
      stage = 'opened';
      setStatus(t.unlockStatusDone);
      await wait(550);
      stage = 'leaving';
      await wait(460);
      onUnlocked();
    } catch (err) {
      stage = 'idle';
      statusText = '';
      statusSwapping = false;
      const status = err instanceof ApiError ? err.status : 0;
      detail = err instanceof Error ? err.message : String(err);
      if (status === 401) error = recoveryMode ? t.wrongRecoveryPhrase : t.wrongPassword;
      else if (status === 495) error = t.untrustedCertificate;
      else if (status === 429) error = t.tooManyAttempts(60);
      else if (status === 502) error = t.tampered;
      else error = `${t.unlockFailed} ${err instanceof Error ? err.message : ''}`.trim();
    } finally {
      hwSecret?.fill(0);
    }
  }

  function onRecoveryClick() {
    if (stage !== 'idle') return;
    error = '';
    password = '';
    recoveryPhrase = '';
    recoveryMode = !recoveryMode;
    if (recoveryMode) {
      setStatus(t.recoveryPhraseHint, true);
      queueMicrotask(() => recoveryInput?.focus());
    } else {
      setStatus('', true);
      queueMicrotask(() => pwInput?.focus());
    }
  }
</script>

<main
  class="screen unlock"
  class:deriving={stage !== 'idle'}
  class:opened={stage === 'opened' || stage === 'leaving'}
  class:leaving={stage === 'leaving'}
>
  <form class="unlock-card" onsubmit={submit} autocomplete="off">
    <div class="emblem" class:spin={stage === 'deriving'} aria-hidden="true">
      <img src={logoFull} alt="" width="640" height="367" />
      <span class="sheen"></span>
    </div>

    <h1 class="unlock-word">{t.appName}</h1>
    <p class="unlock-host">{t.unlockTagline}</p>

    {#if recoveryMode}
      <label class="pw pw-recovery">
        <span class="sr">{t.recoveryPhrase}</span>
        <textarea
          bind:this={recoveryInput}
          bind:value={recoveryPhrase}
          placeholder={t.recoveryPlaceholder}
          autocomplete="off"
          autocapitalize="none"
          spellcheck="false"
          rows="3"
          disabled={stage !== 'idle'}
          onkeydown={(e) => {
            if (e.key === 'Enter' && !e.shiftKey) {
              e.preventDefault();
              void submit();
            }
          }}
        ></textarea>
        <button class="pw-go unlock" type="submit" aria-label={t.unlock} disabled={stage !== 'idle' || !recoveryPhrase.trim()}>
          <span class="go-arrow"><Icon name="arrowRight" size={20} stroke={2} /></span>
          <svg class="go-ring" class:spinner={stage === 'deriving'} viewBox="0 0 44 44" aria-hidden="true">
            <circle class="trk" cx="22" cy="22" r="15" />
            <circle class="arc" cx="22" cy="22" r="15" pathLength="100" />
          </svg>
          <svg class="go-check" viewBox="0 0 24 24" aria-hidden="true">
            <path d="m6 12.5 4 4 8-9" pathLength="1" />
          </svg>
        </button>
      </label>
    {:else}
      <label class="pw">
        <span class="sr">{t.password}</span>
        <!-- svelte-ignore a11y_autofocus -->
        <input
          bind:this={pwInput}
          type="password"
          bind:value={password}
          placeholder={t.password}
          autocomplete="current-password"
          autofocus
          disabled={stage !== 'idle'}
        />
        <button class="pw-go unlock" type="submit" aria-label={t.unlock} disabled={stage !== 'idle' || !password}>
          <span class="go-arrow"><Icon name="arrowRight" size={20} stroke={2} /></span>
          <svg class="go-ring" class:spinner={stage === 'deriving'} viewBox="0 0 44 44" aria-hidden="true">
            <circle class="trk" cx="22" cy="22" r="15" />
            <circle class="arc" cx="22" cy="22" r="15" pathLength="100" />
          </svg>
          <svg class="go-check" viewBox="0 0 24 24" aria-hidden="true">
            <path d="m6 12.5 4 4 8-9" pathLength="1" />
          </svg>
        </button>
      </label>
    {/if}

    <p
      class="unlock-status"
      class:swap={statusSwapping}
      class:error={!!error}
      aria-live="polite"
      role={error ? 'alert' : undefined}
      title={error ? detail : undefined}
    >
      {displayStatus}
    </p>

    {#if hwFactor && !recoveryMode}
      <p class="hw-badge"><Icon name="key" size={15} /><span>{t.hw2faRequiredBadge}</span></p>
    {/if}

    <div class="unlock-alt">
      <button type="button" class="link" onclick={onRecoveryClick}>
        {recoveryMode ? t.useVaultPassword : t.recoveryPhrase}
      </button>
    </div>
  </form>

  {#if version}
    <p class="unlock-foot">{t.versionLine(version)}</p>
  {/if}
</main>

<style>
  .screen {
    height: 100vh;
    height: 100dvh;
  }
  .unlock {
    display: grid;
    place-items: center;
    position: relative;
    background:
      radial-gradient(ellipse 70% 55% at 50% 42%, var(--sheet) 0%, transparent 70%),
      var(--ground);
  }
  .unlock-card {
    width: min(380px, calc(100vw - 32px));
    display: flex;
    flex-direction: column;
    align-items: center;
  }
  .emblem {
    position: relative;
    width: 260px;
    margin-bottom: 14px;
    transition: transform 0.9s var(--ease);
  }
  .emblem img {
    display: block;
    width: 100%;
    height: auto;
    filter: drop-shadow(0 22px 26px rgba(20, 21, 26, 0.2));
  }
  :global(:root[data-theme='dark']) .emblem img {
    filter: drop-shadow(0 0 1px rgba(255, 255, 255, 0.35)) drop-shadow(0 0 40px rgba(160, 170, 190, 0.12));
  }
  .sheen {
    position: absolute;
    inset: 0;
    pointer-events: none;
    -webkit-mask: url('../assets/logo.png') center / 100% 100% no-repeat;
    mask: url('../assets/logo.png') center / 100% 100% no-repeat;
    background: linear-gradient(
        105deg,
        transparent 40%,
        rgba(255, 255, 255, 0.45) 48.5%,
        rgba(255, 255, 255, 0.85) 50%,
        rgba(255, 255, 255, 0.45) 51.5%,
        transparent 60%
      )
      no-repeat;
    background-size: 250% 100%;
    background-position: 160% 0;
    opacity: 0;
  }
  .emblem.spin .sheen {
    opacity: 1;
    animation: sheen 1.25s cubic-bezier(0.45, 0, 0.25, 1) infinite;
  }
  @keyframes sheen {
    from {
      background-position: 160% 0;
    }
    to {
      background-position: -60% 0;
    }
  }

  .unlock-word {
    margin: 6px 0 0;
    font-size: 38px;
    line-height: 1;
    font-weight: 600;
    letter-spacing: -0.035em;
  }
  .unlock-host {
    margin: 10px 0 30px;
    color: var(--ink-3);
    text-align: center;
    text-wrap: balance;
  }

  .pw {
    display: flex;
    align-items: center;
    width: 100%;
    height: 56px;
    padding: 0 6px 0 20px;
    background: var(--sheet);
    border-radius: 999px;
    box-shadow:
      0 0 0 1px var(--line-2),
      0 10px 30px -18px rgba(20, 21, 26, 0.35);
    transition:
      box-shadow 0.45s,
      background 0.45s,
      width 0.6s var(--ease),
      padding 0.6s var(--ease);
  }
  .pw:focus-within {
    box-shadow:
      0 0 0 1.5px var(--ink),
      0 10px 30px -18px rgba(20, 21, 26, 0.35);
  }
  .pw input {
    flex: 1;
    min-width: 0;
    border: 0;
    outline: 0;
    background: none;
    font-size: 16px;
    letter-spacing: 0.06em;
    color: var(--ink);
    transition: opacity 0.25s, filter 0.25s;
  }
  .pw input::placeholder,
  .pw textarea::placeholder {
    letter-spacing: 0;
    color: var(--ink-3);
  }
  .pw-recovery {
    height: auto;
    padding: 10px 8px 10px 18px;
    border-radius: 22px;
    gap: 8px;
  }
  .pw textarea {
    flex: 1;
    min-width: 0;
    border: 0;
    outline: 0;
    background: none;
    resize: none;
    font: inherit;
    font-size: 14px;
    line-height: 1.4;
    color: var(--ink);
    transition: opacity 0.25s, filter 0.25s;
  }
  .unlock.deriving .pw textarea {
    opacity: 0;
    filter: blur(6px);
  }
  .pw-go {
    position: relative;
    flex: none;
    display: grid;
    place-items: center;
    width: 44px;
    height: 44px;
    border-radius: 999px;
    background: var(--btn-bg);
    color: var(--btn-ink);
    transition: background 0.15s, transform 0.25s var(--ease);
  }
  .pw-go > * {
    grid-area: 1 / 1;
  }
  .pw-go:hover:not(:disabled) {
    background: var(--btn-hover);
  }
  .pw-go:active:not(:disabled) {
    transform: scale(0.94);
  }
  .pw-go:disabled {
    cursor: default;
  }
  .go-arrow {
    display: grid;
    place-items: center;
    transition: opacity 0.2s, transform 0.35s var(--ease);
  }
  .go-ring {
    width: 44px;
    height: 44px;
    opacity: 0;
    transition: opacity 0.3s;
  }
  .go-ring circle {
    fill: none;
    stroke: currentColor;
    stroke-width: 2.2;
    stroke-linecap: round;
  }
  .go-ring .trk {
    opacity: 0.22;
  }
  .go-ring .arc {
    stroke-dasharray: 30 100;
  }
  .go-check {
    width: 22px;
    height: 22px;
    fill: none;
    stroke: currentColor;
    stroke-width: 2.4;
    stroke-linecap: round;
    stroke-linejoin: round;
  }
  .go-check path {
    stroke-dasharray: 1;
    stroke-dashoffset: 1;
  }

  .unlock-status {
    width: 100%;
    min-height: 42px;
    margin: 14px 8px 0;
    text-align: center;
    color: var(--ink-2);
    font-size: 13.5px;
    text-wrap: balance;
    transition: opacity 0.22s, filter 0.22s, transform 0.22s var(--ease);
  }
  .unlock-status.swap {
    opacity: 0;
    filter: blur(4px);
    transform: translateY(3px);
  }
  .unlock-status.error {
    color: var(--danger);
    font-weight: 500;
  }

  .hw-badge {
    margin: 2px 0 4px;
    padding: 5px 12px;
    border-radius: 999px;
    background: var(--select);
    color: var(--ink);
    font-size: 12.5px;
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    transition: opacity 0.3s;
  }

  .unlock-alt {
    display: flex;
    gap: 18px;
    margin-top: 10px;
    font-size: 13.5px;
    transition: opacity 0.3s;
  }
  .unlock-foot {
    position: absolute;
    bottom: 28px;
    margin: 0;
    color: var(--ink-3);
    font-size: 12.5px;
    text-align: center;
    padding: 0 16px;
    transition: opacity 0.3s;
  }

  /* Sequence: deriving -> opened -> leaving */
  .unlock.deriving .pw {
    width: 56px;
    padding: 0 6px;
    background: transparent;
    box-shadow:
      0 0 0 1px transparent,
      0 10px 30px -18px transparent;
  }
  .unlock.deriving .pw input {
    opacity: 0;
    filter: blur(6px);
  }
  .unlock.deriving .go-arrow {
    opacity: 0;
    transform: translateX(8px);
  }
  .unlock.deriving .go-ring {
    opacity: 1;
    animation: ring 0.9s linear infinite;
  }
  .unlock.deriving .go-ring .arc {
    animation: arc 1.6s var(--ease) infinite;
  }
  @keyframes ring {
    to {
      transform: rotate(360deg);
    }
  }
  @keyframes arc {
    0% {
      stroke-dasharray: 22 100;
    }
    50% {
      stroke-dasharray: 66 100;
    }
    100% {
      stroke-dasharray: 22 100;
      stroke-dashoffset: -100;
    }
  }
  .unlock.deriving .unlock-alt,
  .unlock.deriving .unlock-foot,
  .unlock.deriving .hw-badge {
    opacity: 0;
    pointer-events: none;
  }
  .unlock.deriving .emblem {
    transform: translateY(-6px) scale(1.03);
  }

  .unlock.opened .go-ring {
    opacity: 0;
  }
  .unlock.opened .go-check path {
    stroke-dashoffset: 0;
    transition: stroke-dashoffset 0.45s 0.1s var(--ease);
  }
  .unlock.opened .pw-go {
    transform: scale(1.08);
  }

  .unlock.leaving .unlock-card {
    animation: dissolve 0.55s var(--ease) forwards;
  }
  @keyframes dissolve {
    to {
      opacity: 0;
      filter: blur(12px);
      transform: scale(1.05);
    }
  }

  @media (max-width: 760px) {
    .emblem {
      width: 220px;
    }
    .unlock-foot {
      bottom: 24px;
    }
  }
</style>
