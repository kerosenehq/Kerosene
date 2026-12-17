<script lang="ts">
  import { formatSize, formatSpeed } from '../lib/format';
  import { t } from '../lib/strings';
  import { uploads, type Transfer } from '../lib/uploads.svelte';
  import Icon from './Icon.svelte';

  // The tray floats over the file list and Photos while uploads run: a drop
  // that lands on it must upload like one on the list, not vanish.
  let {
    ondragenter,
    ondragleave,
    ondragover,
    ondrop,
  }: {
    ondragenter?: (e: DragEvent) => void;
    ondragleave?: (e: DragEvent) => void;
    ondragover?: (e: DragEvent) => void;
    ondrop?: (e: DragEvent) => void;
  } = $props();

  let collapsed = $state(false);

  let items = $derived(uploads.items);
  let pending = $derived(items.filter((x) => x.status !== 'done').length);
  let totalBytes = $derived(items.reduce((a, x) => a + x.size, 0));
  let sentBytes = $derived(items.reduce((a, x) => a + x.sent, 0));
  let totalPct = $derived(totalBytes > 0 ? Math.min(100, (sentBytes / totalBytes) * 100) : items.length ? 100 : 0);
  let speed = $derived(items.reduce((a, x) => a + (x.status === 'uploading' ? x.speed : 0), 0));

  function metaText(x: Transfer): string {
    switch (x.status) {
      case 'queued':
        return t.statusQueued;
      case 'paused':
        return t.statusPaused;
      case 'waiting':
        return t.statusWaiting;
      case 'locked':
        return t.statusLocked;
      case 'failed':
        return t.statusFailed;
      default:
        return formatSize(x.size);
    }
  }
</script>

{#if items.length > 0}
  <section class="tray" class:collapsed aria-label={t.transfers} {ondragenter} {ondragleave} {ondragover} {ondrop}>
    <div class="tray-head-wrap">
      <button type="button" class="tray-head" onclick={() => (collapsed = !collapsed)} aria-expanded={!collapsed}>
        <span class="tray-ring" aria-hidden="true">
          <svg viewBox="0 0 36 36">
            <circle cx="18" cy="18" r="15" class="tr-track" />
            <circle cx="18" cy="18" r="15" class="tr-fill" pathLength="100" style:stroke-dasharray="{totalPct} 100" />
          </svg>
        </span>
        <span class="tray-title">
          <strong>{pending ? t.uploadingOf(pending, items.length) : t.uploadedCount(items.length)}</strong>
          <small>
            {#if pending}
              {t.encryptingInBrowser}{speed > 0 ? ` · ${formatSpeed(speed)}` : ''}
            {:else}
              {t.uploadsDone}
            {/if}
          </small>
        </span>
        <span class="tray-chev"><Icon name="chevronDown" size={18} /></span>
      </button>
      {#if !pending}
        <button type="button" class="tray-close" aria-label={t.close} onclick={() => uploads.clearFinished()}>
          <Icon name="x" size={16} />
        </button>
      {/if}
    </div>

    <ul class="tray-list">
      {#each items as x (x.key)}
        {@const pct = x.status === 'done' ? 100 : x.size ? Math.min(100, (x.sent / x.size) * 100) : 0}
        <li class={x.status}>
          <span class="fname" title={x.name}>{x.name}</span>
          <span class="fmeta">
            <span class="fstat" title={x.error || undefined}>{metaText(x)}</span>
            {#if x.status === 'uploading' || x.status === 'queued' || x.status === 'waiting'}
              <button type="button" class="fbtn" aria-label={t.pause} title={t.pause} onclick={() => uploads.pause(x)}>
                <Icon name="pause" size={14} />
              </button>
            {:else if x.status === 'paused' || x.status === 'locked'}
              <button type="button" class="fbtn" aria-label={t.resume} title={t.resume} onclick={() => uploads.resume(x)}>
                <Icon name="play" size={14} />
              </button>
            {:else if x.status === 'failed'}
              <button type="button" class="fbtn" aria-label={t.retry} title={t.retry} onclick={() => uploads.resume(x)}>
                <Icon name="retry" size={14} />
              </button>
            {/if}
            {#if x.status !== 'done'}
              <button type="button" class="fbtn" aria-label={t.cancel} title={t.cancel} onclick={() => uploads.cancel(x)}>
                <Icon name="x" size={14} />
              </button>
            {/if}
          </span>
          <span class="bar"><i style:width="{pct}%"></i></span>
        </li>
      {/each}
    </ul>
  </section>
{/if}

<style>
  .tray {
    position: fixed;
    right: 28px;
    bottom: 28px;
    z-index: 50;
    width: 360px;
    max-height: min(440px, 68vh);
    display: flex;
    flex-direction: column;
    background: var(--btn-bg);
    color: var(--btn-ink);
    border-radius: 20px;
    box-shadow: var(--shadow-pop);
    overflow: hidden;
    animation: rise 0.35s var(--ease);
  }
  @keyframes rise {
    from {
      opacity: 0;
      transform: translateY(14px) scale(0.995);
    }
  }
  .tray-head-wrap {
    display: flex;
    align-items: center;
    flex: none;
  }
  .tray-head {
    flex: 1;
    min-width: 0;
    display: flex;
    align-items: center;
    gap: 13px;
    padding: 13px 16px 13px 14px;
    text-align: left;
  }
  .tray-close {
    display: grid;
    place-items: center;
    width: 32px;
    height: 32px;
    margin-right: 10px;
    border-radius: 999px;
    opacity: 0.7;
    transition: opacity 0.15s, background 0.15s;
  }
  .tray-close:hover {
    opacity: 1;
    background: color-mix(in srgb, var(--btn-ink) 14%, transparent);
  }
  .tray-ring svg {
    width: 36px;
    height: 36px;
    display: block;
    transform: rotate(-90deg);
  }
  .tr-track {
    fill: none;
    stroke: color-mix(in srgb, var(--btn-ink) 18%, transparent);
    stroke-width: 3;
  }
  .tr-fill {
    fill: none;
    stroke: var(--btn-ink);
    stroke-width: 3;
    stroke-linecap: round;
    transition: stroke-dasharray 0.3s;
  }
  .tray-title {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
  }
  .tray-title strong {
    font-weight: 600;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .tray-title small {
    opacity: 0.6;
    font-size: 12.5px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .tray-chev {
    display: grid;
    place-items: center;
    transition: transform 0.2s;
    opacity: 0.7;
  }
  .tray.collapsed .tray-chev {
    transform: rotate(180deg);
  }
  .tray.collapsed .tray-list {
    display: none;
  }
  .tray-list {
    list-style: none;
    margin: 0;
    padding: 0 16px 14px;
    display: flex;
    flex-direction: column;
    gap: 12px;
    overflow-y: auto;
  }
  .tray-list li {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    align-items: center;
    gap: 6px 12px;
    font-size: 13px;
  }
  .fname {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .fmeta {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .fstat {
    opacity: 0.6;
    white-space: nowrap;
  }
  li.failed .fstat {
    color: #ff8e92;
    opacity: 1;
  }
  .fbtn {
    display: grid;
    place-items: center;
    width: 22px;
    height: 22px;
    border-radius: 999px;
    opacity: 0.7;
  }
  .fbtn:hover {
    opacity: 1;
    background: color-mix(in srgb, var(--btn-ink) 16%, transparent);
  }
  .tray-list .bar {
    grid-column: 1 / -1;
    height: 3px;
    border-radius: 3px;
    background: color-mix(in srgb, var(--btn-ink) 16%, transparent);
    overflow: hidden;
  }
  .tray-list .bar i {
    display: block;
    height: 100%;
    background: var(--btn-ink);
    border-radius: 3px;
    transition: width 0.3s;
  }
  li.paused .bar i {
    opacity: 0.45;
  }

  @media (max-width: 760px) {
    .tray {
      left: 10px;
      right: 10px;
      bottom: calc(96px + env(safe-area-inset-bottom));
      width: auto;
    }
  }
</style>
