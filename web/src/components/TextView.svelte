<script lang="ts">
  import { api, type Id } from '../lib/api';
  import { formatSize } from '../lib/format';
  import { t } from '../lib/strings';

  let { id, size }: { id: Id; size: number } = $props();

  const LIMIT = 2 * 1024 * 1024;
  let text = $state<string | null>(null);
  let error = $state('');

  $effect(() => {
    let stale = false;
    text = null;
    error = '';
    fetch(api.contentUrl(id), {
      headers: size > LIMIT ? { Range: `bytes=0-${LIMIT - 1}` } : {},
      credentials: 'same-origin',
      cache: 'no-store',
    })
      .then(async (r) => {
        if (!r.ok) throw new Error(r.statusText);
        const bytes = new Uint8Array(await r.arrayBuffer());
        if (!stale) text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
      })
      .catch((e) => {
        if (!stale) error = e instanceof Error ? e.message : String(e);
      });
    return () => {
      stale = true;
    };
  });
</script>

<div class="text">
  {#if error}
    <p class="note">{error}</p>
  {:else if text === null}
    <p class="note">{t.loading}</p>
  {:else}
    {#if size > LIMIT}<p class="note">{t.previewTruncated(formatSize(LIMIT))}</p>{/if}
    <pre class="v-text">{text}</pre>
  {/if}
</div>

<style>
  .text {
    width: min(760px, 100%);
    max-height: 100%;
    overflow: auto;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .v-text {
    width: 100%;
    margin: 0;
    padding: 32px 36px;
    border-radius: 12px;
    background: #15161a;
    color: #d9dce2;
    box-shadow: 0 0 0 1px #24262c;
    font: 13.5px/1.7 ui-monospace, 'SF Mono', 'JetBrains Mono', Menlo, Consolas, monospace;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }
  .note {
    margin: 0;
    color: #8a8f9a;
    text-align: center;
  }
  @media (max-width: 760px) {
    .v-text {
      border-radius: 0;
      padding: 20px;
      font-size: 12.5px;
    }
  }
</style>
