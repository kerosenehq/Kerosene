<script lang="ts">
  // PDF viewer: pdf.js, loaded only when a PDF is opened, with WebAssembly
  // off (pdf.js 6 uses no eval; the CSP allows neither) and its decoders, CMaps and fonts
  // served from the app itself. Pages render as they scroll into view.
  import { onMount } from 'svelte';
  import { t } from '../lib/strings';

  let { url }: { url: string } = $props();

  let host: HTMLDivElement | undefined = $state();
  let pages = $state(0);
  let current = $state(1);
  let error = $state('');

  onMount(() => {
    let destroyed = false;
    let cleanup = () => {};
    (async () => {
      try {
        const pdfjs = await import('pdfjs-dist');
        const worker = (await import('pdfjs-dist/build/pdf.worker.min.mjs?url')).default;
        pdfjs.GlobalWorkerOptions.workerSrc = worker;
        const task = pdfjs.getDocument({
          url,
          useWasm: false,
          wasmUrl: '/pdfjs/',
          cMapUrl: '/pdfjs/cmaps/',
          cMapPacked: true,
          standardFontDataUrl: '/pdfjs/standard_fonts/',
          enableXfa: false,
          disableAutoFetch: true,
        });
        const doc = await task.promise;
        if (destroyed) {
          void task.destroy();
          return;
        }
        pages = doc.numPages;
        const first = await doc.getPage(1);
        const ratio = first.getViewport({ scale: 1 }).height / first.getViewport({ scale: 1 }).width;
        const width = () => Math.min(host!.clientWidth - 32, 760);
        const rendered = new Set<number>();
        const io = new IntersectionObserver(
          (entries) => {
            for (const e of entries) {
              const n = Number((e.target as HTMLElement).dataset.page);
              if (e.isIntersecting) current = n;
              if (!e.isIntersecting || rendered.has(n)) continue;
              rendered.add(n);
              void doc.getPage(n).then((page) => {
                const base = page.getViewport({ scale: 1 });
                const scale = (width() / base.width) * devicePixelRatio;
                const viewport = page.getViewport({ scale });
                const canvas = e.target as HTMLCanvasElement;
                canvas.width = viewport.width;
                canvas.height = viewport.height;
                canvas.style.height = `${viewport.height / devicePixelRatio}px`;
                return page.render({ canvas, viewport }).promise;
              });
            }
          },
          { root: host, rootMargin: '600px 0px' },
        );
        for (let n = 1; n <= doc.numPages; n++) {
          const c = document.createElement('canvas');
          c.dataset.page = String(n);
          c.style.width = `${width()}px`;
          c.style.height = `${width() * ratio}px`;
          host!.appendChild(c);
          io.observe(c);
        }
        cleanup = () => {
          io.disconnect();
          void task.destroy();
        };
      } catch (e) {
        error = e instanceof Error ? e.message : String(e);
      }
    })();
    return () => {
      destroyed = true;
      cleanup();
    };
  });
</script>

<div class="pdf v-pages" bind:this={host}>
  {#if error}<p class="note">{error}</p>{:else if !pages}<p class="note">{t.loading}</p>{/if}
</div>
{#if pages}<div class="counter">{t.page(current, pages)}</div>{/if}

<style>
  .pdf {
    width: 100%;
    height: 100%;
    overflow: auto;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 20px;
    padding: 0 16px 48px;
    scrollbar-width: thin;
  }
  .pdf :global(canvas) {
    background: #fff;
    border-radius: 3px;
    box-shadow: 0 20px 60px -20px rgba(0, 0, 0, 0.7);
    flex: none;
  }
  .note {
    color: #8a8f9a;
  }
  .counter {
    position: absolute;
    bottom: 18px;
    left: 50%;
    transform: translateX(-50%);
    padding: 6px 14px;
    border-radius: 999px;
    background: rgba(21, 22, 26, 0.88);
    box-shadow: 0 0 0 1px #24262c;
    color: #eceef2;
    font-size: 12.5px;
  }
</style>
