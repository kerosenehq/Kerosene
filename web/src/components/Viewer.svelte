<script lang="ts">
  import { tick, untrack, type Snippet } from 'svelte';
  import { api, startDownload, type Id, type NodeItem } from '../lib/api';
  import { browserDraws, fileKindLabel, fileType, formatDate, formatSize } from '../lib/format';
  import { typeIcon } from '../lib/icons';
  import { makeMedia } from '../lib/media';
  import { t } from '../lib/strings';
  import { vault } from '../lib/vault';
  import Icon from './Icon.svelte';
  import PdfView from './PdfView.svelte';
  import TextView from './TextView.svelte';

  export type ViewerFile = NodeItem & { favorite?: boolean; width?: number | null; height?: number | null };

  let {
    files: initial,
    index: start,
    isPhoto = false,
    onClose,
    onTrash,
    onFavorite,
    onAddToAlbum,
    details,
  }: {
    files: ViewerFile[];
    index: number;
    isPhoto?: boolean;
    onClose: () => void;
    onTrash?: (item: ViewerFile) => Promise<boolean>;
    onFavorite?: (id: Id, favorite: boolean) => Promise<boolean>;
    onAddToAlbum?: (id: Id) => void;
    /** The details panel for the shown file, beside the image: the file,
     * whether the panel is open, and a function that closes it. */
    details?: Snippet<[ViewerFile, boolean, () => void]>;
  } = $props();

  let detailsOpen = $state(false);

  let files = $state(untrack(() => [...initial]));
  let index = $state(untrack(() => start));
  let item = $derived(files[index]);
  let itemId = $derived(item.id);
  let type = $derived(fileType(item.name, item.kind));
  let isCsv = $derived(item.name.toLowerCase().endsWith('.csv'));
  let zoom = $state<number | null>(null);
  let natural = $state({ w: 0, h: 0 });
  let loadedOrig = $state<{ w: number; h: number } | null>(null);

  type ImgStage = 'preview' | 'thumb' | 'original' | 'blob';
  let imgStage = $state<ImgStage>('original');
  let imgBlobUrl = $state<string | null>(null);
  let imgDecoding = $state(false);
  let imgFailed = $state(false);
  let videoFailed = $state(false);
  let videoPosterUrl = $state<string | null>(null);
  let videoDecoding = $state(false);
  let decodeToken = 0;

  // CSV spreadsheet preview state
  let csvRows = $state<string[][] | null>(null);
  let csvError = $state('');

  // Audio player state
  let audioEl: HTMLAudioElement | undefined = $state();
  let audioPlaying = $state(false);
  let audioTime = $state(0);
  let audioDuration = $state(0);
  const waveBars = Array.from({ length: 64 }, (_, k) => 18 + Math.round(Math.abs(Math.sin(k * 0.7) * Math.cos(k * 0.23)) * 70));

  function setBlobUrl(setter: (u: string | null) => void, current: string | null, bytes: Uint8Array): string {
    if (current?.startsWith('blob:')) URL.revokeObjectURL(current);
    const next = URL.createObjectURL(new Blob([bytes as BlobPart]));
    setter(next);
    return next;
  }

  function markThumbReady(id: string) {
    const i = files.findIndex((f) => f.id === id);
    if (i >= 0 && !files[i].thumb) files[i] = { ...files[i], thumb: true };
  }

  async function decodePhotoOnDemand(target: NodeItem, token: number) {
    if (imgDecoding) return;
    imgDecoding = true;
    imgFailed = false;
    try {
      const made = await makeMedia(api.contentUrl(target.id), target.name, 'photo');
      if (token !== decodeToken) return;
      const bytes = made.preview ?? made.thumb;
      if (made.done && bytes) {
        setBlobUrl((u) => (imgBlobUrl = u), imgBlobUrl, bytes);
        imgStage = 'blob';
        void vault
          .call('attachMedia', { id: target.id, made })
          .then(() => markThumbReady(target.id))
          .catch(() => {});
      } else {
        imgFailed = true;
      }
    } catch {
      if (token === decodeToken) imgFailed = true;
    } finally {
      if (token === decodeToken) imgDecoding = false;
    }
  }

  async function decodeVideoPosterOnDemand(target: NodeItem, token: number) {
    if (videoDecoding || videoPosterUrl) return;
    videoDecoding = true;
    try {
      const made = await makeMedia(api.contentUrl(target.id), target.name, 'video');
      if (token !== decodeToken) return;
      const bytes = made.preview ?? made.thumb;
      if (made.done && bytes) {
        setBlobUrl((u) => (videoPosterUrl = u), videoPosterUrl, bytes);
        void vault
          .call('attachMedia', { id: target.id, made })
          .then(() => markThumbReady(target.id))
          .catch(() => {});
      }
    } catch {
      /* keep fallback message */
    } finally {
      if (token === decodeToken) videoDecoding = false;
    }
  }

  function parseCsv(text: string): string[][] {
    const rows: string[][] = [];
    let row: string[] = [];
    let cell = '';
    let quoted = false;
    for (let i = 0; i < text.length && rows.length < 200; i++) {
      const ch = text[i];
      if (quoted) {
        if (ch === '"' && text[i + 1] === '"') {
          cell += '"';
          i++;
        } else if (ch === '"') quoted = false;
        else cell += ch;
      } else if (ch === '"') {
        quoted = true;
      } else if (ch === ',') {
        row.push(cell);
        cell = '';
      } else if (ch === '\n' || ch === '\r') {
        if (ch === '\r' && text[i + 1] === '\n') i++;
        row.push(cell);
        if (row.some((c) => c.length > 0)) rows.push(row);
        row = [];
        cell = '';
      } else {
        cell += ch;
      }
    }
    if (cell.length > 0 || row.length > 0) {
      row.push(cell);
      rows.push(row);
    }
    return rows;
  }

  function colLetters(n: number): string {
    let s = '';
    let x = n;
    while (x >= 0) {
      s = String.fromCharCode(65 + (x % 26)) + s;
      x = Math.floor(x / 26) - 1;
    }
    return s;
  }

  // Only when another file is shown: a favorite mark also replaces the item
  // object, but its image does not load again.
  $effect(() => {
    void itemId;
    const cur = untrack(() => item);
    const curType = untrack(() => type);
    const curCsv = untrack(() => isCsv);
    const token = ++decodeToken;
    natural = { w: 0, h: 0 };
    loadedOrig = null;
    resetGestures();
    imgFailed = false;
    imgDecoding = false;
    videoFailed = false;
    videoDecoding = false;
    imgBlobUrl = null;
    videoPosterUrl = curType === 'video' && cur.thumb ? api.thumbUrl(cur.id, 1920) : null;
    audioPlaying = false;
    audioTime = 0;
    audioDuration = 0;
    csvRows = null;
    csvError = '';

    if (curType === 'image') {
      if (cur.thumb) {
        imgStage = 'preview';
      } else if (!browserDraws(cur.name)) {
        imgStage = 'blob';
        untrack(() => void decodePhotoOnDemand(cur, token));
      } else {
        imgStage = 'original';
      }
    } else if (curCsv) {
      fetch(api.contentUrl(cur.id), {
        headers: cur.size > 512 * 1024 ? { Range: 'bytes=0-524287' } : {},
        credentials: 'same-origin',
        cache: 'no-store',
      })
        .then(async (r) => {
          if (!r.ok) throw new Error(r.statusText);
          const text = new TextDecoder('utf-8', { fatal: false }).decode(await r.arrayBuffer());
          if (token === decodeToken) csvRows = parseCsv(text);
        })
        .catch((e) => {
          if (token === decodeToken) csvError = e instanceof Error ? e.message : String(e);
        });
    }

    return () => {
      decodeToken++;
      if (imgBlobUrl?.startsWith('blob:')) URL.revokeObjectURL(imgBlobUrl);
      if (videoPosterUrl?.startsWith('blob:')) URL.revokeObjectURL(videoPosterUrl);
    };
  });

  let imgSrc = $derived.by(() => {
    if (imgStage === 'blob') return imgBlobUrl;
    if (imgStage === 'preview') {
      return zoom === null || !browserDraws(item.name) ? api.thumbUrl(item.id, 1920) : api.contentUrl(item.id);
    }
    if (imgStage === 'thumb') return api.thumbUrl(item.id, 320);
    return api.contentUrl(item.id);
  });

  function onImgError() {
    if (imgStage === 'preview') {
      imgStage = 'thumb';
    } else if (imgStage === 'thumb') {
      if (browserDraws(item.name)) imgStage = 'original';
      else void decodePhotoOnDemand(item, decodeToken);
    } else if (imgStage === 'original') {
      void decodePhotoOnDemand(item, decodeToken);
    } else {
      imgFailed = true;
    }
  }

  function onVideoFail() {
    if (videoFailed) return;
    videoFailed = true;
    if (!videoPosterUrl) void decodeVideoPosterOnDemand(item, decodeToken);
  }

  function onVideoLoadedData(e: Event) {
    const v = e.currentTarget as HTMLVideoElement;
    if (!v.videoWidth || !v.videoHeight) {
      v.pause();
      onVideoFail();
    }
  }

  function go(d: number) {
    const next = index + d;
    if (next < 0 || next >= files.length) return;
    index = next;
    setZoom(null);
  }

  let root: HTMLDivElement | undefined = $state();

  function key(e: KeyboardEvent) {
    // A dialog over the viewer ("Add to album") and text fields keep their keys.
    if ([...document.querySelectorAll('[aria-modal="true"]')].some((d) => d !== root)) return;
    if (e.key !== 'Escape' && e.target instanceof Element && e.target.closest('input, textarea, select, [contenteditable]')) return;
    if (e.key === 'Escape') {
      if (detailsOpen) detailsOpen = false;
      else onClose();
    }
    else if (e.key === 'ArrowRight' && type !== 'video' && type !== 'audio') go(1);
    else if (e.key === 'ArrowLeft' && type !== 'video' && type !== 'audio') go(-1);
    else if (showZoomBar && (e.key === '+' || e.key === '=')) zoomBy(1.25);
    else if (showZoomBar && e.key === '-') zoomBy(0.8);
    else if (showZoomBar && e.key === '0') setZoom(null);
    else if (e.key === 'Delete' && onTrash) void trashCurrent();
    else return;
    e.preventDefault();
    e.stopPropagation();
  }

  let trashing = false;
  async function trashCurrent() {
    if (!onTrash || trashing) return;
    trashing = true;
    const gone = item;
    try {
      if (!(await onTrash(gone))) return;
      const i = files.findIndex((f) => f.id === gone.id);
      if (i < 0) return;
      if (files.length === 1) return onClose();
      files = files.filter((_, j) => j !== i);
      index = Math.min(i, files.length - 1);
      setZoom(null);
    } finally {
      trashing = false;
    }
  }

  async function toggleFav() {
    if (!onFavorite) return;
    const cur = item;
    const next = !cur.favorite;
    files[index] = { ...cur, favorite: next };
    const ok = await onFavorite(cur.id, next);
    if (!ok && files[index]?.id === cur.id) {
      files[index] = { ...files[index], favorite: cur.favorite };
    }
  }

  const MAX_ZOOM = 8;
  const MIN_ZOOM_FLOOR = 0.05;

  let stage: HTMLDivElement | undefined = $state();
  let imgEl: HTMLImageElement | undefined = $state();
  let fitBox = $state({ w: 0, h: 0 });
  let fitPad = { x: 0, y: 0 };
  let panning = $state(false);

  let base = $derived(loadedOrig ?? (item.width && item.height ? { w: item.width, h: item.height } : natural));
  let showZoomBar = $derived(type === 'image' && !imgFailed && !(imgDecoding && !imgSrc) && !!imgSrc && natural.w > 0);

  function measureStage() {
    const el = stage;
    if (!el) return;
    if (zoom === null) {
      const s = getComputedStyle(el);
      fitPad = {
        x: parseFloat(s.paddingLeft) + parseFloat(s.paddingRight),
        y: parseFloat(s.paddingTop) + parseFloat(s.paddingBottom),
      };
    }
    const w = Math.max(0, el.clientWidth - fitPad.x);
    const h = Math.max(0, el.clientHeight - fitPad.y);
    if (w !== fitBox.w || h !== fitBox.h) fitBox = { w, h };
  }

  $effect(() => {
    const el = stage;
    if (!el) return;
    measureStage();
    const ro = new ResizeObserver(measureStage);
    ro.observe(el);
    return () => ro.disconnect();
  });

  $effect(() => {
    void showZoomBar;
    void tick().then(measureStage);
  });

  function fitScale(): number {
    if (!fitBox.w || !fitBox.h || !base.w || !base.h) return 1;
    // When showing a capped preview on a stage larger than the preview itself,
    // CSS max-width/max-height does not upscale past natural pixels.
    const maxFit = natural.w && base.w ? Math.min(1, natural.w / base.w) : 1;
    return Math.min(maxFit, fitBox.w / base.w, fitBox.h / base.h);
  }

  let fitScaleVal = $derived(fitScale());
  let minZoom = $derived(Math.min(MIN_ZOOM_FLOOR, fitScaleVal));
  let displayScale = $derived(zoom ?? fitScaleVal);
  let zoomPct = $derived(Math.max(1, Math.round(displayScale * 100)));
  let isAtFit = $derived(zoom === null || (fitScaleVal < 0.99 && Math.abs(zoom - fitScaleVal) < 0.02));

  function clampZoom(v: number): number {
    return Math.min(MAX_ZOOM, Math.max(minZoom, v));
  }

  let zoomSeq = 0;
  function setZoom(next: number | null, clientX?: number, clientY?: number) {
    if (next === null) {
      zoom = null;
      zoomSeq++;
      if (stage) {
        stage.scrollLeft = 0;
        stage.scrollTop = 0;
      }
      return;
    }
    const clamped = clampZoom(next);
    if (!stage || !imgEl) {
      zoom = clamped;
      return;
    }
    const stageRect = stage.getBoundingClientRect();
    const imgRect = imgEl.getBoundingClientRect();
    const fx = clientX ?? stageRect.left + stageRect.width / 2;
    const fy = clientY ?? stageRect.top + stageRect.height / 2;
    const relX = imgRect.width > 0 ? (fx - imgRect.left) / imgRect.width : 0.5;
    const relY = imgRect.height > 0 ? (fy - imgRect.top) / imgRect.height : 0.5;
    zoom = clamped;
    const seq = ++zoomSeq;
    void tick().then(() => {
      if (seq !== zoomSeq || !stage || !imgEl || zoom === null) return;
      const r = imgEl.getBoundingClientRect();
      stage.scrollLeft += r.left + relX * r.width - fx;
      stage.scrollTop += r.top + relY * r.height - fy;
    });
  }

  function zoomBy(f: number, clientX?: number, clientY?: number) {
    if (!showZoomBar) return;
    setZoom((zoom ?? fitScaleVal) * f, clientX, clientY);
  }

  function toggleZoom(e?: MouseEvent) {
    if (!showZoomBar) return;
    if (isAtFit) setZoom(1, e?.clientX, e?.clientY);
    else setZoom(null);
  }

  function wheel(e: WheelEvent) {
    if (!showZoomBar || !(e.ctrlKey || e.metaKey)) return;
    e.preventDefault();
    zoomBy(e.deltaY < 0 ? 1.1 : 0.9, e.clientX, e.clientY);
  }

  type PinchState = {
    startDist: number;
    startScale: number;
    relX: number;
    relY: number;
    midX: number;
    midY: number;
  };
  type PanState = { pointerId: number; lastX: number; lastY: number; moved: boolean };

  const pointers = new Map<number, { x: number; y: number }>();
  let pinch: PinchState | null = null;
  let pan: PanState | null = null;
  let pinchScheduled = false;

  function resetGestures() {
    pointers.clear();
    pinch = null;
    pan = null;
    panning = false;
    pinchScheduled = false;
  }

  function schedulePinchScroll() {
    if (pinchScheduled) return;
    pinchScheduled = true;
    const seq = ++zoomSeq;
    void tick().then(() => {
      pinchScheduled = false;
      if (seq !== zoomSeq || !stage || !imgEl || !pinch || zoom === null) return;
      const r = imgEl.getBoundingClientRect();
      stage.scrollLeft += r.left + pinch.relX * r.width - pinch.midX;
      stage.scrollTop += r.top + pinch.relY * r.height - pinch.midY;
    });
  }

  function onStagePointerDown(e: PointerEvent) {
    if (!showZoomBar || !stage) return;
    if (e.pointerType === 'touch') {
      pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
      try {
        stage.setPointerCapture(e.pointerId);
      } catch {
        /* synthetic events have no active pointer */
      }
      if (pointers.size === 2 && imgEl) {
        const [a, b] = [...pointers.values()];
        const dist = Math.hypot(b.x - a.x, b.y - a.y);
        const mid = { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
        const rect = imgEl.getBoundingClientRect();
        if (dist > 0 && rect.width > 0 && rect.height > 0) {
          pinch = {
            startDist: dist,
            startScale: zoom ?? fitScaleVal,
            relX: (mid.x - rect.left) / rect.width,
            relY: (mid.y - rect.top) / rect.height,
            midX: mid.x,
            midY: mid.y,
          };
          pan = null;
          panning = false;
        }
      } else if (pointers.size === 1 && zoom !== null) {
        pan = { pointerId: e.pointerId, lastX: e.clientX, lastY: e.clientY, moved: false };
      }
      return;
    }
    if (e.button === 0 && zoom !== null && e.target === imgEl) {
      pan = { pointerId: e.pointerId, lastX: e.clientX, lastY: e.clientY, moved: false };
    }
  }

  function onStagePointerMove(e: PointerEvent) {
    if (!stage) return;
    if (pointers.has(e.pointerId)) {
      pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
    }
    if (pointers.size === 2 && pinch) {
      const [a, b] = [...pointers.values()];
      const dist = Math.hypot(b.x - a.x, b.y - a.y);
      const mid = { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
      if (dist > 0) {
        pinch.midX = mid.x;
        pinch.midY = mid.y;
        zoom = clampZoom(pinch.startScale * (dist / pinch.startDist));
        schedulePinchScroll();
      }
      return;
    }
    if (pan && pan.pointerId === e.pointerId && zoom !== null) {
      const dx = e.clientX - pan.lastX;
      const dy = e.clientY - pan.lastY;
      if (!pan.moved && Math.hypot(dx, dy) >= 3) {
        pan.moved = true;
        panning = true;
        try {
          stage.setPointerCapture(e.pointerId);
        } catch {
          /* ignore */
        }
      }
      if (pan.moved) {
        stage.scrollLeft -= dx;
        stage.scrollTop -= dy;
        pan.lastX = e.clientX;
        pan.lastY = e.clientY;
      }
    }
  }

  function onStagePointerUp(e: PointerEvent) {
    pointers.delete(e.pointerId);
    try {
      stage?.releasePointerCapture(e.pointerId);
    } catch {
      /* ignore */
    }
    if (pan?.pointerId === e.pointerId) {
      pan = null;
      panning = false;
    }
    if (pointers.size < 2) {
      pinch = null;
      if (pointers.size === 1 && zoom !== null) {
        const [[id, pt]] = [...pointers.entries()];
        pan = { pointerId: id, lastX: pt.x, lastY: pt.y, moved: true };
        panning = true;
      }
    }
  }

  function onStagePointerCancel() {
    resetGestures();
  }

  function fmtSec(s: number): string {
    if (!isFinite(s) || s < 0) return '0:00';
    const m = Math.floor(s / 60);
    const r = Math.floor(s % 60);
    return `${m}:${String(r).padStart(2, '0')}`;
  }

  let showMediaActions = $derived(isPhoto && (type === 'image' || type === 'video'));
  let subLine = $derived(`${formatSize(item.size)}, ${formatDate(item.modified)}`);
  let audioRatio = $derived(audioDuration > 0 ? audioTime / audioDuration : 0);
  let csvColCount = $derived(csvRows ? Math.max(1, ...csvRows.map((r) => r.length)) : 0);
</script>

<svelte:window onkeydown={key} />

<div class="viewer" role="dialog" aria-modal="true" aria-label={item.name} bind:this={root}>
  <div class="v-main">
  <header class="v-top">
    <div class="v-name">
      <strong title={item.name}>{item.name}</strong>
      <small>{subLine}</small>
    </div>
    <div class="v-actions">
      {#if showMediaActions && onFavorite}
        <button
          type="button"
          class="v-btn"
          aria-pressed={!!item.favorite}
          aria-label={t.favorite}
          title={t.favorite}
          onclick={toggleFav}
        >
          <Icon name="heart" size={20} fill={!!item.favorite} />
        </button>
      {/if}
      {#if showMediaActions && onAddToAlbum}
        <button
          type="button"
          class="v-btn"
          aria-label={t.addToAlbum}
          title={t.addToAlbum}
          onclick={() => onAddToAlbum(item.id)}
        >
          <Icon name="albums" size={20} />
        </button>
      {/if}
      <button
        type="button"
        class="v-btn"
        aria-label={t.download}
        title={t.download}
        onclick={() => startDownload(api.contentUrl(item.id, true), item.name)}
      >
        <Icon name="download" size={20} />
      </button>
      {#if details}
        <button
          type="button"
          class="v-btn v-details-btn"
          aria-label={t.details}
          title={t.details}
          aria-pressed={detailsOpen}
          onclick={() => (detailsOpen = !detailsOpen)}
        >
          <Icon name="info" size={20} />
        </button>
      {/if}
      {#if onTrash}
        <button type="button" class="v-btn" aria-label={t.toTrash} title={t.toTrash} onclick={trashCurrent}>
          <Icon name="trash" size={20} />
        </button>
      {/if}
      <span class="v-sep" aria-hidden="true"></span>
      <button type="button" class="v-btn" aria-label={t.close} title={t.close} onclick={onClose}>
        <Icon name="x" size={20} />
      </button>
    </div>
  </header>

  <!-- svelte-ignore a11y_no_static_element_interactions -->
  <div
    class="v-stage"
    class:zoomed={zoom !== null}
    class:has-zoom={type === 'image' && !imgFailed}
    class:is-image={type === 'image'}
    class:panning
    bind:this={stage}
    onwheel={wheel}
    onpointerdown={onStagePointerDown}
    onpointermove={onStagePointerMove}
    onpointerup={onStagePointerUp}
    onpointercancel={onStagePointerCancel}
  >
    {#key item.id}
      {#if type === 'image'}
        {#if imgFailed}
          <div class="v-none">
            <span class="ti k-image"><Icon name="fileImage" size={56} stroke={1.2} /></span>
            <strong>{item.name}</strong>
            <p>{t.previewFailed}</p>
            <button type="button" class="btn-ink" onclick={() => startDownload(api.contentUrl(item.id, true), item.name)}>
              <Icon name="download" size={18} stroke={2} />{t.downloadToOpen}
            </button>
          </div>
        {:else if imgDecoding && !imgSrc}
          <div class="v-none">
            <span class="ti k-image"><Icon name="fileImage" size={56} stroke={1.2} /></span>
            <p>{t.loading}</p>
          </div>
        {:else if imgSrc}
          <img
            class="v-media"
            bind:this={imgEl}
            src={imgSrc}
            alt={item.name}
            draggable="false"
            style:width={zoom !== null && base.w ? `${base.w * zoom}px` : null}
            onload={(e) => {
              const img = e.currentTarget as HTMLImageElement;
              const prevBaseW = base.w;
              natural = { w: img.naturalWidth, h: img.naturalHeight };
              if (imgSrc === api.contentUrl(item.id)) {
                loadedOrig = { w: img.naturalWidth, h: img.naturalHeight };
                // Keep visual size steady when zooming a Files image upgrades preview -> original.
                if (zoom !== null && zoom !== 1 && prevBaseW > 0 && prevBaseW !== img.naturalWidth) {
                  zoom = clampZoom(zoom * (prevBaseW / img.naturalWidth));
                }
              }
            }}
            onerror={onImgError}
            ondblclick={(e) => toggleZoom(e)}
          />
        {/if}
      {:else if type === 'video'}
        {#if videoFailed}
          <div class="v-none video-fallback">
            {#if videoPosterUrl}
              <img class="poster" src={videoPosterUrl} alt={item.name} />
            {:else}
              <span class="ti k-video"><Icon name="fileVideo" size={56} stroke={1.2} /></span>
            {/if}
            <strong>{item.name}</strong>
            <p>{videoDecoding ? t.loading : t.videoUnsupported}</p>
            <button type="button" class="btn-ink" onclick={() => startDownload(api.contentUrl(item.id, true), item.name)}>
              <Icon name="download" size={18} stroke={2} />{t.downloadToOpen}
            </button>
          </div>
        {:else}
          <!-- svelte-ignore a11y_media_has_caption -->
          <video
            class="v-video-el"
            src={api.contentUrl(item.id)}
            poster={videoPosterUrl ?? undefined}
            controls
            autoplay
            playsinline
            onerror={onVideoFail}
            onloadeddata={onVideoLoadedData}
          ></video>
        {/if}
      {:else if type === 'audio'}
        <div class="v-audio">
          <button
            type="button"
            class="v-play"
            class:playing={audioPlaying}
            aria-label={audioPlaying ? t.pause : 'Play'}
            onclick={() => {
              if (!audioEl) return;
              if (audioEl.paused) void audioEl.play();
              else audioEl.pause();
            }}
          >
            <Icon name={audioPlaying ? 'pause' : 'play'} size={22} fill={!audioPlaying} stroke={audioPlaying ? 2.2 : 0} />
          </button>
          <div
            class="wave"
            role="slider"
            tabindex="0"
            aria-label="Seek"
            aria-valuemin={0}
            aria-valuemax={Math.round(audioDuration)}
            aria-valuenow={Math.round(audioTime)}
            onclick={(e) => {
              if (!audioEl || !audioDuration) return;
              const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
              audioEl.currentTime = Math.max(0, Math.min(1, (e.clientX - r.left) / r.width)) * audioDuration;
            }}
            onkeydown={(e) => {
              if (!audioEl || !audioDuration) return;
              if (e.key === 'ArrowRight') audioEl.currentTime = Math.min(audioDuration, audioEl.currentTime + 5);
              if (e.key === 'ArrowLeft') audioEl.currentTime = Math.max(0, audioEl.currentTime - 5);
            }}
          >
            {#each waveBars as h, k (k)}
              <i style:height="{h}%" class:played={k / waveBars.length <= audioRatio}></i>
            {/each}
          </div>
          <span class="v-audio-time">{fmtSec(audioTime)} / {fmtSec(audioDuration)}</span>
          <audio
            bind:this={audioEl}
            src={api.contentUrl(item.id)}
            autoplay
            onplay={() => (audioPlaying = true)}
            onpause={() => (audioPlaying = false)}
            onended={() => (audioPlaying = false)}
            ontimeupdate={() => (audioTime = audioEl?.currentTime ?? 0)}
            onloadedmetadata={() => (audioDuration = audioEl?.duration ?? 0)}
          ></audio>
        </div>
      {:else if type === 'pdf'}
        <PdfView url={api.contentUrl(item.id)} />
      {:else if isCsv}
        {#if csvError}
          <div class="v-none">
            <span class="ti k-sheet"><Icon name="fileSheet" size={56} stroke={1.2} /></span>
            <strong>{item.name}</strong>
            <p>{csvError}</p>
            <button type="button" class="btn-ink" onclick={() => startDownload(api.contentUrl(item.id, true), item.name)}>
              <Icon name="download" size={18} stroke={2} />{t.downloadToOpen}
            </button>
          </div>
        {:else if !csvRows}
          <div class="v-none"><p>{t.loading}</p></div>
        {:else}
          <div class="v-sheet">
            <table>
              <thead>
                <tr>
                  <th></th>
                  {#each Array.from({ length: csvColCount }, (_, c) => c) as c (c)}
                    <th>{colLetters(c)}</th>
                  {/each}
                </tr>
              </thead>
              <tbody>
                {#each csvRows as r, ri (ri)}
                  <tr>
                    <th>{ri + 1}</th>
                    {#each Array.from({ length: csvColCount }, (_, c) => c) as c (c)}
                      <td>{r[c] ?? ''}</td>
                    {/each}
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      {:else if type === 'text' || type === 'code'}
        <TextView id={item.id} size={item.size} />
      {:else}
        <div class="v-none">
          <span class="ti k-{type}"><Icon name={typeIcon[type]} size={56} stroke={1.2} /></span>
          <strong>{item.name}</strong>
          <p>{fileKindLabel(item.name, item.kind, item.mime)}, {formatSize(item.size)}. {t.cantPreview}</p>
          <button type="button" class="btn-ink" onclick={() => startDownload(api.contentUrl(item.id, true), item.name)}>
            <Icon name="download" size={18} stroke={2} />{t.downloadToOpen}
          </button>
        </div>
      {/if}
    {/key}
  </div>

  {#if type === 'image' && !imgFailed}
    <div class="v-zoom-wrap">
      {#if showZoomBar}
        <div class="v-zoom" role="group" aria-label={t.zoomControls}>
          <button
            type="button"
            class="v-zbtn"
            aria-label={t.zoomOut}
            title={t.zoomOut}
            disabled={displayScale <= minZoom + 1e-4}
            onclick={() => zoomBy(0.8)}
          >
            <Icon name="minus" size={16} />
          </button>
          <button
            type="button"
            class="v-zpct"
            aria-label={isAtFit ? t.actualSize : t.fitScreen}
            title={isAtFit ? t.actualSize : t.fitScreen}
            onclick={() => toggleZoom()}
          >
            {zoomPct}%
          </button>
          <button
            type="button"
            class="v-zbtn"
            aria-label={t.zoomIn}
            title={t.zoomIn}
            disabled={displayScale >= MAX_ZOOM - 1e-4}
            onclick={() => zoomBy(1.25)}
          >
            <Icon name="plus" size={16} />
          </button>
        </div>
      {/if}
    </div>
  {/if}

  {#if index > 0}
    <button type="button" class="v-nav prev" aria-label={t.previous} onclick={() => go(-1)}>
      <Icon name="chevronLeft" size={20} />
    </button>
  {/if}
  {#if index < files.length - 1}
    <button type="button" class="v-nav next" aria-label={t.next} onclick={() => go(1)}>
      <Icon name="chevronRight" size={20} />
    </button>
  {/if}
  </div>
  {#if details}
    {@render details(item, detailsOpen, () => (detailsOpen = false))}
  {/if}
</div>

<style>
  .viewer {
    position: fixed;
    inset: 0;
    z-index: 80;
    background: #0a0b0d;
    color: #eceef2;
    display: flex;
    animation: vfade 0.2s;
  }
  .v-main {
    position: relative;
    flex: 1;
    min-width: 0;
    min-height: 0;
    display: grid;
    grid-template-rows: auto minmax(0, 1fr) auto;
  }
  .viewer :global(.details.open) {
    margin: 12px 12px 12px 0;
  }
  @keyframes vfade {
    from {
      opacity: 0;
    }
  }
  .v-top {
    display: flex;
    align-items: center;
    gap: 14px;
    padding: 14px 18px 14px 26px;
    min-width: 0;
  }
  .v-name {
    display: flex;
    flex-direction: column;
    min-width: 0;
  }
  .v-name strong {
    font-weight: 600;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .v-name small {
    color: #8a8f9a;
    font-size: 12.5px;
  }
  .v-actions {
    margin-left: auto;
    display: flex;
    align-items: center;
    gap: 4px;
    flex: none;
  }
  .v-sep {
    width: 1px;
    height: 22px;
    margin: 0 6px;
    background: #2a2d33;
  }
  .v-btn {
    display: grid;
    place-items: center;
    width: 40px;
    height: 40px;
    border-radius: 999px;
    color: #c9ccd3;
    transition: background 0.15s, color 0.15s;
  }
  .v-btn:hover {
    background: #1d1f24;
    color: #fff;
  }
  .v-btn[aria-pressed='true'] {
    color: #fff;
  }
  .v-stage {
    margin: 0;
    display: grid;
    grid-template: minmax(0, 1fr) / minmax(0, 1fr);
    place-items: center;
    padding: 0 84px 32px;
    min-width: 0;
    min-height: 0;
    overflow: hidden;
  }
  .v-stage.has-zoom {
    padding-bottom: 12px;
  }
  .v-stage.is-image {
    touch-action: none;
  }
  .v-stage.zoomed {
    display: flex;
    overflow: auto;
    padding: 0 24px 24px;
  }
  .v-media {
    max-width: 100%;
    max-height: 100%;
    min-width: 0;
    min-height: 0;
    border-radius: 4px;
    box-shadow: 0 30px 80px -20px rgba(0, 0, 0, 0.8);
    object-fit: contain;
    user-select: none;
    -webkit-user-drag: none;
  }
  .v-stage.zoomed .v-media {
    max-width: none;
    max-height: none;
    flex: none;
    display: block;
    margin: auto;
    cursor: grab;
  }
  .v-stage.zoomed.panning .v-media {
    cursor: grabbing;
  }
  .v-zoom-wrap {
    display: flex;
    justify-content: center;
    align-items: center;
    min-height: 64px;
    padding: 6px 16px 16px;
  }
  .v-zoom {
    display: inline-flex;
    align-items: center;
    gap: 2px;
    padding: 4px;
    border-radius: 999px;
    background: #15161a;
    box-shadow: 0 0 0 1px #24262c;
  }
  .v-zbtn {
    display: grid;
    place-items: center;
    width: 34px;
    height: 34px;
    border-radius: 999px;
    color: #c9ccd3;
    transition: background 0.15s, color 0.15s;
  }
  .v-zbtn:hover:not(:disabled) {
    background: #24262c;
    color: #fff;
  }
  .v-zbtn:disabled {
    opacity: 0.35;
    cursor: default;
  }
  .v-zpct {
    min-width: 56px;
    height: 34px;
    padding: 0 10px;
    border-radius: 999px;
    color: #eceef2;
    font-size: 13px;
    font-weight: 500;
    font-variant-numeric: tabular-nums;
    transition: background 0.15s, color 0.15s;
  }
  .v-zpct:hover {
    background: #24262c;
    color: #fff;
  }
  .v-video-el {
    max-width: min(100%, 1280px);
    max-height: 100%;
    border-radius: 8px;
    background: #000;
    box-shadow: 0 30px 80px -20px rgba(0, 0, 0, 0.8);
  }
  .v-sheet {
    max-width: 100%;
    max-height: 100%;
    overflow: auto;
    background: #fff;
    border-radius: 6px;
    box-shadow: 0 20px 60px -20px rgba(0, 0, 0, 0.7);
  }
  .v-sheet table {
    border-collapse: collapse;
    color: #1d1e22;
    font-size: 13.5px;
  }
  .v-sheet th,
  .v-sheet td {
    border: 1px solid #e3e5ea;
    padding: 7px 14px;
    min-width: 90px;
    text-align: left;
  }
  .v-sheet th {
    background: #f3f4f7;
    color: #6a6f7a;
    font-weight: 500;
    min-width: 40px;
    text-align: center;
  }
  .v-sheet tbody tr:first-child td {
    font-weight: 600;
  }
  .v-audio {
    display: flex;
    align-items: center;
    gap: 22px;
    width: min(720px, 100%);
    padding: 24px 28px;
    border-radius: 20px;
    background: #15161a;
    box-shadow: 0 0 0 1px #24262c;
    color: #a4a9b4;
    font-size: 13px;
  }
  .v-play {
    display: grid;
    place-items: center;
    width: 56px;
    height: 56px;
    flex: none;
    border-radius: 50%;
    background: rgba(255, 255, 255, 0.92);
    color: #14151a;
    transition: transform 0.12s;
  }
  .v-play:hover {
    transform: scale(1.05);
  }
  .wave {
    flex: 1;
    height: 56px;
    display: flex;
    align-items: center;
    gap: 3px;
    cursor: pointer;
  }
  .wave i {
    flex: 1;
    border-radius: 2px;
    background: #4a4e58;
    transition: background 0.15s;
  }
  .wave i.played {
    background: #eceef2;
  }
  .v-audio-time {
    flex: none;
    white-space: nowrap;
  }
  .v-none {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 10px;
    max-width: 360px;
    text-align: center;
    color: #a4a9b4;
  }
  .v-none .ti {
    width: 56px;
    height: 56px;
    display: grid;
    place-items: center;
  }
  .v-none strong {
    color: #eceef2;
    font-size: 17px;
    overflow-wrap: anywhere;
  }
  .v-none p {
    margin: 0 0 10px;
  }
  .v-none .btn-ink {
    background: #eceef2;
    color: #14151a;
  }
  .v-none .btn-ink:hover {
    background: #ffffff;
  }
  .video-fallback .poster {
    max-width: min(85vw, 960px);
    max-height: 52vh;
    border-radius: 8px;
    object-fit: contain;
  }
  .v-nav {
    position: absolute;
    top: 50%;
    transform: translateY(-50%);
    width: 48px;
    height: 48px;
    border-radius: 999px;
    display: grid;
    place-items: center;
    color: #c9ccd3;
    background: #16171b;
    transition: background 0.15s, color 0.15s;
  }
  .v-nav:hover {
    background: #24262c;
    color: #fff;
  }
  .v-nav.prev {
    left: 18px;
  }
  .v-nav.next {
    right: 18px;
  }

  @media (max-width: 760px) {
    .v-stage {
      padding: 0 0 24px;
    }
    .v-stage.has-zoom {
      padding: 0 8px 8px;
    }
    .v-stage.zoomed {
      padding: 0;
    }
    .v-zoom-wrap {
      min-height: 60px;
      padding: 6px 12px max(12px, env(safe-area-inset-bottom));
    }
    .v-nav {
      display: none;
    }
    .v-audio {
      width: calc(100% - 24px);
      padding: 18px 20px;
      gap: 14px;
    }
  }
</style>
