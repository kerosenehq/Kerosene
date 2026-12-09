<script lang="ts">
  // Virtualized justified-row photo timeline: months newest first, each split
  // into days, tiles preserving aspect ratios from media metadata (4:3 until
  // loaded), sticky month headings, hover select/favorite controls, and a
  // right-edge year scrubber.
  import { onMount } from 'svelte';
  import { api, type Id, type PhotoBucket, type PhotoItem, type PhotoScope } from '../lib/api';
  import { averageColor, placeholder, prepare, ready } from '../lib/placeholder.svelte';
  import { t } from '../lib/strings';
  import Icon from './Icon.svelte';

  let {
    onOpen,
    onFavorite,
    reloadKey = 0,
    scope = {},
    selection = $bindable(new Set<Id>()),
    allFavorite = $bindable(false),
    totalCount = $bindable(0),
  }: {
    onOpen: (items: PhotoItem[], index: number) => void;
    onFavorite?: (id: Id, favorite: boolean) => Promise<boolean | void> | void;
    reloadKey?: number;
    scope?: PhotoScope;
    selection?: Set<Id>;
    allFavorite?: boolean;
    totalCount?: number;
  } = $props();

  const phoneQuery = matchMedia('(max-width: 760px)');
  let phone = $state(phoneQuery.matches);

  let TARGET_H = $derived(phone ? 116 : 190);
  let GAP = $derived(phone ? 2 : 4);
  let PAD_L = $derived(phone ? 6 : 32);
  let PAD_R = $derived(phone ? 6 : 64);
  let MONTH_H = $derived(phone ? 52 : 60);
  const DAY_H = 34;
  const DAY_GAP = 22;

  let buckets = $state.raw<PhotoBucket[]>([]);
  let pending = $state(0);
  let loaded = $state(false);
  let months = $state.raw(new Map<string, PhotoItem[]>());
  const inflight = new Set<string>();
  const stale = new Set<string>();

  let scroller: HTMLDivElement | undefined = $state();
  let scrollTop = $state(0);
  const FAST = 20;
  let fast = $state(false);
  let lastScroll = { top: 0, at: 0 };
  let settle: ReturnType<typeof setTimeout> | undefined;

  function onScroll() {
    const top = scroller!.scrollTop;
    const now = performance.now();
    const dt = now - lastScroll.at;
    const speed = dt > 0 && dt < 100 ? Math.abs(top - lastScroll.top) / dt : 0;
    lastScroll = { top, at: now };
    scrollTop = top;
    const isFast = speed > FAST;
    if (isFast !== fast) fast = isFast;
    clearTimeout(settle);
    if (isFast) settle = setTimeout(() => (fast = false), 120);
  }

  let width = $state(800);
  let height = $state(600);

  let scopeKey = '';
  async function loadBuckets() {
    const key = `${scope.album ?? ''}|${scope.filter ?? ''}`;
    const r = await api.photoBuckets(scope).catch(() => null);
    if (!r || key !== `${scope.album ?? ''}|${scope.filter ?? ''}`) return;
    if (key !== scopeKey) {
      scopeKey = key;
      months = new Map();
      stale.clear();
      anchor = null;
      if (scroller) scroller.scrollTop = 0;
    }
    buckets = r.buckets;
    totalCount = r.buckets.reduce((a, b) => a + b.count, 0);
    pending = r.pending;
    loaded = true;
    for (const m of months.keys()) stale.add(m);
  }

  $effect(() => {
    void reloadKey;
    void scope.album;
    void scope.filter;
    void loadBuckets();
  });

  onMount(() => {
    const onMedia = () => (phone = phoneQuery.matches);
    phoneQuery.addEventListener('change', onMedia);
    const ro = new ResizeObserver((entries) => {
      for (const e of entries) {
        if (e.target === scroller) {
          width = e.contentRect.width;
          height = e.contentRect.height;
        }
      }
    });
    if (scroller) ro.observe(scroller);
    const timer = setInterval(() => pending > 0 && void loadBuckets(), 4000);
    return () => {
      ro.disconnect();
      phoneQuery.removeEventListener('change', onMedia);
      clearInterval(timer);
      clearTimeout(settle);
    };
  });

  type PackedTile = { index: number; x: number; w: number; h: number };
  type PackedRow = { top: number; height: number; items: PackedTile[] };
  type DaySection = { day: string; count: number; offset: number; top: number; height: number; rows: PackedRow[] };
  type MonthSection = { month: string; count: number; days: DaySection[]; top: number; height: number };

  let contentW = $derived(Math.max(180, width - PAD_L - PAD_R));

  function ratioOf(item: PhotoItem | undefined): number {
    if (item && item.width && item.height && item.width > 0 && item.height > 0) {
      return Math.max(0.45, Math.min(3.2, item.width / item.height));
    }
    return 4 / 3;
  }

  function packDay(
    items: PhotoItem[] | undefined,
    offset: number,
    count: number,
    startY: number,
    availW: number,
    targetH: number,
    gap: number,
    padL: number,
  ): { rows: PackedRow[]; endY: number } {
    const rows: PackedRow[] = [];
    let y = startY;
    let rowIdx: number[] = [];
    let rowRatios: number[] = [];
    let sumR = 0;

    const flush = (ragged: boolean) => {
      if (!rowIdx.length) return;
      const n = rowIdx.length;
      const gaps = (n - 1) * gap;
      const rowH = ragged ? targetH : Math.max(targetH * 0.62, Math.min(targetH * 1.45, (availW - gaps) / sumR));
      const packed: PackedTile[] = [];
      let x = padL;
      for (let k = 0; k < n; k++) {
        let w = ragged ? Math.min(availW, rowRatios[k] * rowH) : rowRatios[k] * rowH;
        // Snap last tile of a justified row cleanly to the right edge.
        if (!ragged && k === n - 1) w = Math.max(24, padL + availW - x);
        packed.push({ index: rowIdx[k], x, w, h: rowH });
        x += w + gap;
      }
      rows.push({ top: y, height: rowH, items: packed });
      y += rowH + gap;
      rowIdx = [];
      rowRatios = [];
      sumR = 0;
    };

    for (let k = 0; k < count; k++) {
      const idx = offset + k;
      const r = ratioOf(items?.[idx]);
      rowIdx.push(idx);
      rowRatios.push(r);
      sumR += r;
      const idealW = sumR * targetH + (rowIdx.length - 1) * gap;
      if (idealW >= availW) {
        flush(false);
      }
    }
    if (rowIdx.length) flush(true);

    return { rows, endY: y };
  }

  let sections = $derived.by<MonthSection[]>(() => {
    const cw = contentW;
    const th = TARGET_H;
    const gap = GAP;
    const padL = PAD_L;
    const mh = MONTH_H;
    let y = 0;
    return buckets.map((b) => {
      const top = y;
      y += mh;
      const mItems = months.get(b.month);
      let offset = 0;
      const days: DaySection[] = b.days.map((d) => {
        const dTop = y;
        y += DAY_H;
        const { rows, endY } = packDay(mItems, offset, d.count, y, cw, th, gap, padL);
        y = endY + DAY_GAP;
        const ds: DaySection = { day: d.day, count: d.count, offset, top: dTop, height: y - dTop, rows };
        offset += d.count;
        return ds;
      });
      return { month: b.month, count: b.count, days, top, height: y - top };
    });
  });

  let total = $derived(sections.length ? sections[sections.length - 1].top + sections[sections.length - 1].height + 80 : 0);

  function load(month: string) {
    if ((months.has(month) && !stale.has(month)) || inflight.has(month)) return;
    inflight.add(month);
    void api
      .photoBucket(month, scope)
      .then((items) => {
        prepare(items.map((i) => i.hash));
        const next = new Map(months);
        next.set(month, items);
        stale.delete(month);
        months = next;
      })
      .finally(() => inflight.delete(month));
  }

  type Tile = {
    key: string;
    x: number;
    y: number;
    w: number;
    h: number;
    month: string;
    index: number;
    item: PhotoItem | undefined;
    lite: boolean;
  };
  type Header = {
    key: string;
    month: string;
    day: string | null;
    label: string;
    count: number;
    y: number;
    offset: number;
  };

  let tileCache = new Map<string, Tile>();
  let headerCache = new Map<string, Header>();

  let view = $derived.by(() => {
    const top = scrollTop - height / 2;
    const bottom = scrollTop + height * 1.5;
    const headers: Header[] = [];
    const tiles: Tile[] = [];
    const nextTiles = new Map<string, Tile>();
    const nextHeaders = new Map<string, Header>();
    const mh = MONTH_H;

    for (const s of sections) {
      if (s.top + s.height < top) continue;
      if (s.top > bottom) break;

      // Sticky month header: clamped within [s.top, s.top + s.height - mh]
      const stickyY = Math.max(s.top, Math.min(scrollTop, s.top + s.height - mh));
      const mKey = s.month;
      const pmh = headerCache.get(mKey);
      const mHdr =
        pmh && pmh.y === stickyY && pmh.count === s.count
          ? pmh
          : { key: mKey, month: s.month, day: null, label: monthLabel(s.month), count: s.count, y: stickyY, offset: 0 };
      nextHeaders.set(mKey, mHdr);
      headers.push(mHdr);

      const mItems = months.get(s.month);
      if (!mItems || stale.has(s.month)) load(s.month);

      for (const d of s.days) {
        if (d.top + d.height < top) continue;
        if (d.top > bottom) break;
        const dKey = `${s.month}/${d.day}`;
        const pdh = headerCache.get(dKey);
        const dHdr =
          pdh && pdh.y === d.top && pdh.count === d.count && pdh.offset === d.offset
            ? pdh
            : { key: dKey, month: s.month, day: d.day, label: dayLabel(d.day), count: d.count, y: d.top, offset: d.offset };
        nextHeaders.set(dKey, dHdr);
        headers.push(dHdr);

        for (const r of d.rows) {
          if (r.top + r.height < top) continue;
          if (r.top > bottom) break;
          for (const pt of r.items) {
            const key = `${s.month}:${pt.index}`;
            const item = mItems?.[pt.index];
            const prev = tileCache.get(key);
            const tl =
              prev &&
              prev.x === pt.x &&
              prev.y === r.top &&
              prev.w === pt.w &&
              prev.h === pt.h &&
              prev.item === item &&
              (fast || !prev.lite)
                ? prev
                : { key, x: pt.x, y: r.top, w: pt.w, h: pt.h, month: s.month, index: pt.index, item, lite: fast };
            nextTiles.set(key, tl);
            tiles.push(tl);
          }
        }
      }
    }
    tileCache = nextTiles;
    headerCache = nextHeaders;
    return { headers, tiles };
  });

  const monthFmt = new Intl.DateTimeFormat(undefined, { month: 'long', year: 'numeric', timeZone: 'UTC' });
  const shortFmt = new Intl.DateTimeFormat(undefined, { month: 'short', year: 'numeric', timeZone: 'UTC' });
  function monthLabel(m: string, short = false): string {
    const d = new Date(`${m}-01T00:00:00Z`);
    return isNaN(d.getTime()) ? m : (short ? shortFmt : monthFmt).format(d);
  }
  const dayFmt = new Intl.DateTimeFormat(undefined, { weekday: 'long', day: 'numeric', timeZone: 'UTC' });
  function dayLabel(day: string): string {
    const d = new Date(`${day}T00:00:00Z`);
    return isNaN(d.getTime()) ? day : dayFmt.format(d);
  }

  function onThumbError(e: Event) {
    const img = e.currentTarget as HTMLImageElement;
    const tries = Number(img.dataset.retry ?? '0');
    if (tries >= 2) return;
    img.dataset.retry = String(tries + 1);
    const base = img.src.split('?')[0];
    setTimeout(() => {
      if (img.isConnected) img.src = `${base}?r=${tries + 1}`;
    }, 1000 * (tries + 1));
  }

  function duration(ms: number | null): string {
    if (!ms) return '';
    const s = Math.round(ms / 1000);
    return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
  }

  function open(month: string, index: number) {
    const all: PhotoItem[] = [];
    let at = 0;
    for (const s of buckets) {
      const mItems = months.get(s.month);
      if (!mItems) continue;
      if (s.month === month) at = all.length + index;
      all.push(...mItems);
    }
    if (all.length) onOpen(all, at);
  }

  function itemAt(el: HTMLElement | null): PhotoItem | undefined {
    if (el?.dataset.loaded !== '1') return undefined;
    return months.get(el.dataset.month!)?.[Number(el.dataset.index)];
  }

  let anchor: Id | null = null;
  function toggle(id: Id) {
    const next = new Set(selection);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    selection = next;
    anchor = id;
  }
  async function selectRange(to: Id) {
    const from = anchor;
    if (!from) return toggle(to);
    const ids = await api.photoRange(from, to, scope).catch(() => [] as Id[]);
    if (!ids.length) return toggle(to);
    const next = new Set(selection);
    for (const id of ids) next.add(id);
    selection = next;
    anchor = to;
  }

  $effect(() => {
    const sel = selection;
    let known = 0;
    let fav = 0;
    if (sel.size > 0) {
      for (const mItems of months.values()) {
        for (const i of mItems) {
          if (!sel.has(i.id)) continue;
          known++;
          if (i.favorite) fav++;
        }
      }
    }
    allFavorite = known > 0 && fav === known;
  });

  function headerIds(h: Header, mItems: PhotoItem[]): Id[] {
    return (h.day === null ? mItems : mItems.slice(h.offset, h.offset + h.count)).map((i) => i.id);
  }
  function headerState(h: Header, sel: Set<Id>): 'all' | 'some' | 'none' {
    const mItems = months.get(h.month);
    if (!mItems || sel.size === 0) return 'none';
    const ids = headerIds(h, mItems);
    const n = ids.reduce((k, id) => k + (sel.has(id) ? 1 : 0), 0);
    return n === 0 ? 'none' : n === ids.length ? 'all' : 'some';
  }
  async function toggleHeader(h: Header) {
    let mItems = stale.has(h.month) ? undefined : months.get(h.month);
    if (!mItems) {
      mItems = await api.photoBucket(h.month, scope).catch(() => undefined);
      if (!mItems) return;
    }
    const ids = headerIds(h, mItems);
    const next = new Set(selection);
    const all = ids.every((id) => next.has(id));
    for (const id of ids) {
      if (all) next.delete(id);
      else next.add(id);
    }
    selection = next;
  }

  let press: { timer: ReturnType<typeof setTimeout>; x: number; y: number } | null = null;
  let pressed = false;
  let touch = false;
  function pointerDown(e: PointerEvent) {
    touch = e.pointerType !== 'mouse';
    if (!touch) return;
    if ((e.target as HTMLElement).closest('.heart')) return;
    const item = itemAt((e.target as HTMLElement).closest<HTMLElement>('[data-month]'));
    if (!item) return;
    press = {
      x: e.clientX,
      y: e.clientY,
      timer: setTimeout(() => {
        press = null;
        pressed = true;
        toggle(item.id);
      }, 450),
    };
  }
  function pointerMove(e: PointerEvent) {
    if (press && Math.hypot(e.clientX - press.x, e.clientY - press.y) > 10) pointerEnd();
  }
  function pointerEnd() {
    if (press) clearTimeout(press.timer);
    press = null;
  }

  async function toggleFavorite(month: string, index: number, item: PhotoItem) {
    if (!onFavorite) return;
    const nextFav = !item.favorite;
    const list = months.get(month);
    if (list && list[index]?.id === item.id) {
      const updated = list.slice();
      updated[index] = { ...item, favorite: nextFav };
      const nextMonths = new Map(months);
      nextMonths.set(month, updated);
      months = nextMonths;
    }
    const ok = await onFavorite(item.id, nextFav);
    if (ok === false) {
      const cur = months.get(month);
      if (cur && cur[index]?.id === item.id && cur[index].favorite === nextFav) {
        const reverted = cur.slice();
        reverted[index] = { ...cur[index], favorite: item.favorite };
        const nextMonths = new Map(months);
        nextMonths.set(month, reverted);
        months = nextMonths;
      }
    }
  }

  function click(e: MouseEvent) {
    if (pressed) {
      pressed = false;
      return;
    }
    const el = (e.target as HTMLElement).closest<HTMLElement>('[data-month]');
    const item = itemAt(el);
    if (!item) return;
    if ((e.target as HTMLElement).closest('.heart')) {
      void toggleFavorite(el!.dataset.month!, Number(el!.dataset.index), item);
      return;
    }
    if (e.shiftKey && anchor && anchor !== item.id) void selectRange(item.id);
    else if (selection.size > 0 || (e.target as HTMLElement).closest('.pick')) toggle(item.id);
    else open(el!.dataset.month!, Number(el!.dataset.index));
  }

  // ---- scrubber (year marks along right edge on desktop)
  let scrubMarks = $derived.by(() => {
    if (!sections.length) return [];
    const seen = new Set<string>();
    const marks: { label: string; top: number; month: string }[] = [];
    for (let i = 0; i < sections.length; i++) {
      const s = sections[i];
      const y = s.month.slice(0, 4);
      if (!seen.has(y)) {
        seen.add(y);
        marks.push({ label: i === 0 ? y : y, top: s.top, month: s.month });
      }
    }
    // If all photos are in 1–2 years, show month abbreviations instead
    if (marks.length <= 2 && sections.length > 1) {
      return sections.slice(0, 10).map((s) => ({
        label: new Intl.DateTimeFormat(undefined, { month: 'short', timeZone: 'UTC' }).format(new Date(`${s.month}-01T00:00:00Z`)),
        top: s.top,
        month: s.month,
      }));
    }
    return marks.slice(0, 12);
  });

  let activeMark = $derived.by(() => {
    let best = scrubMarks[0]?.month ?? '';
    for (const m of scrubMarks) {
      if (m.top <= scrollTop + 40) best = m.month;
    }
    return best;
  });

  function jumpTo(top: number) {
    scroller?.scrollTo({ top, behavior: 'smooth' });
  }
</script>

<div class="photos">
  {#if loaded && buckets.length === 0}
    <div class="empty">
      {#if scope.album}
        <div class="art"><Icon name="albums" size={40} stroke={1.3} /></div>
        <p class="big">{scope.filter ? t.filterEmpty : t.albumEmpty}</p>
        {#if !scope.filter}<p>{t.albumEmptyHint}</p>{/if}
      {:else if scope.filter}
        <div class="art"><Icon name={scope.filter === 'favorites' ? 'heart' : 'photos'} size={40} stroke={1.3} /></div>
        <p class="big">{t.filterEmpty}</p>
        {#if scope.filter === 'favorites'}<p>{t.favoritesHint}</p>{/if}
      {:else}
        <div class="art"><Icon name="photos" size={40} stroke={1.3} /></div>
        <p class="big">{pending ? t.processing(pending) : t.photosEmpty}</p>
        <p>{t.photosHint}</p>
      {/if}
    </div>
  {/if}

  <div
    class="timeline scroller"
    class:picking={selection.size > 0}
    bind:this={scroller}
    onscroll={onScroll}
    onclick={click}
    onpointerdown={pointerDown}
    onpointermove={pointerMove}
    onpointerup={pointerEnd}
    onpointercancel={pointerEnd}
    oncontextmenu={(e) => touch && e.preventDefault()}
    onkeydown={(e) => {
      if (e.key === 'Enter') {
        const el = (e.target as HTMLElement).closest<HTMLElement>('[data-month]');
        const item = itemAt(el);
        if (item) open(el!.dataset.month!, Number(el!.dataset.index));
      }
    }}
    onloadcapture={(e) => (e.target as HTMLElement).tagName === 'IMG' && (e.target as HTMLElement).parentElement?.classList.add('shown')}
    role="grid"
    tabindex="-1"
  >
    <div class="space" style:height="{total}px">
      {#each view.headers as h (h.key)}
        {@const st = headerState(h, selection)}
        <div
          class="month"
          class:month-h={h.day === null}
          class:day={h.day !== null}
          class:day-h={h.day !== null}
          class:selecting={selection.size > 0}
          style:transform="translateY({h.y}px)"
        >
          <button
            type="button"
            class="hcheck"
            class:on={st === 'all'}
            class:some={st === 'some'}
            role="checkbox"
            aria-checked={st === 'all' ? 'true' : st === 'some' ? 'mixed' : 'false'}
            aria-label={t.selectAllIn(h.label)}
            title={t.selectAllIn(h.label)}
            onclick={(e) => {
              e.stopPropagation();
              void toggleHeader(h);
            }}
          >
            {#if st === 'all'}
              <Icon name="check" size={12} stroke={2.8} />
            {:else if st === 'some'}
              <Icon name="minus" size={12} stroke={2.8} />
            {/if}
          </button>
          <span class="mname">{h.label}</span>
          <small class="mcount">{t.photoCount(h.count)}</small>
        </div>
      {/each}

      {#each view.tiles as tl (tl.key)}
        {@const ph = ready.version >= 0 && !tl.lite ? placeholder(tl.item?.hash) : null}
        {@const sel = !!tl.item && selection.has(tl.item.id)}
        {@const fav = !!tl.item?.favorite}
        <div
          class="ph tile"
          class:sel
          class:picked={sel}
          class:is-fav={fav}
          class:selecting={selection.size > 0}
          style:transform="translate({tl.x}px, {tl.y}px)"
          style:width="{tl.w}px"
          style:height="{tl.h}px"
          style:background-color={averageColor(tl.item?.hash)}
          style:background-image={ph ? `url(${ph})` : null}
          data-month={tl.month}
          data-index={tl.index}
          data-loaded={tl.item ? '1' : '0'}
          role="gridcell"
          aria-label={tl.item ? tl.item.name : undefined}
          tabindex="0"
        >
          {#if tl.item?.thumb && !tl.lite}
            <img src={api.thumbUrl(tl.item.id)} alt="" decoding="async" draggable="false" onerror={onThumbError} />
          {:else if tl.item && !tl.lite}
            <span class="empty-icon"><Icon name={tl.item.kind === 'video' ? 'video' : 'photos'} size={26} stroke={1.4} /></span>
          {/if}
          {#if tl.item?.kind === 'video'}
            <span class="badge"><Icon name="play" size={12} fill stroke={0} />{duration(tl.item.duration)}</span>
          {/if}
          {#if tl.item && !tl.lite}
            <button
              type="button"
              class="pick check"
              role="checkbox"
              aria-checked={sel}
              aria-label={t.select}
              tabindex="-1"
            >
              <Icon name="check" size={14} stroke={3} />
            </button>
            {#if onFavorite}
              <button
                type="button"
                class="heart fav"
                class:on={fav}
                aria-pressed={fav}
                aria-label={fav ? t.removeFavorite : t.addFavorite}
                title={fav ? t.removeFavorite : t.addFavorite}
                tabindex="-1"
              >
                <Icon name="heart" size={20} stroke={1.9} fill={fav} />
              </button>
            {:else if fav}
              <span class="heart fav on" aria-label={t.favorite}>
                <Icon name="heart" size={20} stroke={1.9} fill />
              </span>
            {/if}
          {/if}
        </div>
      {/each}
    </div>
  </div>

  {#if scrubMarks.length > 1 && !phone}
    <nav class="scrubber" aria-label="Jump to date">
      {#each scrubMarks as m, idx (m.month)}
        <button type="button" class:on={activeMark === m.month} onclick={() => jumpTo(m.top)}>{m.label}</button>
        {#if idx < scrubMarks.length - 1}<span class="tick"></span>{/if}
      {/each}
    </nav>
  {/if}
</div>

<style>
  .photos {
    position: relative;
    flex: 1;
    min-height: 0;
    display: flex;
  }
  .timeline {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    overflow-x: hidden;
    scrollbar-width: none;
    contain: strict;
    outline: none;
    user-select: none;
  }
  .timeline::-webkit-scrollbar {
    display: none;
  }
  .space {
    position: relative;
  }

  /* Sticky 26px month heading & day sub-line */
  .month {
    position: absolute;
    left: 32px;
    right: 64px;
    top: 0;
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .month-h {
    height: 60px;
    z-index: 3;
    padding: 18px 0 10px;
    align-items: baseline;
    background: linear-gradient(var(--sheet) 72%, color-mix(in srgb, var(--sheet) 0%, transparent));
  }
  .month-h .mname {
    font-size: 26px;
    line-height: 1.1;
    font-weight: 600;
    letter-spacing: -0.025em;
    color: var(--ink);
  }
  .month-h .mcount {
    font-size: 13px;
    font-weight: 400;
    letter-spacing: 0;
    color: var(--ink-3);
  }
  .day-h {
    height: 34px;
    z-index: 1;
    color: var(--ink-2);
    font-size: 13.5px;
    font-weight: 500;
  }
  .day-h .mcount {
    color: var(--ink-3);
    font-size: 12.5px;
    font-weight: 400;
  }

  .hcheck {
    position: absolute;
    left: -26px;
    top: 50%;
    transform: translateY(-50%);
    display: grid;
    place-items: center;
    flex: none;
    width: 18px;
    height: 18px;
    border-radius: 5px;
    box-shadow: inset 0 0 0 1.5px var(--line-2);
    background: var(--sheet);
    color: var(--btn-ink);
    opacity: 0;
    transition: opacity 0.12s, background 0.12s;
  }
  .month-h .hcheck {
    top: 32px;
  }
  .month:hover .hcheck,
  .month.selecting .hcheck,
  .hcheck:focus-visible,
  .hcheck.on,
  .hcheck.some {
    opacity: 1;
  }
  .hcheck.on,
  .hcheck.some {
    background: var(--btn-bg);
    box-shadow: none;
  }

  /* Justified photo tiles */
  .ph {
    position: absolute;
    top: 0;
    left: 0;
    overflow: hidden;
    border-radius: 6px;
    background-color: var(--hover);
    background-size: cover;
    background-position: center;
    cursor: pointer;
    contain: layout style paint;
    -webkit-touch-callout: none;
  }
  .ph img {
    width: 100%;
    height: 100%;
    object-fit: cover;
    display: block;
    transition: transform 0.35s var(--ease), border-radius 0.25s var(--ease);
  }
  .ph:hover img {
    transform: scale(1.025);
  }
  .ph:global(.shown) {
    background-image: none !important;
  }
  .empty-icon {
    position: absolute;
    inset: 0;
    display: grid;
    place-items: center;
    color: var(--ink-3);
    pointer-events: none;
  }

  /* Video badge */
  .badge {
    position: absolute;
    right: 7px;
    bottom: 7px;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 3px 7px 3px 5px;
    border-radius: 999px;
    background: rgba(12, 13, 16, 0.62);
    color: #fff;
    font-size: 11.5px;
    font-weight: 600;
    backdrop-filter: blur(6px);
  }

  /* Hover controls: soft top shade + select circle top-left + heart top-right */
  .ph::before {
    content: '';
    position: absolute;
    inset: 0 0 auto 0;
    height: 64px;
    z-index: 1;
    pointer-events: none;
    background: linear-gradient(rgba(0, 0, 0, 0.38), transparent);
    opacity: 0;
    transition: opacity 0.15s;
  }
  .pick,
  .heart {
    position: absolute;
    top: 7px;
    z-index: 2;
    display: grid;
    place-items: center;
    width: 30px;
    height: 30px;
    border-radius: 50%;
    color: #fff;
    opacity: 0;
    transition: opacity 0.15s, transform 0.12s;
  }
  .pick {
    left: 7px;
  }
  .pick::before {
    content: '';
    position: absolute;
    inset: 4px;
    border-radius: 50%;
    box-shadow: inset 0 0 0 1.8px rgba(255, 255, 255, 0.95);
  }
  .pick :global(.ic) {
    opacity: 0;
    position: relative;
  }
  .heart {
    right: 7px;
  }
  .heart :global(.ic) {
    filter: drop-shadow(0 1px 2px rgba(0, 0, 0, 0.4));
  }
  .heart:hover,
  .pick:hover {
    transform: scale(1.1);
  }
  .heart:active,
  .pick:active {
    transform: scale(0.92);
  }
  .ph:hover::before,
  .ph:focus-visible::before,
  .picking .ph::before {
    opacity: 1;
  }
  .ph:hover .pick,
  .ph:hover .heart,
  .ph:focus-visible .pick,
  .ph:focus-visible .heart,
  .picking .ph .pick {
    opacity: 1;
  }
  /* Favorite keeps its filled heart visible without hover */
  .ph.is-fav .heart {
    opacity: 1;
  }
  .ph.picked .pick::before {
    background: #fff;
    box-shadow: none;
  }
  .ph.picked .pick :global(.ic) {
    opacity: 1;
    color: #14151a;
  }
  .ph.picked img {
    transform: scale(0.9);
    border-radius: 6px;
  }
  .ph.picked {
    background-color: var(--select) !important;
  }

  /* Scrubber */
  .scrubber {
    position: absolute;
    right: 12px;
    top: 16px;
    bottom: 24px;
    width: 44px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    align-items: flex-end;
    color: var(--ink-3);
    font-size: 12px;
    pointer-events: auto;
    z-index: 4;
  }
  .scrubber button {
    padding: 2px 6px;
    border-radius: 6px;
    color: inherit;
  }
  .scrubber button:hover,
  .scrubber button.on {
    color: var(--ink);
    background: var(--hover);
  }
  .scrubber .tick {
    width: 6px;
    height: 1px;
    background: var(--line-2);
    margin-right: 6px;
  }

  /* Empty state */
  .empty {
    position: absolute;
    inset: 0;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 6px;
    padding: 24px;
    text-align: center;
    color: var(--ink-2);
    z-index: 2;
  }
  .empty p {
    margin: 0;
    max-width: 420px;
  }
  .art {
    display: grid;
    place-items: center;
    width: 80px;
    height: 80px;
    margin-bottom: 8px;
    border-radius: 22px;
    background: var(--hover);
    color: var(--ink-3);
  }
  .big {
    color: var(--ink);
    font-weight: 600;
    font-size: 16px;
  }

  @media (max-width: 760px) {
    .month {
      left: 10px;
      right: 10px;
    }
    .hcheck {
      position: static;
      transform: none;
      display: none;
    }
    .month.selecting .hcheck {
      display: grid;
    }
    .month-h {
      height: 52px;
      padding: 14px 0 8px;
    }
    .month-h .mname {
      font-size: 24px;
    }
    .ph {
      border-radius: 3px;
    }
    .ph .pick,
    .ph .heart {
      display: none;
    }
    .ph.is-fav .heart {
      display: grid;
    }
    .picking .ph .pick {
      display: grid;
    }
  }
</style>
