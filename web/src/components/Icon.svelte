<script lang="ts">
  import { icons, type IconDef, type IconName } from '../lib/icons';

  let {
    name,
    size = 20,
    stroke = 1.6,
    fill = false,
    class: className = '',
  }: { name: IconName; size?: number; stroke?: number; fill?: boolean; class?: string } = $props();

  let def = $derived<IconDef>(icons[name]);
</script>

<svg
  class="ic {className}"
  width={size}
  height={size}
  viewBox="0 0 24 24"
  fill={fill ? 'currentColor' : 'none'}
  stroke="currentColor"
  stroke-width={stroke}
  stroke-linecap="round"
  stroke-linejoin="round"
  aria-hidden="true"
>
  {#if typeof def === 'string'}
    <path d={def} />
  {:else}
    {#if def.rects}
      {#each def.rects as r}
        <rect x={r[0]} y={r[1]} width={r[2]} height={r[3]} rx={r[4]} />
      {/each}
    {/if}
    {#if def.circles}
      {#each def.circles as c}
        <circle cx={c[0]} cy={c[1]} r={c[2]} />
      {/each}
    {/if}
    {#if def.d}
      <path d={def.d} />
    {/if}
  {/if}
</svg>

<style>
  .ic {
    flex: none;
    display: block;
  }
</style>
