<script lang="ts">
  import logoFull from '../assets/logo.png';
  // The top-bar mark at exactly 1x, 2x and 3x of its 40 px width, made from
  // logo.png with Lanczos in linear light, so the browser never scales the
  // thin ring down (which made it look pixelated).
  import logo40 from '../assets/logo-40.png';
  import logo80 from '../assets/logo-80.png';
  import logo120 from '../assets/logo-120.png';

  let {
    width = 40,
    small = true,
    word = true,
    stacked = false,
  }: { width?: number; small?: boolean; word?: boolean; stacked?: boolean } = $props();
</script>

<span class="logo" class:stacked>
  <img
    class="mark"
    src={small ? logo40 : logoFull}
    srcset={small ? `${logo40} 1x, ${logo80} 2x, ${logo120} 3x` : undefined}
    style:width="{width}px"
    width={small ? 40 : 640}
    height={small ? 23 : 367}
    alt=""
    aria-hidden="true"
    draggable="false"
  />
  {#if word}<span class="word">Kerosene</span>{/if}
</span>

<style>
  .logo {
    display: inline-flex;
    align-items: center;
    gap: 10px;
    color: var(--ink);
  }
  .logo.stacked {
    flex-direction: column;
    gap: 8px;
  }
  .mark {
    display: block;
    height: auto;
    max-width: none;
  }
  .word {
    font-weight: 600;
    font-size: 17px;
    letter-spacing: -0.015em;
  }
</style>
