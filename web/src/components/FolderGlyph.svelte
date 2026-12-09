<script lang="ts">
  // Obsidian folder glyph matching #folder in the Obsidian & Chrome mockup.
  // References the shared #g-folder linearGradient defined in App.svelte.
  let { width = 20, height = 16, class: className = '' }: { width?: number; height?: number; class?: string } = $props();
</script>

<svg class="folder-glyph {className}" {width} {height} viewBox="0 0 32 26" aria-hidden="true">
  <path
    d="M3.5 1h8.2c.9 0 1.7.4 2.3 1l2.1 2.2c.4.4.9.6 1.5.6H28.5c1.4 0 2.5 1.1 2.5 2.5v15.2c0 1.4-1.1 2.5-2.5 2.5h-25C2.1 25 1 23.9 1 22.5v-19C1 2.1 2.1 1 3.5 1z"
    fill="url(#g-folder)"
  />
  <path d="M1.6 8.4h28.8" stroke="var(--folder-lip)" stroke-width=".8" fill="none" />
</svg>

<style>
  .folder-glyph {
    flex: none;
    display: block;
  }
</style>
