import { defineConfig, type Plugin } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';

/** The service worker must be served from /sw.js to control the whole
 * origin. In a build it is its own entry, written as plain /sw.js; during
 * development this serves src/sw.ts there, compiled as a module. */
function serviceWorker(): Plugin {
  return {
    name: 'kerosene-sw',
    configureServer(server) {
      server.middlewares.use('/sw.js', async (_req, res, next) => {
        try {
          const r = await server.transformRequest('/src/sw.ts');
          if (!r) return next();
          res.setHeader('Content-Type', 'text/javascript');
          res.setHeader('Cache-Control', 'no-cache');
          res.end(r.code);
        } catch (e) {
          next(e);
        }
      });
    },
  };
}

// Everything ships inside the Rust binary: no CDN, no external fonts,
// no inline scripts (the server's CSP is script-src 'self').
export default defineConfig({
  plugins: [svelte(), serviceWorker()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
    target: 'es2022',
    sourcemap: false,
    rollupOptions: {
      input: { index: 'index.html', sw: 'src/sw.ts' },
      output: {
        entryFileNames: (chunk) => (chunk.name === 'sw' ? 'sw.js' : 'assets/[name]-[hash].js'),
      },
    },
  },
  // The key worker imports its WebAssembly glue as a module.
  worker: { format: 'es' },
  server: {
    // `npm run dev` against a running `kerosene serve` on 8443.
    proxy: {
      '/api': {
        target: 'https://localhost:8443',
        secure: false,
        changeOrigin: true,
        configure: (proxy) => {
          proxy.on('proxyReq', (req) => req.setHeader('origin', 'https://localhost:8443'));
        },
      },
    },
  },
});
