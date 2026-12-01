import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { VitePWA } from 'vite-plugin-pwa';
import path from 'path';
import { defineConfig } from 'vite';

export default defineConfig(() => {
  const hmrDisabled = process.env.DISABLE_HMR === 'true' || Boolean(process.env.K_SERVICE);

  return {
    plugins: [
      react(),
      tailwindcss(),
      ...(hmrDisabled
        ? [
            {
              name: 'cck-disable-hmr-client-ws',
              enforce: 'post' as const,
              transform(code: string, id: string) {
                if (id.replace(/\\/g, '/').endsWith('vite/dist/client/client.mjs')) {
                  return code
                    .replace(
                      'else throw new SendBeforeConnectError("send was called before connect");',
                      'else return;'
                    )
                    .replace(
                      'await wsTransport.connect(handlers);',
                      'return; /* HMR disabled: WebSocket connect skipped */'
                    )
                    .replace('wsTransport.send(data);', '/* HMR disabled: transport.send no-op */')
                    .replace(
                      'ws.send(JSON.stringify(data));',
                      'if (ws && ws.readyState === 1) ws.send(JSON.stringify(data));'
                    );
                }
                return null;
              },
            },
          ]
        : []),
      VitePWA({
        registerType: 'autoUpdate',
        manifest: false, // Uses public/manifest.json
        workbox: {
          maximumFileSizeToCacheInBytes: 5 * 1024 * 1024,
          globPatterns: ['**/*.{js,css,html,ico,png,svg}'],
          navigateFallback: '/index.html',
          navigateFallbackDenylist: [/^\/api\/.*/, /^\/health/],
          runtimeCaching: [
            {
              urlPattern: /^https:\/\/fonts\.googleapis\.com\/.*/i,
              handler: 'CacheFirst',
              options: {
                cacheName: 'google-fonts-cache',
                expiration: { maxEntries: 10, maxAgeSeconds: 60 * 60 * 24 * 365 },
              },
            },
          ],
        },
        devOptions: {
          enabled: false,
        },
      }),
    ],
    resolve: {
      alias: {
        '@': path.resolve(import.meta.dirname || '.', '.'),
      },
    },
    server: {
      hmr: !hmrDisabled,
      ws: hmrDisabled ? (false as const) : undefined,
      watch: hmrDisabled ? null : {},
      allowedHosts: true as const,
    },
  };
});

