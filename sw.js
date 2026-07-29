// AIPOWER service worker — caches the app shell so it opens even offline
// and satisfies the "installable PWA" requirement (a fetch handler is needed).
const CACHE_NAME = 'aipower-shell-v1';
const SHELL_FILES = ['/', '/index.html', '/icon-192.png', '/icon-512.png', '/manifest.json'];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(SHELL_FILES)).catch(() => {})
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((names) =>
      Promise.all(names.filter((n) => n !== CACHE_NAME).map((n) => caches.delete(n)))
    )
  );
  self.clients.claim();
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);

  // Never cache API calls (chat / state / weather) — they must always be fresh.
  if (url.pathname.startsWith('/.netlify/functions/') || url.hostname.includes('open-meteo') ||
      url.hostname.includes('nominatim') || url.hostname.includes('arcgisonline') ||
      url.hostname.includes('cartocdn')) {
    return; // let the browser handle it normally (network)
  }

  event.respondWith(
    caches.match(event.request).then((cached) => {
      const network = fetch(event.request)
        .then((resp) => {
          if (resp && resp.ok && event.request.method === 'GET') {
            const clone = resp.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(event.request, clone));
          }
          return resp;
        })
        .catch(() => cached);
      return cached || network;
    })
  );
});
