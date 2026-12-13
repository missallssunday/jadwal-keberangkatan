'use strict';

/*
 * Service worker JADWAL KEBERANGKATAN.
 * - Tidak pernah menyimpan respons API/login: data akun tetap dari server.
 * - Halaman dan aset statis memakai network-first agar pembaruan langsung terpakai.
 * - Gambar/ikon memakai cache-first agar aplikasi tetap ringan saat dibuka ulang.
 */
const CACHE_NAME = 'jadwal-keberangkatan-v4';
const APP_SHELL = [
  '/',
  '/index.html',
  '/css/style.css',
  '/js/javascript.js',
  '/manifest.json?v=2',
  '/assets/images/TEST.png?v=2',
  '/assets/images/logo.png?v=2',
  '/assets/icons/favicon-32.png?v=2',
  '/assets/icons/apple-touch-icon.png?v=2',
  '/assets/icons/icon-192.png?v=2',
  '/assets/icons/icon-512.png?v=2',
  '/assets/icons/icon-maskable-512.png?v=2'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) => cache.addAll(APP_SHELL))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((key) => key !== CACHE_NAME).map((key) => caches.delete(key))))
      .then(() => self.clients.claim())
  );
});

function isCacheableAsset(url) {
  return /\.(png|jpe?g|webp|gif|svg|ico|woff2?|ttf)$/i.test(url.pathname);
}

async function networkFirst(request, fallbackUrl) {
  const cache = await caches.open(CACHE_NAME);
  try {
    const response = await fetch(request);
    if (response && response.ok) cache.put(request, response.clone());
    return response;
  } catch (error) {
    const cached = await cache.match(request);
    if (cached) return cached;
    if (fallbackUrl) {
      const fallback = await cache.match(fallbackUrl);
      if (fallback) return fallback;
    }
    throw error;
  }
}

async function cacheFirst(request) {
  const cache = await caches.open(CACHE_NAME);
  const cached = await cache.match(request);
  if (cached) return cached;
  const response = await fetch(request);
  if (response && response.ok) cache.put(request, response.clone());
  return response;
}

self.addEventListener('fetch', (event) => {
  const request = event.request;
  if (request.method !== 'GET') return;

  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;

  /* API autentikasi, jadwal, dan data akun tidak boleh di-cache. */
  if (url.pathname.startsWith('/api/')) return;

  if (request.mode === 'navigate') {
    event.respondWith(networkFirst(request, '/index.html'));
    return;
  }

  if (isCacheableAsset(url)) {
    event.respondWith(cacheFirst(request));
    return;
  }

  event.respondWith(networkFirst(request));
});
