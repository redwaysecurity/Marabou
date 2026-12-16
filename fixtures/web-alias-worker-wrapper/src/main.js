import { CorsWorker } from '@/workers/CorsWorker';

// The wrapper is imported through an alias; every use passes a literal URL.
function start() {
  const worker = new CorsWorker(new URL('./workers/render.worker.js', import.meta.url));
  worker.postMessage({ tpl: location.hash.slice(1) });
}
start();
