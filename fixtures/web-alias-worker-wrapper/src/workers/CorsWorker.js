// A same-origin blob that imports the real worker script: the blob is built from
// nothing but the URL the constructor is handed.
export class CorsWorker extends Worker {
  constructor(url, options) {
    const objectURL = URL.createObjectURL(new Blob([`importScripts(${JSON.stringify(url.toString())});`], { type: 'application/javascript' }));
    super(objectURL, options);
  }
}
