import { imageSize } from 'image-size';

// Hermetic fixture: the file-upload idiom with a typed-array WRAP between the read
// and the sink, INSIDE the `.then` callback — `imageSize(new Uint8Array(buffer))`.
// Mirrors the corpus case CVE-2025-71329 (ImageUploader). The gap over
// web-file-arraybuffer: Jelly materializes NO var for the callback param when its
// only use is the argument of a native constructor, so the file receiver is
// bridged straight to the `new Uint8Array(...)` expression, which DOES have a var.
function measureUpload(bytes) {
  return imageSize(bytes); // SINK
}

export function App() {
  function handleFile(event) {
    const file = event.target.files && event.target.files[0];
    if (!file) return;
    file.arrayBuffer().then((buffer) => measureUpload(new Uint8Array(buffer)));
  }
  return <input type="file" accept="image/*" onChange={handleFile} />;
}
