import { useState } from 'react';
import { importFeed } from '../lib/feedImport.js';

export default function CatalogImporter() {
  const [source, setSource] = useState('<catalog/>');
  const [result, setResult] = useState('');
  function handleImport() {
    setResult(importFeed(source));
  }
  return (
    <section>
      <textarea value={source} onChange={(e) => setSource(e.target.value)} />
      <button onClick={handleImport}>Import</button>
      <pre>{result}</pre>
    </section>
  );
}
