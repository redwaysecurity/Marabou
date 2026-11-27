import { useEffect } from 'react';

// DOM-XSS: untrusted URL input flows into HTML sinks without sanitization.
export function App() {
  useEffect(() => {
    const el = document.getElementById('out');
    const h = location.hash;
    if (el) el.innerHTML = h;              // SINK: innerHTML =
  }, []);

  const q = location.search;
  return <div dangerouslySetInnerHTML={{ __html: q }} />;   // SINK: dangerouslySetInnerHTML
}
