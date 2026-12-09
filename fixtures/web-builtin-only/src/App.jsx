import { useEffect, useRef } from 'react';

// No vulnerable package is used here (lodash is installed and never imported):
// the only finding is the app's own DOM-XSS.
export default function App() {
  const out = useRef(null);
  useEffect(() => {
    const banner = new URLSearchParams(window.location.search).get('banner');
    out.current.innerHTML = banner;
  }, []);
  return <div ref={out} />;
}
