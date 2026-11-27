import _ from 'lodash';
import { useEffect } from 'react';

/**
 * Hermetic fixture for a NAMED postMessage handler:
 * `window.addEventListener('message', handleMessage)` where `handleMessage` is an
 * extracted function (not an inline arrow) reading `event.data` — the shape a real
 * embed/iframe integration uses. The message payload must reach `_.template`.
 */
export function App() {
  useEffect(() => {
    const handleMessage = (event: MessageEvent) => {
      const cmd = event.data; // bound before use
      _.template(cmd);
    };
    window.addEventListener('message', handleMessage);
    return () => window.removeEventListener('message', handleMessage);
  }, []);
  return <div>embed</div>;
}
