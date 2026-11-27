import { useState } from 'react';
import { useNavigate } from 'react-router-dom';

/**
 * Hermetic fixture for the `returnedSinks` mechanism. A text input is the
 * user-input source `q` (web `onChange` → `e.target.value` → `setQ`). The
 * vulnerable callable is the value RETURNED by `useNavigate()` — the taint sink
 * is a call of that returned binding (`navigate(...)`), not the `useNavigate()`
 * call itself. A spec declares `returnedSinks: [{ factory: 'useNavigate' }]`.
 * The E2E targets each marked navigation line and asserts user input reaches it,
 * except the constant one.
 */
export default function App() {
  const [q, setQ] = useState('');
  const navigate = useNavigate();

  const run = (): void => {
    navigate(q); // @case:direct  (user input straight into the returned callable)
    navigate(`/go/${q}`); // @case:template  (via a path template)
    navigate('/home'); // @case:negative  (constant — no user input)
  };

  return <input value={q} onChange={(e) => setQ(e.target.value)} onBlur={run} />;
}
