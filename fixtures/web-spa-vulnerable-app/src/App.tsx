import _ from 'lodash';
import { useState } from 'react';

/**
 * Hermetic web-app fixture: two browser user-input sources reach a vulnerable
 * `lodash.template` call (a command-injection gadget), exercising the web taint
 * taxonomy end-to-end.
 *
 * Source A: the URL query string (`location.search`) → template.
 * Source B: a typed value (`onChange` → `e.target.value`) → React state → template.
 */
export function App() {
  const [name, setName] = useState('');

  // A — the URL query flows straight into the sink.
  const query = location.search;
  _.template(query);

  // B — the typed value reaches the sink via the useState setter.
  _.template(name);

  return <input value={name} onChange={(e) => setName(e.target.value)} />;
}
