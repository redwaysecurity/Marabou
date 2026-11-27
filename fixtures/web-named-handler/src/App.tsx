import _ from 'lodash';
import { useState } from 'react';

/**
 * Hermetic fixture for NAMED / extracted event handlers — the dominant modern-React
 * shape (a corpus audit found a canonical form app detecting 0 sources because it
 * used `onChange={this.changeX}` / `onChange={handleChange}` instead of an inline
 * arrow). The extracted handler reads `e.target.value`; it must reach `_.template`.
 */
export function App() {
  const [q, setQ] = useState('');
  const handleChange = (e: React.ChangeEvent<HTMLInputElement>) => setQ(e.target.value);
  const run = () => _.template(q);
  return <input onChange={handleChange} onBlur={run} />;
}
