import { useState } from 'react';
import { TextInput } from 'react-native';
import { Client } from './api';

/**
 * Hermetic fixture for GENERIC auto sink-alias detection. `q` (a TextInput) is
 * the user-input source. The axios SSRF spec here carries NO `sinkAliases`, so a
 * confirmation can only come from auto-detecting the app wrapper `Client`.
 */
export default function App() {
  const [q, setQ] = useState('');
  const base = 'https://api.example.com';

  const run = (): unknown[] => {
    const direct = Client(base).get(q); // @case:direct  (factory-call receiver)
    const c = Client(base);
    const bound = c.post(q); // @case:bound  (same-file var bound to the factory)
    const constant = Client(base).get('/static/catalog'); // @case:negative  (no user input)
    return [direct, bound, constant];
  };

  return <TextInput value={q} onChangeText={setQ} onSubmitEditing={run} />;
}
