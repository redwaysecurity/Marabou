import { useState } from 'react';
import { TextInput } from 'react-native';
import { Api } from './api';

/**
 * Hermetic fixture for the `sinkAliases` mechanism. A TextInput is the user-input
 * source `q`. Each call routes through the app's `Api(base).GET(...)` wrapper —
 * the taint sink is the wrapper call argument (a spec declares
 * `sinkAliases: [{ method: GET }]`). The E2E targets each `Api(...).GET(...) //
 * @case:NAME` line and asserts user input reaches it, except `@case:negative`.
 */
export default function App() {
  const [q, setQ] = useState('');
  const base = 'https://api.example.com';

  const run = (): unknown[] => {
    const direct = Api(base).GET(q); // @case:direct  (user input straight into the wrapper arg)
    const templated = Api(base).GET(`/search/${q}`); // @case:template  (via a URL template)
    const constant = Api(base).GET('/static/catalog'); // @case:negative  (constant — no user input)
    return [direct, templated, constant];
  };

  return <TextInput value={q} onChangeText={setQ} onSubmitEditing={run} />;
}
