import { useState } from 'react';
import { createDraftId } from './lib/ids.js';

export function App() {
  const [length, setLength] = useState('10');
  const [ids, setIds] = useState([]);
  function handleAdd() {
    setIds((current) => [...current, createDraftId(Number(length))]);
  }
  return (
    <section>
      <input value={length} onChange={(e) => setLength(e.target.value)} />
      <button onClick={handleAdd}>New draft</button>
      <ul>{ids.map((id) => <li key={id}>{id}</li>)}</ul>
    </section>
  );
}
