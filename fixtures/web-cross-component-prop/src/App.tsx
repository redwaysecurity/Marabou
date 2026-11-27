import React, { useState } from 'react';
import Preview from './components/Preview';
// Parent holds the controlled input; the user value crosses to a CHILD via a data prop.
export default function App() {
  const [draft, setDraft] = useState('');
  return (
    <div>
      <textarea value={draft} onChange={(e) => setDraft(e.target.value)} />
      <Preview html={draft} />
    </div>
  );
}
