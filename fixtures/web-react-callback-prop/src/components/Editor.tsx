import React, { useState } from 'react';
export default function Editor({ onChange }: { onChange: (v: string) => void }) {
  const [t, setT] = useState('');
  return <textarea value={t} onChange={(e) => { setT(e.target.value); onChange(e.target.value); }} />;
}
