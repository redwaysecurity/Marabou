import React, { useState } from 'react';
import Editor from './components/Editor';
import Preview from './components/Preview';
// Child raises a CALLBACK prop with the user value; parent lifts it into state and
// passes it down to another child as a data prop.
export default function App() {
  const [html, setHtml] = useState('');
  return (<div><Editor onChange={(v) => setHtml(v)} /><Preview html={html} /></div>);
}
