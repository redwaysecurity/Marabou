import { useState } from 'react';
import { compileTheme } from './lib/themeCompiler.js';

export function App() {
  const [css, setCss] = useState('.button { color: red; }');
  return (
    <section>
      <textarea value={css} onChange={(e) => setCss(e.target.value)} />
      <style dangerouslySetInnerHTML={{ __html: compileTheme(css) }} />
    </section>
  );
}
