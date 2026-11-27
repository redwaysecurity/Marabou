import React from 'react';
import DOMPurify from 'dompurify';
// A PLAIN (not dynamic/lazy) imported component: React invokes it at render, which
// Jelly does not model — the prop→param flow needs the react-prop bridge.
export default function Preview({ html }: { html: string }) {
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
}
