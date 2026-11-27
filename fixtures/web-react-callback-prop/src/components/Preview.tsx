import React from 'react';
import DOMPurify from 'dompurify';
export default function Preview({ html }: { html: string }) {
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
}
