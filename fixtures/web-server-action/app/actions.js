'use server';

import template from 'lodash';

// A Server Action: `formData` is the request body, handed to this function by the
// framework. Nothing calls `renderGreeting` in JavaScript, so Jelly has no variable
// for `formData` itself — the source must anchor on what the function DOES with it.
export async function renderGreeting(formData) {
  const source = String(formData.get('greeting') || '');
  const compiled = template.template(source);
  return { html: compiled({ who: 'reader' }) };
}
