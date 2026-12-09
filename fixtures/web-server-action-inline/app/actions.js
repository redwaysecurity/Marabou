'use server';

import template from 'lodash';

// The FormData read is passed INLINE to the sink: no declarator is derived from
// `formData`, and the framework (not the app) calls the action, so Jelly has no
// variable for the parameter — the source must anchor on the accessor call itself.
export async function renderInline(formData) {
  const compiled = template.template(formData.get('greeting'));
  return { html: compiled({ who: 'reader' }) };
}
