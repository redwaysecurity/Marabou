import _ from 'lodash';

// SvelteKit endpoint (server). The RequestEvent's `url` (a URL) and `cookies`
// carry untrusted input that flows into a vulnerable lodash.template call.
export async function GET({ url, cookies }: any) {
  const q = url.searchParams.get('q'); // url → searchParams → get (bridged)
  _.template(q);
  const session = cookies.get('session'); // cookies.get (bridged)
  _.template(session);
  return new Response('ok');
}
