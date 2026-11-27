import _ from 'lodash';

// Remix route module. `loader`/`action` run on the SERVER; their `request`
// (Web Request) and `params` (dynamic route segments) are untrusted input that
// flows into a vulnerable lodash.template call.
export async function loader({ request, params }: any) {
  // URL query — exercises the new URL(...).searchParams.get() bridge.
  const q = new URL(request.url).searchParams.get('q');
  _.template(q); // SINK (server, via URL query)

  // Dynamic route segment — the `params` source.
  _.template(params.id); // SINK (server, via path param)
  return null;
}

export async function action({ request }: any) {
  const form = await request.formData(); // request body source
  _.template(form); // SINK (server, via form body)
  return null;
}

export default function Search() {
  return null;
}
