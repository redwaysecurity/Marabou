import _ from 'lodash';

// Next.js app-router route handler (server). The request BODY is untrusted and
// flows directly into lodash.template.
export async function POST(request: Request) {
  const body = await request.text(); // web-server:request source (body read)
  const compiled = _.template(body); // SINK: lodash.template (server)
  return new Response(compiled());
}
