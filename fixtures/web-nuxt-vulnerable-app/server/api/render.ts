import _ from 'lodash';

// Nuxt/h3 server route. The request query/body (via h3 helpers) is untrusted and
// flows into a vulnerable lodash.template call.
export default defineEventHandler(async (event) => {
  const body = await readBody(event); // readBody(event) result → body
  _.template(body);
  const q = getQuery(event).tpl; // getQuery(event) result → q
  _.template(q);
  return 'ok';
});
