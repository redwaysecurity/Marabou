import _ from 'lodash';

// Next.js pages API route (server). The HTTP request query is untrusted input
// and flows into a vulnerable lodash.template call (command-injection gadget).
export default function handler(req: any, res: any) {
  const tpl = req.query.tpl; // web-server:request source
  const compiled = _.template(tpl); // SINK: lodash.template (server)
  res.send(compiled());
}
