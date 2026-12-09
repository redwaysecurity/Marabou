import { createServer } from 'node:http';
import _ from 'lodash';

// A development helper that the team also runs on the shared preview box: declared
// as a runtime script, it loads a devDependency and feeds it a request parameter.
createServer((req, res) => {
  const tpl = new URL(req.url, 'http://localhost').searchParams.get('tpl');
  res.end(_.template(tpl)({}));
}).listen(5174);
