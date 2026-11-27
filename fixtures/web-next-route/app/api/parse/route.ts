import yaml from 'js-yaml';

// Next App Router route handler. The POST body is attacker-controlled and is
// parsed by js-yaml's load() (prototype-pollution sink, CVE-2025-64718).
export async function POST(request: Request): Promise<Response> {
  const body = await request.text();   // SOURCE: request body
  const data = yaml.load(body);        // SINK: js-yaml load
  return Response.json(data);
}
