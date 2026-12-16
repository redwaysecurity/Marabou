import { NextResponse, type NextRequest } from 'next/server';
import yaml from 'js-yaml';

// Next 16 request interceptor (middleware.ts before it). Next calls `proxy` for
// every matching request; nothing in the app imports this file.
export function proxy(req: NextRequest) {
  const flags = yaml.load(req.nextUrl.searchParams.get('flags') ?? ''); // SOURCE → SINK
  const res = NextResponse.next();
  res.headers.set('x-flags', JSON.stringify(flags));
  return res;
}

export const config = { matcher: ['/app/:path*'] };
