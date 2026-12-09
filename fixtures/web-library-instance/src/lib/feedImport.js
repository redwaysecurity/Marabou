import { XMLParser, XMLBuilder } from 'fast-xml-parser';

// INSTANCES of the vulnerable library, built once at module scope.
const parser = new XMLParser({ ignoreAttributes: false });
const builder = new XMLBuilder({ cdataPropName: '__cdata' });

// `parser.parse(x)` is the library's own transform behind a receiver: its
// result is derived from the input, and only the builder call is the sink.
export function importFeed(xmlSource) {
  const parsed = parser.parse(xmlSource);
  return builder.build({ catalog: { note: { __cdata: JSON.stringify(parsed) } } });
}
