import { XMLParser, XMLBuilder } from 'fast-xml-parser';

// The same library transform and sink as web-library-instance, but the instances
// are built INLINE: `new XMLParser().parse(x)` has no declarator to root the
// chain at, so the walk from the callee must cross the `new` expression itself.
// Six corpus apps (xmldom/@xmldom) use exactly this shape and read `no-path`.
export function importFeed(xmlSource) {
  const parsed = new XMLParser({ ignoreAttributes: false }).parse(xmlSource);
  return new XMLBuilder({ cdataPropName: '__cdata' }).build({ catalog: { note: { __cdata: JSON.stringify(parsed) } } });
}
