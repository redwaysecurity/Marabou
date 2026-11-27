import { useState } from 'react';
import forge from 'node-forge';

// Hermetic fixture: user input crosses the vulnerable library's OWN transform
// (`forge.util.decode64`) on the way to its vulnerable sink (`forge.asn1.fromDer`
// / `.validate`). Jelly does not model decode64 as taint-transparent, so the
// chain breaks unless the transform-inside-a-spec'd-library bridge carries it.
function verifyLicense(pemOrDer) {
  const der = forge.util.decode64(pemOrDer);   // library transform (re-encode only)
  const asn1 = forge.asn1.fromDer(der);        // SINK
  return forge.asn1.validate(asn1, {}, {}, []);// SINK
}

export function App() {
  const [license, setLicense] = useState('');
  function onCheck() { verifyLicense(license); } // user input -> sink
  return (
    <div>
      <input value={license} onChange={(e) => setLicense(e.target.value)} />
      <button onClick={onCheck}>verify</button>
    </div>
  );
}
