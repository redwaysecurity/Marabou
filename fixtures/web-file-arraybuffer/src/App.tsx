import * as XLSX from 'xlsx';

/**
 * Hermetic fixture for the modern File-reading idiom: a user-selected
 * `<input type=file>` is read with `file.arrayBuffer()` (Promise<ArrayBuffer>),
 * and the resulting buffer — attacker-controlled — must reach the vulnerable
 * `XLSX.read` call and confirm. Mirrors the corpus case CVE-2021-32012
 * (SpreadsheetImporter). The break the FileReader fixture does NOT cover:
 * File.arrayBuffer()'s promised value carrying the receiver's taint.
 */
function readWorkbook(buffer: ArrayBuffer) {
  return XLSX.read(buffer, { type: 'array' }); // SINK
}

export function App() {
  function handleFile(event: any) {
    const file = event.target.files[0];               // SOURCE: file input
    file.arrayBuffer().then((buffer: ArrayBuffer) => { // File.arrayBuffer → Promise
      readWorkbook(buffer);                            // cross-function → sink
    });
  }
  return <input type="file" accept=".xlsx" onChange={handleFile} />;
}
