import _ from 'lodash';

/**
 * Hermetic fixture for web file input. A user-selected `<input type=file>` is read
 * with FileReader; the file content (`reader.result`) is attacker-controlled and
 * must reach the vulnerable `_.template` call. Realistic shape: the content is
 * bound before use (the pure inline `sink(reader.result)` is a Jelly limit).
 */
export function App() {
  const reader = new FileReader();
  reader.onload = () => {
    const text = reader.result;
    _.template(text);
  };
  return <input type="file" onChange={e => reader.readAsText(e.target.files[0])} />;
}
