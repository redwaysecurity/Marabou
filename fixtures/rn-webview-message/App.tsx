import _ from 'lodash';
import { WebView } from 'react-native-webview';

/**
 * Hermetic fixture for the WebView bridge — the #1 user-input source of a
 * WebView-shell RN app. The embedded web content posts a message; the native
 * side reads `event.nativeEvent.data` (NOT the bare event param) and uses it.
 * The payload must reach the vulnerable `_.template` call.
 */
export default function App() {
  return (
    <WebView
      source={{ uri: 'https://app.example.com' }}
      onMessage={e => {
        // Inline parse (the real pattern: handleEvent(JSON.parse(e.nativeEvent.data))).
        _.template(JSON.parse(e.nativeEvent.data));
        // Stored-binding variant.
        const raw = e.nativeEvent.data;
        const cfg = JSON.parse(raw);
        _.template(cfg);
      }}
    />
  );
}
