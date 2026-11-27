import { Linking } from 'react-native';
import { WebView } from 'react-native-webview';

/**
 * Hermetic fixture for the built-in (spec-less) RN sinks — the RN analog of the
 * DOM-XSS check. The WebView bridge payload (user input) flows into a WebView
 * JS-injection (`injectJavaScript`) and an untrusted URL open (`Linking.openURL`).
 * No CVE'd package / spec is needed — the sinks are attacker-influenceable on their
 * own, so both must surface as synthetic confirmed findings.
 */
const webref: { injectJavaScript(js: string): void } = { injectJavaScript() {} };

export default function App() {
  return (
    <WebView
      onMessage={e => {
        const raw = e.nativeEvent.data;
        webref.injectJavaScript(raw); // MARABOU-RN-WEBVIEW-INJECT
        Linking.openURL(raw);         // MARABOU-RN-OPEN-URL
      }}
    />
  );
}
