import _ from 'lodash';
import { WebView } from 'react-native-webview';
import messaging from '@react-native-firebase/messaging';

/**
 * Hermetic fixture for the RN derived-binding pass (v3). Jelly doesn't propagate
 * property reads, so a DEEP chain off an RN callback payload — `const url =
 * data.url` where `data = JSON.parse(e.nativeEvent.data)`, or `const cmd =
 * m.data.command` — needs its own anchor. Both must reach `_.template`.
 * (Same-function only; a payload passed to a dispatcher is cross-function.)
 */
export function FromWebView() {
  return (
    <WebView
      onMessage={e => {
        const data = JSON.parse(e.nativeEvent.data);
        const url = data.url; // derived off the parsed WebView payload
        _.template(url);
      }}
    />
  );
}

export function FromPush() {
  messaging().onMessage(m => {
    const cmd = m.data.command; // derived off the push message (m.data.command)
    _.template(cmd);
  });
}
