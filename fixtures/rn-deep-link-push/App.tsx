import _ from 'lodash';
import { Linking } from 'react-native';
import messaging from '@react-native-firebase/messaging';

/**
 * Hermetic fixture for RN callback payload sources. A deep link
 * (`Linking.addEventListener('url', e => e.url)`) and an FCM push
 * (`messaging().onMessage(m => m.data)`) deliver attacker-supplied data as a
 * PROPERTY of the callback param (the bare param never materializes). Both must
 * reach the vulnerable `_.template` call.
 */
export function App() {
  Linking.addEventListener('url', e => {
    const u = e.url;
    _.template(u);
  });
  messaging().onMessage(m => {
    const d = m.data;
    _.template(d);
  });
}
