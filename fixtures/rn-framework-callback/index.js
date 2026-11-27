import { AppRegistry } from 'react-native';
import App from './src/App';

// RN calls this provider and renders the returned component — no JS call to App
// exists, so without a framework model the whole component tree is unreachable.
AppRegistry.registerComponent('rnframeworkcallback', () => App);
