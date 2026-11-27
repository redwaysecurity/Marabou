import { AppRegistry } from 'react-native';
import App from './App';

// Entry point so Marabou detects a root and resolves the app module closure.
AppRegistry.registerComponent('taintConstructs', () => App);
