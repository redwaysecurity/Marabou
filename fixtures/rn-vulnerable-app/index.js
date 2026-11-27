// React Native entry point: registers the root component and runs startup code.
const { AppRegistry } = require('react-native');
const { bootstrap, Root } = require('./src/app');

AppRegistry.registerComponent('MarabouApp', () => Root);

// Startup work that runs at app load (a common RN pattern).
bootstrap();
