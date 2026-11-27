const { renderGreeting } = require('./greeting');
const { unusedDangerous } = require('./unused');

// Reachable from the entry: index.js calls bootstrap() at startup.
function bootstrap() {
  return renderGreeting('Hello <%= user %>', { user: 'dev' });
}

// The root component (returned by the AppRegistry factory).
function Root() {
  return null;
}

// `unusedDangerous` is exported but never called from the entry — its vulnerable
// API usage should be reported as NOT reachable.
module.exports = { bootstrap, Root, unusedDangerous };
