// The app's runtime never touches postcss: it is a build-time dependency.
import React from 'react';

export const App = () => React.createElement('h1', null, 'hello');
