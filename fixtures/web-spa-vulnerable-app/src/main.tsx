// React web entry point: mounts the root component into the DOM. This
// `createRoot(...).render(...)` call is what Marabou detects as the web entry
// (the analogue of React Native's AppRegistry.registerComponent).
import { createRoot } from 'react-dom/client';
import { App } from './App';

const container = document.getElementById('root');
createRoot(container).render(<App />);
