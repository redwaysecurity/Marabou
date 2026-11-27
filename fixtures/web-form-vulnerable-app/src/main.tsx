// React web entry — mounts the root. `createRoot(...)` is the web entry Marabou detects.
import { createRoot } from 'react-dom/client';
import { App } from './App';

const container = document.getElementById('root');
createRoot(container).render(<App />);
