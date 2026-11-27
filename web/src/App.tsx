import { lazy, Suspense } from 'react';
import { BrowserRouter, Link, Route, Routes } from 'react-router-dom';
// The landing route is eager (first paint); the rest are code-split so their
// heavy deps (CodeMirror, reactflow, react-markdown — only FindingDetail needs
// them) don't ship in the initial bundle.
import { ProjectsDashboard } from './screens/ProjectsDashboard';

const ProjectView = lazy(() => import('./screens/ProjectView').then((m) => ({ default: m.ProjectView })));
const VulnerabilitiesList = lazy(() =>
  import('./screens/VulnerabilitiesList').then((m) => ({ default: m.VulnerabilitiesList })),
);
const ScanDiffScreen = lazy(() => import('./screens/ScanDiff').then((m) => ({ default: m.ScanDiffScreen })));
const FindingDetail = lazy(() => import('./screens/FindingDetail').then((m) => ({ default: m.FindingDetail })));
const SpecsManager = lazy(() => import('./screens/SpecsManager').then((m) => ({ default: m.SpecsManager })));
const SpecsLibrary = lazy(() => import('./screens/SpecsLibrary').then((m) => ({ default: m.SpecsLibrary })));
const FlowGraphView = lazy(() => import('./screens/FlowGraphView').then((m) => ({ default: m.FlowGraphView })));
const ScanLogView = lazy(() =>
  import('./screens/ScanLogView').then((m) => ({ default: m.ScanLogView })),
);

export function App() {
  return (
    <BrowserRouter>
      <header className="rail">
        <div className="rail-inner">
          <Link to="/" className="brand">
            <span className="brand-chip">
              <img src="/marabou-mark.png" alt="Marabou" />
            </span>
            <span className="wordmark">Marabou</span>
            <span className="tagline">software supply chain analysis</span>
          </Link>
          <nav className="rail-nav">
            <Link className="btn-sm secondary" to="/specs">
              Spec library
            </Link>
          </nav>
        </div>
      </header>
      <main className="page">
        <Suspense fallback={<p className="muted">Loading…</p>}>
          <Routes>
            <Route path="/" element={<ProjectsDashboard />} />
            <Route path="/projects/:id" element={<ProjectView />} />
            <Route path="/projects/:id/vulnerabilities" element={<VulnerabilitiesList />} />
            <Route path="/projects/:id/diff" element={<ScanDiffScreen />} />
            <Route path="/projects/:id/specs" element={<SpecsManager />} />
            <Route path="/specs" element={<SpecsLibrary />} />
            <Route path="/findings/:id" element={<FindingDetail />} />
            <Route path="/findings/:id/flow" element={<FlowGraphView />} />
            <Route path="/analyses/:id/log" element={<ScanLogView />} />
          </Routes>
        </Suspense>
      </main>
    </BrowserRouter>
  );
}
