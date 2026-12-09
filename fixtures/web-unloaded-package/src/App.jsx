// A web SPA whose source never imports lodash, although the package is installed
// (a transitive leftover, say). The static load closure is bounded and omits it:
// every lodash advisory is `not-reachable` by proof — the Jelly-less fast path on
// the server, the same conclusion inside `runReachability` when the fork runs.
export default function App() {
  return <main>nothing from lodash here</main>;
}
