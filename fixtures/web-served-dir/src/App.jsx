// A web SPA whose source never imports lodash. A backend in another language also
// serves `static/`, where `vendor/widget.js` does use it: with the directory
// declared (`--served-dir static`, `projects.served_dirs`) lodash is loaded;
// without it the scan cannot know, and the closure omits the package.
export default function App() {
  return <main>the widget is loaded by a script tag the backend writes</main>;
}
