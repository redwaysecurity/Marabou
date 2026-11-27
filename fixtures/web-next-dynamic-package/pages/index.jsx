// The shell page of a micro-frontend: it renders nothing of its own, it only
// lazily loads the package that holds the UI.
import dynamic from 'next/dynamic';

export default function Home() {
  const Module = dynamic(() => import('@acme/ui'));
  return <Module route="report" />;
}
