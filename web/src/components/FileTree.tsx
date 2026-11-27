import { useEffect, useRef, useState } from 'react';
import { fetchTree, type TreeEntry } from '../api';

interface NodeProps {
  projectId: string;
  entry: TreeEntry;
  depth: number;
  selected: string | null;
  onOpen: (path: string) => void;
}

function TreeNode({ projectId, entry, depth, selected, onOpen }: NodeProps) {
  const [open, setOpen] = useState(false);
  const [children, setChildren] = useState<TreeEntry[] | null>(null);
  const rowRef = useRef<HTMLDivElement>(null);

  const isSelected = selected === entry.path;
  const onPathToSelected =
    entry.type === 'dir' && selected != null && selected.startsWith(entry.path + '/');

  async function loadChildren(): Promise<void> {
    if (children) return;
    const r = await fetchTree(projectId, entry.path);
    setChildren(r.entries);
  }

  async function toggle(): Promise<void> {
    if (entry.type === 'file') return onOpen(entry.path);
    const next = !open;
    setOpen(next);
    if (next) await loadChildren();
  }

  // Follow the selection: auto-expand every directory on the path to the
  // selected file (cascades down as children mount and run this effect).
  useEffect(() => {
    if (onPathToSelected) {
      setOpen(true);
      void loadChildren();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected]);

  // Scroll the selected file into view once it's rendered.
  useEffect(() => {
    if (isSelected) rowRef.current?.scrollIntoView({ block: 'nearest' });
  }, [isSelected]);

  return (
    <div>
      <div
        ref={rowRef}
        className={`tree-row ${isSelected ? 'sel' : ''}`}
        style={{ paddingLeft: 8 + depth * 14 }}
        onClick={toggle}
      >
        <span className="tree-icon">{entry.type === 'dir' ? (open ? '▾' : '▸') : '·'}</span>
        {entry.name}
      </div>
      {open &&
        children?.map((c) => (
          <TreeNode key={c.path} projectId={projectId} entry={c} depth={depth + 1} selected={selected} onOpen={onOpen} />
        ))}
    </div>
  );
}

interface Props {
  projectId: string;
  selected: string | null;
  onOpen: (path: string) => void;
}

/** Lazy project file tree that follows the selection: opening a file (e.g. from
 * a search hit) auto-expands + scrolls the tree to it. */
export function FileTree({ projectId, selected, onOpen }: Props) {
  const [roots, setRoots] = useState<TreeEntry[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetchTree(projectId, '')
      .then((r) => setRoots(r.entries))
      .catch((e) => setError((e as Error).message));
  }, [projectId]);

  if (error) return <p className="error small">{error}</p>;
  return (
    <div className="file-tree">
      {roots.map((e) => (
        <TreeNode key={e.path} projectId={projectId} entry={e} depth={0} selected={selected} onOpen={onOpen} />
      ))}
    </div>
  );
}
