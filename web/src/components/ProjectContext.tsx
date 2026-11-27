import type { Project } from '../types';

/**
 * The codebase under analysis — an instrument nameplate for the deep pages
 * (triage list, finding inspect) so it is always clear WHICH project you are in.
 * The teal left-edge is the same trace motif as the taint source/sink marks, so
 * the plate reads as part of the tool's own visual grammar rather than a banner.
 */
export function ProjectContext({ project }: { project: Project | null }) {
  if (!project) return null;
  const n = project.appPackages.length;
  return (
    <div className="proj-plate">
      <span className="pp-eyebrow">Project</span>
      <span className="pp-name">{project.name}</span>
      <code className="pp-path" title={project.rootPath}>{project.rootPath}</code>
      {n > 0 && (
        <span className="pp-chip" title="Private packages treated as app code (micro-frontend)">
          {n} app package{n === 1 ? '' : 's'}
        </span>
      )}
    </div>
  );
}
