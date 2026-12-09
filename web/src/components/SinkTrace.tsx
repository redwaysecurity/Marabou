import type { TaintPathNode } from '../types';
import { bridgeLabel, isOpenableNode, usedElsewhere } from '../taint';

interface Props {
  /** The hops of ONE sink's data-flow path, source first, sink last. */
  path: TaintPathNode[];
  /** Index of the sink in the finding's sink list — half of the step key. */
  sinkIndex: number;
  /** `sinkIndex:hopIndex` of the hop the code viewer is showing, if any. */
  shownStep: string | null;
  /** Called with the step key and the hop when a hop is clicked. */
  onOpen: (stepKey: string, hop: TaintPathNode) => void;
}

/**
 * The hop list of one data-flow path. Each hop is a button that opens its code —
 * at the USE line (`callLine`) when the engine recorded one, which is what the
 * reader following the flow wants, with the declaration line still shown.
 *
 * Shared by the taint card and the maximized code panel's flow pane, so the two
 * never drift: the maximized panel exists to read code, and the flow is how the
 * reader moves through it.
 */
export function SinkTrace({ path, sinkIndex, shownStep, onOpen }: Props) {
  return (
    <div className="trace">
      {path.map((n, i) => {
        const role = i === 0 ? 'entry' : i === path.length - 1 ? 'target' : 'mid';
        const openable = isOpenableNode(n);
        const key = `${sinkIndex}:${i}`;
        return (
          <button
            key={i}
            className={`trace-step ${shownStep === key ? 'sel' : ''}`}
            aria-current={shownStep === key ? 'true' : undefined}
            disabled={!openable}
            title={openable ? undefined : 'Modeled hop — no source file to open'}
            onClick={openable ? () => onOpen(key, n) : undefined}
          >
            <span className="trace-node" data-role={role} />
            <span className="trace-loc">
              <span className="trace-file">
                {n.file}:{n.line >= 0 ? n.line : '?'}
                {usedElsewhere(n) && (
                  <span
                    className="trace-use"
                    title={`'${n.label.replace(/^'|'$/g, '')}' is declared on line ${n.line} and used on line ${n.callLine}`}
                  >
                    {' '}· used at :{n.callLine}
                  </span>
                )}
              </span>
              <span className="trace-call">{n.call ?? n.label}</span>
            </span>
            {n.note ? <span className="trace-pkg">{n.note}</span> : n.bridge && <span className="trace-pkg">{bridgeLabel(n.bridge)}</span>}
          </button>
        );
      })}
    </div>
  );
}
