import { useEffect, useState } from 'react';
import { JELLY, MARABOU, ON_PATH } from '../flow';

type Layer = 'call' | 'value' | 'dependency' | 'definition';

/** Remembered per viewer — a convenience, never state the page depends on. */
const OPEN_KEY = 'marabou.flow-legend.open';
function readOpen(): boolean {
  try {
    return localStorage.getItem(OPEN_KEY) !== '0';
  } catch {
    return true;
  }
}

/**
 * What the lines and borders of the graph mean, drawn as they appear on the
 * canvas. The definition boxes explain themselves (each carries its kind and
 * colour), so they are not repeated here. It sits inside the graph card so it
 * is there in full screen too, and folds away once the reader knows it.
 */
export function FlowLegend({ layer }: { layer: Layer }) {
  const [open, setOpen] = useState(readOpen);
  useEffect(() => {
    try {
      localStorage.setItem(OPEN_KEY, open ? '1' : '0');
    } catch {
      /* private window or blocked storage: the legend simply opens next time */
    }
  }, [open]);

  return (
    <div className="flow-legend">
      <button type="button" className="flow-legend-toggle" onClick={() => setOpen(!open)} aria-expanded={open}>
        {open ? '▾' : '▸'} Legend
      </button>
      {open && (
        <div className="flow-legend-body">
          <div className="flow-legend-group">
            <span className="flow-legend-title">{layer === 'definition' ? 'Edges · transformations and operations' : 'Edges and borders'}</span>
            <span className="small">
              <span className="flow-key" style={{ borderTop: `2px solid ${JELLY}` }} /> Jelly · observed in the value flow
            </span>
            <span className="small">
              <span className="flow-key" style={{ borderTop: `2px dashed ${MARABOU}` }} /> Marabou · modelled (a bridge the engine could not see)
            </span>
            <span className="small">
              <span className="flow-key" style={{ borderTop: `3.5px solid ${ON_PATH}` }} /> on this finding’s path · thicker
            </span>
            <span className="small">
              <span className="flow-key" style={{ borderTop: `3.5px dashed ${MARABOU}` }} /> modelled · on this path
            </span>
            <span className="small">
              <span className="flow-key flow-key-sink" /> sink · red outline
            </span>
            {layer === 'definition' && (
              <>
                <span className="small">
                  <span className="flow-legend-tag mono">#3</span> step number · trace order; one number shared by the inputs of one operation
                </span>
                <span className="small">
                  <span className="flow-legend-tag">merged</span> one of several definitions that may reach this read (branch, loop, closure)
                </span>
                <span className="small">
                  <span className="flow-legend-tag mono">·</span> where the flowing value sits in the operation as written
                </span>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
