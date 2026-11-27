import type {
  CallNodePayload,
  DefinitionNodePayload,
  DependencyNodePayload,
  FlowEdge,
  FlowNode,
  TechniqueDescriptor,
  ValueNodePayload,
} from '../types';
import { ORIGIN_META, callNodeSignature, spanText } from '../flow';

type AnyNode =
  | FlowNode<CallNodePayload>
  | FlowNode<ValueNodePayload>
  | FlowNode<DependencyNodePayload>
  | FlowNode<DefinitionNodePayload>;

/** What each definition kind is, in a word the card can show. */
const DEFINITION_KIND: Record<DefinitionNodePayload['kind'], string> = {
  binding: 'definition of a variable',
  param: 'function parameter',
  'call-result': 'result of a call',
  expression: 'intermediate expression',
  'sink-arg': 'value handed to the vulnerable call',
  unlocated: 'value with no source position',
};

interface Props {
  element: AnyNode | FlowEdge | undefined;
  techniques: Record<string, TechniqueDescriptor>;
}

const isEdge = (e: AnyNode | FlowEdge): e is FlowEdge => 'from' in e;

/**
 * What Jelly's model does NOT do, per class of enrichment — the half of the
 * explanation the technique descriptor cannot carry, because it is a fact about
 * the analysis rather than about the contract.
 *
 * By CLASS, not per instance: there are two mechanisms (a framework invokes a
 * callback across a boundary no JavaScript expresses; a construct carries taint
 * that the points-to solution does not propagate) and everything else is detail
 * the descriptor's own `guarantee` already carries.
 */
function limitation(id: string): string | undefined {
  if (id.startsWith('cg.marabou.fw:')) {
    return (
      'Jelly has no edge here: the framework performs this call at runtime, across a ' +
      'boundary the JavaScript never expresses. Without the model the reachability ' +
      'walk stops at the component and the finding falls to `used-in-app`.'
    );
  }
  if (id.startsWith('vf.marabou.')) {
    return (
      'Jelly’s points-to solution does not relate this value to its result, so the ' +
      'data-flow walk would stop here. The bridge restores the edge the construct ' +
      'implies.'
    );
  }
  if (id.startsWith('sink.marabou.')) {
    return (
      'Jelly’s access-path matching cannot express this call shape, so the vulnerable ' +
      'site would not be anchored at all.'
    );
  }
  return undefined;
}

/**
 * The detail panel for a selected node or edge.
 *
 * For an enriched element this must answer, from real data and not prose
 * templates: which technique, under what documented guarantee, and what the
 * original graph could not do. The guarantee is quoted verbatim from the
 * registry — it is a citation with its documentation URL, required on every
 * model by test, and it is the thing a reviewer checks instead of trusting.
 */
export function EnrichmentCard({ element, techniques }: Props) {
  if (!element) {
    return (
      <div className="card">
        <h3>Provenance</h3>
        <p className="muted small">
          Select a node or an edge to see where it came from. Dashed teal edges are the ones
          Marabou added.
        </p>
      </div>
    );
  }

  const meta = ORIGIN_META[element.origin];

  return (
    <div className="card">
      <h3>Provenance</h3>

      <div className="row" style={{ gap: 8, alignItems: 'center', marginBottom: 8 }}>
        <span className="tag" style={{ borderColor: meta.color, color: meta.color }}>
          {meta.label}
        </span>
        <span className="muted small">{isEdge(element) ? 'edge' : 'node'}</span>
        {isEdge(element) && !element.sites?.length && element.callLine != null && (
          <span className="muted small">
            called at line {element.callLine}
            {element.callSites && element.callSites > 1 ? ` (+${element.callSites - 1} more sites)` : ''}
          </span>
        )}
      </div>

      {/* A function: its signature and exact extent. */}
      {!isEdge(element) && element.layer === 'call' && (() => {
        const p = element.payload as CallNodePayload;
        return (
          <p className="small" style={{ marginTop: 0 }}>
            <code className="mono">{callNodeSignature(p)}</code>
            <br />
            <span className="muted">
              {p.identity.file}
              {p.span ? ` · ${spanText(p.span)}` : p.identity.line >= 0 ? `:${p.identity.line}` : ''}
              {p.identity.package !== '<app>' ? ` · ${p.identity.package}@${p.identity.version}` : ''}
            </span>
          </p>
        );
      })()}

      {/* A definition: which version of which name, written where, by what construct. */}
      {!isEdge(element) && element.layer === 'definition' && (() => {
        const p = element.payload as DefinitionNodePayload;
        const name = p.name ? (p.versions > 1 ? `${p.name}#${p.version}` : p.name) : undefined;
        return (
          <div className="small" style={{ marginTop: 0 }}>
            <p style={{ margin: 0 }}>
              <strong>{name ?? DEFINITION_KIND[p.kind]}</strong>
              {name && <span className="muted"> · {DEFINITION_KIND[p.kind]}</span>}
              {p.versions > 1 && (
                <span className="muted"> · definition {p.version} of {p.versions}</span>
              )}
            </p>
            {p.site.text && <code className="mono" style={{ display: 'block', margin: '4px 0' }}>{p.site.text}</code>}
            {p.init && <p style={{ margin: '2px 0' }}>Constant: <code className="mono">{p.init}</code></p>}
            {p.repr && <p style={{ margin: '2px 0' }}>Jelly: <code className="mono">{p.repr}</code></p>}
            <span className="muted">
              {p.site.startLine > 0 ? `${p.site.file} · ${spanText(p.site)}` : 'no source position'}
              {p.enclosingFunction ? ` · in ${p.enclosingFunction}` : ''}
            </span>
          </div>
        );
      })()}

      {/* A transformation: the operation, its operands and literals, and its step. */}
      {isEdge(element) && element.transform && (() => {
        const t = element.transform;
        return (
          <div className="small" style={{ marginTop: 0 }}>
            <p style={{ margin: 0 }}>
              {t.seq != null && <span className="tag" title="Position of this step along the finding's trace">step {t.seq}</span>}{' '}
              <strong>{t.op}</strong>
              {t.role ? <span className="muted"> · source is the {t.role}</span> : ''}
              {t.merged ? <span className="muted"> · one of several definitions that may reach this read</span> : ''}
            </p>
            <code className="mono" style={{ display: 'block', margin: '4px 0' }}>{t.label}</code>
            {t.literals && t.literals.length > 0 && (
              <p style={{ margin: '2px 0' }}>
                Literal operand{t.literals.length === 1 ? '' : 's'}:{' '}
                {t.literals.map((l, i) => (
                  <code key={i} className="mono" style={{ marginRight: 6 }}>{l}</code>
                ))}
              </p>
            )}
            {t.site && (
              <>
                {t.site.text && t.site.text !== t.label && <code className="mono muted" style={{ display: 'block' }}>{t.site.text}</code>}
                <span className="muted">{t.site.file} · {spanText(t.site)}</span>
              </>
            )}
          </div>
        );
      })()}

      {/* A file in the dependency graph. */}
      {!isEdge(element) && element.layer === 'dependency' && (() => {
        const p = element.payload as DependencyNodePayload;
        return (
          <p className="small" style={{ marginTop: 0 }}>
            <code className="mono">{p.file}</code>
            <br />
            <span className="muted">{p.inApp ? 'app source' : `${p.package}@${p.version}`}</span>
          </p>
        );
      })()}

      {/* Every site of the call (or import), with its full text and extent. */}
      {isEdge(element) && element.sites && element.sites.length > 0 && (
        <>
          <p className="muted small" style={{ marginBottom: 2 }}>
            {element.layer === 'dependency' ? 'Imported at' : element.origin === 'marabou' ? 'Asserted by' : 'Called at'}
            {element.callSites && element.callSites > element.sites.length
              ? ` (${element.sites.length} of ${element.callSites} lines shown)`
              : ''}
          </p>
          <ul className="flow-sites small">
            {element.sites.map((site, i) => (
              <li key={i}>
                {site.text && <code className="mono">{site.text}</code>}
                <span className="muted"> {site.startCol > 0 ? spanText(site) : `L${site.startLine}`}</span>
              </li>
            ))}
          </ul>
        </>
      )}

      {/* An edge read from the program text is not a modelled relation: the
          JavaScript expresses it literally. Say that instead of the model blurb. */}
      <p className="small" style={{ marginTop: 0 }}>
        {element.provenance.some((p) => p.technique === 'vf.marabou.ast-definition') &&
        !element.provenance.some((p) => p.technique !== 'vf.marabou.ast-definition')
          ? 'Read from the program text: the operation exactly as written between these two definitions. ' +
            'Not a value flow the solver produced — presentation only.'
          : element.provenance.some((p) => p.technique === 'vf.marabou.inhouse-def-use')
            ? 'Built by the in-house def-use engine (app-only scope); Jelly ran no value-flow solve here.'
            : meta.blurb}
      </p>

      {element.provenance.map((p, i) => {
        const d = techniques[p.technique];
        return (
          <div key={i} className="enrichment" style={{ marginTop: 12 }}>
            <div className="row" style={{ gap: 6, alignItems: 'center' }}>
              <strong className="small">{d?.label ?? p.technique}</strong>
              {d && (
                <span className="tag" title="observed = seen in the JavaScript; modeled = asserted by a contract">
                  {d.epistemics}
                </span>
              )}
              {p.corroborated && (
                <span className="tag" title="Jelly independently observed this relation too">
                  corroborated
                </span>
              )}
            </div>

            <code className="mono small muted" style={{ display: 'block', marginTop: 2 }}>
              {p.technique}
            </code>

            {d?.framework && (
              <p className="small" style={{ marginBottom: 4 }}>
                Framework: <strong>{d.framework}</strong>
                {d.trigger ? ` · ${d.trigger}` : ''}
              </p>
            )}

            {d?.guarantee && (
              <>
                <p className="muted small" style={{ marginBottom: 2 }}>Documented guarantee</p>
                {/* Verbatim from the registry — a claim the reader can go and check. */}
                <blockquote className="small guarantee">{d.guarantee}</blockquote>
              </>
            )}

            {p.origin === 'marabou' && limitation(p.technique) && (
              <>
                <p className="muted small" style={{ marginBottom: 2 }}>What the original graph could not do</p>
                <p className="small">{limitation(p.technique)}</p>
              </>
            )}

            {p.producer && (
              <p className="muted small" style={{ marginTop: 4 }}>
                Produced by <code className="mono">{p.producer}</code>
              </p>
            )}
          </div>
        );
      })}

      {!isEdge(element) && element.roles.length > 0 && (
        <>
          <p className="muted small" style={{ marginTop: 12, marginBottom: 2 }}>Roles</p>
          <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
            {element.roles.map((r, i) => (
              <span key={i} className="tag">
                {r.kind}
                {r.kind === 'source' ? `: ${r.taxonomy}` : ''}
                {r.kind === 'sink' ? `: ${r.origin}` : ''}
              </span>
            ))}
          </div>
        </>
      )}
    </div>
  );
}
