import { useEffect, useState } from 'preact/hooks';
import {
  api,
  type DataAge,
  type IncidentData,
  type NextData,
  type TrunkData,
  type WhyData,
} from './api';

type ViewMode = 'landing' | 'trunk' | 'change';

function statusClass(value: string): string {
  switch (value.toLowerCase()) {
    case 'working':
    case 'pass':
    case 'green':
    case 'ok':
      return 'pill-ok';
    case 'broken':
    case 'fail':
    case 'red':
    case 'repair':
      return 'pill-fail';
    case 'decide':
    case 'wait':
    case 'warn':
      return 'pill-warn';
    default:
      return 'pill-unknown';
  }
}

function AgePill({ age }: { age?: DataAge }) {
  if (!age) return null;
  return (
    <span class={`pill ${age.stale ? 'pill-warn' : 'pill-offline'}`}>
      {age.stale ? `STALE · ${age.age_label}` : `DATA AGE · ${age.age_label}`}
    </span>
  );
}

function initialRoute(): { view: ViewMode; changeId: string } {
  const path = window.location.pathname;
  if (path === '/trunk') {
    return { view: 'trunk', changeId: '' };
  }
  if (path.startsWith('/changes/')) {
    const id = decodeURIComponent(path.slice('/changes/'.length));
    return { view: 'change', changeId: id };
  }
  return { view: 'landing', changeId: '' };
}

export function App() {
  const init = initialRoute();
  const [view, setView] = useState<ViewMode>(init.view);
  const [selectedChange, setSelectedChange] = useState<string>(init.changeId);
  const [trunk, setTrunk] = useState<TrunkData | null>(null);
  const [incidents, setIncidents] = useState<IncidentData | null>(null);
  const [nextData, setNextData] = useState<NextData | null>(null);
  const [whyData, setWhyData] = useState<WhyData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    Promise.all([api.trunk(), api.incidents(), api.next()])
      .then(([t, inc, n]) => {
        if (!active) return;
        setTrunk(t);
        setIncidents(inc);
        setNextData(n);
        if (n.items.length > 0 && !init.changeId) {
          setSelectedChange(n.items[0].change_id);
        }
        setLoading(false);
      })
      .catch((err: unknown) => {
        if (!active) return;
        setError(err instanceof Error ? err.message : String(err));
        setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (view !== 'change' || !selectedChange) return;
    let active = true;
    setWhyData(null);
    api
      .why(selectedChange)
      .then((w) => {
        if (active) setWhyData(w);
      })
      .catch((err: unknown) => {
        if (active) setError(err instanceof Error ? err.message : String(err));
      });
    return () => {
      active = false;
    };
  }, [view, selectedChange]);

  const openChange = (changeId: string) => {
    setSelectedChange(changeId);
    setView('change');
  };

  const age = trunk?.data_age ?? nextData?.data_age ?? incidents?.data_age;

  return (
    <div class="shell">
      <header class="topbar">
        <div class="brand">
          <h1>Supremal</h1>
          <span class="pill pill-offline">OFFLINE · READ-ONLY</span>
          <AgePill age={age} />
        </div>
        <nav class="nav" aria-label="Primary views">
          <button
            type="button"
            class={view === 'landing' ? 'active' : ''}
            onClick={() => setView('landing')}
          >
            Landing
          </button>
          <button
            type="button"
            class={view === 'trunk' ? 'active' : ''}
            onClick={() => setView('trunk')}
          >
            Trunk
          </button>
          <button
            type="button"
            class={view === 'change' ? 'active' : ''}
            onClick={() => setView('change')}
          >
            Change{selectedChange ? `: ${selectedChange}` : ''}
          </button>
        </nav>
      </header>

      {error && <div class="error-banner">Failed to load offline state: {error}</div>}
      {loading && <div class="card empty-state">Loading cached offline state…</div>}

      {!loading && view === 'landing' && (
        <LandingView
          trunk={trunk}
          incidents={incidents}
          nextData={nextData}
          onOpenChange={openChange}
          onOpenTrunk={() => setView('trunk')}
        />
      )}

      {!loading && view === 'trunk' && <TrunkView trunk={trunk} />}

      {!loading && view === 'change' && (
        <ChangeView
          selectedChange={selectedChange}
          changes={nextData?.items.map((i) => i.change_id) ?? []}
          whyData={whyData}
          onSelectChange={setSelectedChange}
          onBack={() => setView('landing')}
        />
      )}
    </div>
  );
}

function LandingView({
  trunk,
  incidents,
  nextData,
  onOpenChange,
  onOpenTrunk,
}: {
  trunk: TrunkData | null;
  incidents: IncidentData | null;
  nextData: NextData | null;
  onOpenChange: (id: string) => void;
  onOpenTrunk: () => void;
}) {
  return (
    <main>
      <section class="card">
        <div class="card-header">
          <h2>Trunk Status</h2>
          <button type="button" class="link-btn" onClick={onOpenTrunk}>
            Inspect check verdicts →
          </button>
        </div>
        <div class="grid-2">
          <div>
            <div class="kv-row">
              <span class="kv-label">Supremal Verdict</span>
              <span class={`pill ${statusClass(trunk?.health ?? 'unknown')}`}>
                {(trunk?.health ?? 'unknown').toUpperCase()}
              </span>
            </div>
            <div class="kv-row">
              <span class="kv-label">Host Gate (Context Only)</span>
              <span class={`pill ${statusClass(trunk?.host_gate ?? 'unknown')}`}>
                {(trunk?.host_gate ?? 'unknown').toUpperCase()}
              </span>
            </div>
          </div>
          <div>
            <div class="kv-row">
              <span class="kv-label">Trunk Commit</span>
              <span class="mono">{trunk?.trunk_commit ?? 'unknown'}</span>
            </div>
            <div class="kv-row">
              <span class="kv-label">Reason</span>
              <span class="mono">{trunk?.reason ?? 'no_observations'}</span>
            </div>
          </div>
        </div>
      </section>

      {incidents && incidents.open_incidents.length > 0 && (
        <section class="card card-incident">
          <div class="card-header">
            <h2>Open Incidents ({incidents.open_incidents.length})</h2>
            <span class="pill pill-fail">INCIDENT OPEN</span>
          </div>
          {incidents.open_incidents.map((inc) => (
            <div key={inc.id} style={{ marginBottom: '10px' }}>
              <div class="kv-row">
                <span class="kv-label">Signature</span>
                <span class="mono">
                  {inc.signature.check} · {inc.signature.kind} · {inc.signature.subject}
                </span>
              </div>
              <div class="kv-row">
                <span class="kv-label">Attribution / Culprit</span>
                <span>
                  <strong>{inc.attribution.toUpperCase()}</strong>
                  {inc.landing_pr ? ` · Landing PR #${inc.landing_pr}` : ''}
                  {inc.first_bad_commit ? ` (${inc.first_bad_commit})` : ''}
                </span>
              </div>
              <div class="kv-row">
                <span class="kv-label">Repairing Change</span>
                <span>
                  {inc.repairing_change ? (
                    <button
                      type="button"
                      class="link-btn mono"
                      onClick={() => onOpenChange(inc.repairing_change!)}
                    >
                      {inc.repairing_change}
                    </button>
                  ) : (
                    'none verified'
                  )}
                </span>
              </div>
              <div class="kv-row">
                <span class="kv-label">Opened</span>
                <span>{inc.age_label}</span>
              </div>
            </div>
          ))}
        </section>
      )}

      <section class="card">
        <div class="card-header">
          <h2>Open Changes by Next Step ({nextData?.total ?? 0})</h2>
          <span class="muted">Read-only offline triage · Writes refused</span>
        </div>
        {!nextData || nextData.items.length === 0 ? (
          <div class="empty-state">No open changes recorded in the local offline store.</div>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Change</th>
                <th>Next Step</th>
                <th>Reason</th>
                <th>Actor</th>
                <th>Age</th>
              </tr>
            </thead>
            <tbody>
              {nextData.items.map((item) => (
                <tr
                  key={item.change_id}
                  class="clickable"
                  onClick={() => onOpenChange(item.change_id)}
                >
                  <td>
                    <div class="mono">
                      <strong>{item.change_id}</strong>
                      {item.revision ? ` @ ${item.revision.slice(0, 8)}` : ''}
                    </div>
                    <div class="muted" title="Untrusted repository title">
                      [UNTRUSTED] {item.title.text || '(untitled)'}
                    </div>
                  </td>
                  <td>
                    <span class={`pill ${statusClass(item.step)}`}>
                      {item.step.toUpperCase()}
                    </span>
                    {item.do_not_push && (
                      <div style={{ marginTop: '4px' }}>
                        <span class="pill pill-fail">DO NOT PUSH</span>
                      </div>
                    )}
                  </td>
                  <td>
                    <div class="mono">{item.reason_code}</div>
                    <div class="muted">{item.message}</div>
                  </td>
                  <td>{item.actor.toUpperCase()}</td>
                  <td class="mono">{item.age_label}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </main>
  );
}

function TrunkView({ trunk }: { trunk: TrunkData | null }) {
  if (!trunk) {
    return <div class="card empty-state">No trunk data available.</div>;
  }
  return (
    <main>
      <section class="card">
        <div class="card-header">
          <h2>Trunk Verdicts</h2>
          <span class={`pill ${statusClass(trunk.health)}`}>
            {trunk.health.toUpperCase()} · HOST GATE {trunk.host_gate.toUpperCase()}
          </span>
        </div>
        {trunk.checks.length === 0 ? (
          <div class="empty-state">No trunk checks observed in the local SQLite store.</div>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Check</th>
                <th>Verdict</th>
                <th>Basis</th>
                <th>Commit</th>
                <th>Age</th>
              </tr>
            </thead>
            <tbody>
              {trunk.checks.map((ck) => (
                <tr key={ck.name}>
                  <td class="mono">
                    <strong>{ck.name}</strong>
                    {ck.reason && <div class="muted">Reason: {ck.reason}</div>}
                    {ck.diagnostic && (
                      <div class="untrusted-box">
                        <span class="untrusted-label">
                          UNTRUSTED LOG · {ck.diagnostic.source}
                        </span>
                        <pre class="untrusted-pre">{ck.diagnostic.text}</pre>
                      </div>
                    )}
                  </td>
                  <td>
                    <span class={`pill ${statusClass(ck.verdict)}`}>
                      {ck.verdict.toUpperCase()}
                    </span>
                  </td>
                  <td class="mono">{ck.basis}</td>
                  <td class="mono">{ck.commit ?? '—'}</td>
                  <td class="mono">{ck.age_label}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      {trunk.breakage && (
        <section class="card card-incident">
          <h2>Breakage Analysis</h2>
          <div class="kv-row">
            <span class="kv-label">Failing Check</span>
            <span class="mono">{trunk.breakage.check}</span>
          </div>
          <div class="kv-row">
            <span class="kv-label">First Bad Commit</span>
            <span class="mono">{trunk.breakage.first_bad_commit ?? 'unknown'}</span>
          </div>
          <div class="kv-row">
            <span class="kv-label">Landing PR / Batch</span>
            <span class="mono">
              {trunk.breakage.landing_pr ? `#${trunk.breakage.landing_pr}` : 'unknown'}
              {trunk.breakage.batch_number ? ` · Batch #${trunk.breakage.batch_number}` : ''}
            </span>
          </div>
          <div class="kv-row">
            <span class="kv-label">Check Ran In Batch</span>
            <span>{trunk.breakage.check_ran_in_batch ? 'YES' : 'NO (SKIPPED)'}</span>
          </div>
          <div class="kv-row">
            <span class="kv-label">Search Strategy</span>
            <span class="mono">
              {trunk.breakage.search_strategy} ({trunk.breakage.probes} probes)
            </span>
          </div>
        </section>
      )}

      <section class="card">
        <h2>Exposure Report</h2>
        {trunk.exposure.length === 0 ? (
          <div class="muted">No exposed batch-skippable checks configured.</div>
        ) : (
          trunk.exposure.map((ex) => (
            <div key={ex.check_name} class="kv-row">
              <span class="mono">
                <strong>{ex.check_name}</strong>
              </span>
              <span class="mono">Skip paths: {ex.skip_paths.join(', ')}</span>
            </div>
          ))
        )}
      </section>
    </main>
  );
}

function ChangeView({
  selectedChange,
  changes,
  whyData,
  onSelectChange,
  onBack,
}: {
  selectedChange: string;
  changes: string[];
  whyData: WhyData | null;
  onSelectChange: (id: string) => void;
  onBack: () => void;
}) {
  return (
    <main>
      <section class="card">
        <div class="card-header">
          <div>
            <button type="button" class="link-btn" onClick={onBack}>
              ← Back to Landing
            </button>
            <h2 style={{ marginTop: '6px' }}>
              Change {selectedChange || '(none selected)'}
            </h2>
          </div>
          {changes.length > 0 && (
            <select
              aria-label="Select change"
              value={selectedChange}
              onChange={(e) => onSelectChange((e.target as HTMLSelectElement).value)}
              style={{
                background: 'var(--surface-alt)',
                color: 'var(--text)',
                border: '1px solid var(--border)',
                borderRadius: '6px',
                padding: '6px 10px',
              }}
            >
              {changes.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>
          )}
        </div>

        {!selectedChange ? (
          <div class="empty-state">Select an open change from Landing to inspect its timeline.</div>
        ) : !whyData ? (
          <div class="empty-state">Loading change timeline…</div>
        ) : (
          <div>
            <div class="grid-2" style={{ marginBottom: '16px' }}>
              <div>
                <div class="kv-row">
                  <span class="kv-label">Next Step</span>
                  <span class={`pill ${statusClass(whyData.step)}`}>
                    {whyData.step.toUpperCase()}
                  </span>
                </div>
                <div class="kv-row">
                  <span class="kv-label">Reason Code</span>
                  <span class="mono">{whyData.reason_code}</span>
                </div>
                <div class="kv-row">
                  <span class="kv-label">Push Guidance</span>
                  <span>
                    {whyData.do_not_push ? (
                      <span class="pill pill-fail">DO NOT PUSH</span>
                    ) : (
                      'Push allowed when ready'
                    )}
                  </span>
                </div>
              </div>
              <div>
                <div class="kv-row">
                  <span class="kv-label">Actor</span>
                  <span>{whyData.actor.toUpperCase()}</span>
                </div>
                <div class="kv-row">
                  <span class="kv-label">Evidence Age</span>
                  <span class="mono">{whyData.age_label}</span>
                </div>
                <div class="kv-row">
                  <span class="kv-label">Summary</span>
                  <span>{whyData.message}</span>
                </div>
              </div>
            </div>

            {whyData.conflict_paths.length > 0 && (
              <div style={{ marginBottom: '16px' }}>
                <h3>Conflict Paths</h3>
                <div class="mono">{whyData.conflict_paths.join(', ')}</div>
              </div>
            )}

            <h3>Timeline</h3>
            {whyData.timeline.length === 0 ? (
              <div class="muted" style={{ marginBottom: '16px' }}>
                No revisions, checks, queue attempts, or reviews recorded for this change.
              </div>
            ) : (
              <table style={{ marginBottom: '16px' }}>
                <thead>
                  <tr>
                    <th>Kind</th>
                    <th>Summary</th>
                    <th>Status</th>
                    <th>Age</th>
                  </tr>
                </thead>
                <tbody>
                  {whyData.timeline.map((ev, idx) => (
                    <tr key={`${ev.kind}-${idx}`}>
                      <td class="mono">{ev.kind.toUpperCase()}</td>
                      <td>
                        <div>{ev.summary}</div>
                        {ev.detail && (
                          <div class="untrusted-box">
                            <span class="untrusted-label">
                              UNTRUSTED · {ev.detail.source}
                            </span>
                            <pre class="untrusted-pre">{ev.detail.text}</pre>
                          </div>
                        )}
                      </td>
                      <td>
                        <span class={`pill ${statusClass(ev.status)}`}>
                          {ev.status.toUpperCase()}
                        </span>
                      </td>
                      <td class="mono">{ev.age_label}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}

            <h3>Untrusted Repository Text</h3>
            {whyData.untrusted_context.map((u, idx) => (
              <div key={`${u.source}-${idx}`} class="untrusted-box">
                <span class="untrusted-label">
                  UNTRUSTED DATA ({u.source}){u.truncated ? ' · TRUNCATED' : ''}
                </span>
                <pre class="untrusted-pre">{u.text}</pre>
              </div>
            ))}
          </div>
        )}
      </section>
    </main>
  );
}
