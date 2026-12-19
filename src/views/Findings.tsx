import { useMemo, useState } from 'react'
import type { Account } from '../lib/types'
import type { Finding, Severity } from '../lib/checks'
import { CHECKS } from '../lib/checks'
import { findingPoints, type Posture } from '../lib/score'

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low']

export default function Findings({
  posture,
  account,
  selected,
  onSelect,
  onFix,
  lastFix,
}: {
  posture: Posture
  account: Account
  selected: string | null
  onSelect: (key: string | null) => void
  onFix: (finding: Finding) => void
  lastFix: { before: number; after: number; label: string } | null
}) {
  const [severity, setSeverity] = useState<Severity | 'all'>('all')
  const [area, setArea] = useState<string>('all')

  const areas = useMemo(() => [...new Set(CHECKS.map((check) => check.area))], [])
  const rows = useMemo(
    () =>
      posture.findings
        .filter((finding) => (severity === 'all' ? true : finding.severity === severity))
        .filter((finding) => (area === 'all' ? true : finding.area === area))
        .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || findingPoints(b) - findingPoints(a)),
    [posture.findings, severity, area],
  )

  const active = rows.find((finding) => keyOf(finding) === selected) ?? null

  return (
    <main className="page enter" id="main">
      <div className="eyebrow">Findings</div>
      <h1 className="page-title">Every failing control, with the evidence and the fix.</h1>
      <p className="page-lede">
        {posture.findings.length} open findings on {account.account_id}. Pick a row for the evidence; the fix button
        patches the account and re-scores it, so the number in the header moves with you.
      </p>

      {lastFix ? (
        <div className="note mt-16" role="status">
          Fixed: {lastFix.label}. Score moved {lastFix.before} → {lastFix.after}.
        </div>
      ) : null}

      <div className="mt-24" style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
        <button
          type="button"
          className="chip"
          onClick={() => setSeverity('all')}
          aria-pressed={severity === 'all'}
          style={severity === 'all' ? { borderColor: 'var(--ink)', color: 'var(--ink)' } : undefined}
        >
          all ({posture.findings.length})
        </button>
        {SEVERITIES.map((item) => (
          <button
            key={item}
            type="button"
            className="chip"
            onClick={() => setSeverity(item)}
            aria-pressed={severity === item}
            style={severity === item ? { borderColor: 'var(--ink)', color: 'var(--ink)' } : undefined}
          >
            {item} ({posture.bySeverity[item]})
          </button>
        ))}
        <span style={{ flex: 1 }} />
        <select
          value={area}
          onChange={(event) => setArea(event.target.value)}
          aria-label="Filter by control area"
          style={{ border: '1px solid var(--line-strong)', background: 'var(--card)', padding: '5px 8px', fontSize: 12 }}
        >
          <option value="all">all areas</option>
          {areas.map((item) => (
            <option key={item} value={item}>{item}</option>
          ))}
        </select>
      </div>

      <div className="grid-2 mt-16">
        <section className="card">
          <div className="card-head">
            <h2 className="card-title">Queue</h2>
            <span className="card-hint">{rows.length} shown · sorted by severity</span>
          </div>
          {rows.length === 0 ? (
            <div className="card-body">
              <div className="empty">
                Nothing left in this filter. That is the goal: every control in this area is passing.
              </div>
            </div>
          ) : (
            <table className="table">
              <thead>
                <tr>
                  <th>Finding</th>
                  <th>Resource</th>
                  <th className="right">Points</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((finding) => {
                  const key = keyOf(finding)
                  return (
                    <tr
                      key={key}
                      className="row-button"
                      role="button"
                      tabIndex={0}
                      aria-selected={key === selected}
                      onClick={() => onSelect(key)}
                      onKeyDown={(event) => {
                        if (event.key === 'Enter' || event.key === ' ') {
                          event.preventDefault()
                          onSelect(key)
                        }
                      }}
                    >
                      <td>
                        <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 4 }}>
                          <span className="sev" data-sev={finding.severity}>{finding.severity}</span>
                          <span className="mono tiny muted">{finding.checkId}</span>
                        </div>
                        <div>{finding.title}</div>
                      </td>
                      <td className="mono wrap">{finding.resource}</td>
                      <td className="num">{findingPoints(finding).toFixed(1)}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          )}
        </section>

        <div className="stack">
          {active ? (
            <section className="card">
              <div className="card-head">
                <h2 className="card-title">{active.checkId}</h2>
                <span className="card-hint">{active.area}</span>
              </div>
              <div className="card-body">
                <div className="sev" data-sev={active.severity}>{active.severity}</div>
                <h3 className="detail-title">{active.title}</h3>
                <div className="detail-meta">
                  <span>{active.resourceKind}</span>
                  <span>·</span>
                  <span className="mono">{active.resource}</span>
                  <span>·</span>
                  <span>exposure ×{active.exposure.toFixed(2)}</span>
                </div>
                <div className="evidence">{active.evidence}</div>
                <p className="prose mt-16">{active.why}</p>
                <button className="btn mt-16" type="button" onClick={() => onFix(active)}>
                  {active.fixLabel}
                </button>
                <p className="tiny muted mt-8" style={{ marginBottom: 0 }}>
                  This applies the fix to the in-browser copy of the account and re-scores it. Nothing is changed in
                  AWS: there are no credentials here.
                </p>
              </div>
            </section>
          ) : (
            <section className="card">
              <div className="card-body">
                <div className="empty">Pick a finding to see its evidence, why it matters and the fix.</div>
              </div>
            </section>
          )}
        </div>
      </div>
    </main>
  )
}

function keyOf(finding: Finding): string {
  return `${finding.checkId}::${finding.resource}`
}
