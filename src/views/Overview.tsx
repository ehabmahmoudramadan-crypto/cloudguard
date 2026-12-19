import type { Account } from '../lib/types'
import type { Finding } from '../lib/checks'
import { fixCurve, rankFixes, remediatedScore, type Posture } from '../lib/score'
import { useCountUp } from '../lib/motion'

export default function Overview({
  posture,
  account,
  onOpenFindings,
  onFix,
  lastFix,
}: {
  posture: Posture
  account: Account
  onOpenFindings: () => void
  onFix: (finding: Finding) => void
  lastFix: { before: number; after: number; label: string } | null
}) {
  const ranked = rankFixes(account).slice(0, 6)
  const curve = fixCurve(account, 10)
  const ceiling = remediatedScore(account)
  const score = useCountUp(posture.score, 900, 0)
  const critical = useCountUp(posture.bySeverity.critical, 800, 0)
  const open = useCountUp(posture.findings.length, 800, 0)
  const points = useCountUp(posture.points, 800, 1)

  return (
    <main className="page enter" id="main">
      <div className="eyebrow">Posture · {account.account_id} · {account.region}</div>
      <h1 className="page-title">What an auditor would find in this account, and what each fix buys.</h1>
      <p className="page-lede">
        {posture.findings.length} findings across {posture.byArea.length} control areas, scored by severity and
        exposure. Every fix button below really recomputes the score from a patched copy of the account.
      </p>

      <section className="score-hero mt-24">
        <div className="score-panel">
          <div className="score-kicker">posture score</div>
          <div className="score-value">
            {score}
            <small>/ 100</small>
          </div>
          <div className="score-grade">
            grade <b>{posture.grade}</b> {posture.points} of {posture.maxPoints} risk points
          </div>
          <p className="score-note">
            {posture.score >= 90
              ? 'This account is in good shape. The remaining findings are hygiene.'
              : posture.score >= 65
                ? 'Real exposure, but the fixes are known and cheap. Work the critical rows first.'
                : 'Critical exposure in identity and storage. An attacker with a single leaked key does not need a second step.'}
          </p>
        </div>
        <div className="score-figures">
          <div className="score-figure">
            <div className="score-figure-value is-hazard">{critical}</div>
            <div className="score-figure-label">critical findings</div>
            <div className="score-figure-note">fix these first</div>
          </div>
          <div className="score-figure">
            <div className="score-figure-value">{open}</div>
            <div className="score-figure-label">open findings</div>
            <div className="score-figure-note">{posture.byArea.length} control areas</div>
          </div>
          <div className="score-figure">
            <div className="score-figure-value is-good">{ceiling}</div>
            <div className="score-figure-label">score if every finding is fixed</div>
            <div className="score-figure-note">computed, not estimated</div>
          </div>
          <div className="score-figure">
            <div className="score-figure-value">{points}</div>
            <div className="score-figure-label">risk points in play</div>
            <div className="score-figure-note">of {posture.maxPoints} possible</div>
          </div>
        </div>
      </section>

      {lastFix ? (
        <div className="note mt-16" role="status">
          Fixed: {lastFix.label}. Score moved {lastFix.before} → {lastFix.after}.
        </div>
      ) : null}

      <div className="grid-2 mt-24">
        <div className="stack">
          <section className="card">
            <div className="card-head">
              <h2 className="card-title">Where the risk sits</h2>
              <span className="card-hint">failing controls per area</span>
            </div>
            <div className="card-body">
              {posture.byArea.map((area) => {
                const share = Math.min(100, (area.points / Math.max(1, posture.points)) * 100)
                return (
                  <div key={area.area} style={{ marginBottom: 14 }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12.5, marginBottom: 5 }}>
                      <span>{area.area}</span>
                      <span className="mono muted">
                        {area.failing}/{area.total} failing · {area.points.toFixed(0)} pts
                      </span>
                    </div>
                    <div style={{ height: 8, background: '#e3e6e0', position: 'relative' }}>
                      <div
                        style={{
                          position: 'absolute',
                          inset: '0 auto 0 0',
                          width: `${share}%`,
                          background: share > 30 ? 'var(--hazard)' : share > 15 ? 'var(--amber)' : 'var(--forest)',
                          transition: 'width 640ms var(--ease)',
                        }}
                      />
                    </div>
                  </div>
                )
              })}
            </div>
          </section>

          <section className="card">
            <div className="card-head">
              <h2 className="card-title">Fixing, one finding at a time</h2>
              <span className="card-hint">score after each fix, best first</span>
            </div>
            <div className="card-body">
              <FixCurve curve={curve} />
              <div className="legend">
                <span className="legend-item">
                  <span className="legend-swatch" /> score as fixes land
                </span>
              </div>
              <p className="tiny muted" style={{ marginTop: 12 }}>
                The first ten fixes in rank order move this account from {curve[0].score} to{' '}
                {curve[curve.length - 1].score}. The curve flattens because each area saturates: once a control stops
                failing on every resource, the remaining findings in it are worth less.
              </p>
            </div>
          </section>
        </div>

        <div className="stack">
          <section className="card">
            <div className="card-head">
              <h2 className="card-title">Highest-value fixes</h2>
              <span className="card-hint">points gained</span>
            </div>
            <div className="card-body" style={{ padding: 0 }}>
              <table className="table">
                <tbody>
                  {ranked.map((impact) => (
                    <tr key={`${impact.finding.checkId}-${impact.finding.resource}`}>
                      <td style={{ width: '100%' }}>
                        <div style={{ fontSize: 12.5 }}>{impact.finding.title}</div>
                        <div className="mono tiny muted">{impact.finding.resource}</div>
                      </td>
                      <td className="num nowrap" style={{ color: 'var(--forest)' }}>+{impact.delta}</td>
                      <td className="right">
                        <button className="btn btn-ghost btn-sm" type="button" onClick={() => onFix(impact.finding)}>
                          Fix
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="card">
            <div className="card-head">
              <h2 className="card-title">By severity</h2>
            </div>
            <div className="card-body">
              {(['critical', 'high', 'medium', 'low'] as const).map((severity) => (
                <div key={severity} style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 10 }}>
                  <span className="sev" data-sev={severity}>{severity}</span>
                  <span className="mono" style={{ marginLeft: 'auto' }}>{posture.bySeverity[severity]}</span>
                </div>
              ))}
              <button className="btn" type="button" onClick={onOpenFindings} style={{ width: '100%', justifyContent: 'center' }}>
                Open the findings queue
              </button>
            </div>
          </section>
        </div>
      </div>
    </main>
  )
}

function FixCurve({ curve }: { curve: { applied: number; score: number }[] }) {
  const width = 720
  const height = 200
  const pad = { left: 38, right: 14, top: 14, bottom: 26 }
  const x = (index: number) => pad.left + (index / Math.max(1, curve.length - 1)) * (width - pad.left - pad.right)
  const y = (value: number) => pad.top + (1 - value / 100) * (height - pad.top - pad.bottom)
  const line = curve.map((point, index) => `${index === 0 ? 'M' : 'L'}${x(index).toFixed(1)},${y(point.score).toFixed(1)}`).join(' ')
  const area = `${line} L${x(curve.length - 1).toFixed(1)},${y(0).toFixed(1)} L${x(0).toFixed(1)},${y(0).toFixed(1)} Z`

  return (
    <svg className="chart" viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Posture score after each fix">
      {[0, 25, 50, 75, 100].map((tick) => (
        <g key={tick}>
          <line className="grid-line" x1={pad.left} x2={width - pad.right} y1={y(tick)} y2={y(tick)} />
          <text x={pad.left - 8} y={y(tick) + 3} textAnchor="end">{tick}</text>
        </g>
      ))}
      <line className="axis-line" x1={pad.left} x2={width - pad.right} y1={y(0)} y2={y(0)} />
      <path className="area-fill" d={area} />
      <path className="curve" d={line} />
      {curve.map((point, index) => (
        <circle key={point.applied} cx={x(index)} cy={y(point.score)} r={3} fill="var(--forest)" />
      ))}
      {curve.map((point, index) => (
        <text key={`l${point.applied}`} x={x(index)} y={height - 8} textAnchor="middle">{point.applied}</text>
      ))}
    </svg>
  )
}
