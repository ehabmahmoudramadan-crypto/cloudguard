import { CHECKS } from '../lib/checks'
import { SEVERITY_WEIGHT, type Posture } from '../lib/score'

export default function Compliance({ posture, onOpenFindings }: { posture: Posture; onOpenFindings: () => void }) {
  const failing = new Set(posture.findings.map((finding) => finding.checkId))
  const areas = [...new Set(CHECKS.map((check) => check.area))]

  return (
    <main className="page enter" id="main">
      <div className="eyebrow">Controls</div>
      <h1 className="page-title">CIS-aligned controls, and exactly which ones fail here.</h1>
      <p className="page-lede">
        {CHECKS.length} controls across {areas.length} areas of the CIS AWS Foundations Benchmark. The control IDs and
        the logic are this project's own: they follow the same areas and the same intent, and they are not CIS
        tooling or a CIS-certified audit.
      </p>

      <div className="mt-24" style={{ display: 'grid', gap: 16 }}>
        {areas.map((area) => {
          const checks = CHECKS.filter((check) => check.area === area)
          const failingHere = checks.filter((check) => failing.has(check.id))
          return (
            <section className="card" key={area}>
              <div className="card-head">
                <h2 className="card-title">{area}</h2>
                <span className="card-hint">
                  {checks.length - failingHere.length}/{checks.length} passing
                </span>
              </div>
              <table className="table">
                <thead>
                  <tr>
                    <th style={{ width: 110 }}>Control</th>
                    <th>Requirement</th>
                    <th style={{ width: 110 }}>Severity</th>
                    <th style={{ width: 90 }} className="right">Weight</th>
                    <th style={{ width: 110 }}>Result</th>
                  </tr>
                </thead>
                <tbody>
                  {checks.map((check) => {
                    const isFailing = failing.has(check.id)
                    return (
                      <tr key={check.id}>
                        <td className="mono tiny">{check.id}</td>
                        <td>{check.title}</td>
                        <td>
                          <span className="sev" data-sev={check.severity}>{check.severity}</span>
                        </td>
                        <td className="num">{SEVERITY_WEIGHT[check.severity]}</td>
                        <td>
                          <span className={`chip ${isFailing ? 'bad' : 'good'}`}>{isFailing ? 'fail' : 'pass'}</span>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </section>
          )
        })}
      </div>

      <button className="btn mt-24" type="button" onClick={onOpenFindings}>
        Open the findings behind these failures
      </button>
    </main>
  )
}
