import { useMemo, useState } from 'react'
import type { Account, PolicyDocument } from '../lib/types'
import { analysePrincipal, evaluate } from '../lib/iam'

// Managed policies are not in the fixture as documents, so their action sets are
// spelled out here. Without this a user attached to AdministratorAccess would
// look harmless, which is exactly the wrong answer for a permission report.
const MANAGED_ACTION_SETS: Record<string, string[]> = {
  AdministratorAccess: ['*'],
  ReadOnlyAccess: ['*/Get*', '*/List*', '*/Describe*'],
  PowerUserAccess: ['*'],
  AmazonS3FullAccess: ['s3:*'],
  AmazonS3ReadOnlyAccess: ['s3:Get*', 's3:List*'],
  CloudWatchLogsReadOnlyAccess: ['logs:Describe*', 'logs:Get*'],
}

function managedDocuments(policies: string[]): PolicyDocument[] {
  const actions = policies.flatMap((policy) => MANAGED_ACTION_SETS[policy] ?? [])
  if (actions.length === 0) return []
  return [{
    Version: '2012-10-17',
    Statement: [{ Effect: 'Allow', Action: [...new Set(actions)], Resource: '*' }],
  }]
}

export default function IamView({ account }: { account: Account }) {
  const principals = useMemo(() => {
    const users = account.iam_users.map((user) => ({
      kind: 'user' as const,
      name: user.name,
      detail: `${user.policies.join(', ') || 'no attached policies'} · last used ${user.last_used_days}d ago`,
      documents: managedDocuments(user.policies),
      risk: analysePrincipal(user.name, 'user', managedDocuments(user.policies)),
      attached: user.policies,
      mfa: user.mfa,
      keyAge: user.key_age_days,
    }))
    const roles = account.iam_roles.map((role) => ({
      kind: 'role' as const,
      name: role.name,
      detail: `assumed by ${role.assume_policy_service} · ${role.policies.length} inline policy`,
      documents: role.policies.map((policy) => policy.document),
      risk: analysePrincipal(role.name, 'role', role.policies.map((policy) => policy.document)),
      attached: role.policies.map((policy) => policy.name),
      mfa: null,
      keyAge: null,
    }))
    return [...users, ...roles].sort((a, b) => b.risk.escalation.length - a.risk.escalation.length)
  }, [account])

  const [selected, setSelected] = useState(principals[0]?.name ?? '')
  const [action, setAction] = useState('iam:PassRole')
  const [resource, setResource] = useState('*')

  const active = principals.find((principal) => principal.name === selected) ?? principals[0]
  const decision = active ? evaluate(active.documents, action, resource) : 'none'

  return (
    <main className="page enter" id="main">
      <div className="eyebrow">Identity</div>
      <h1 className="page-title">Who can become what, and how far a leaked key reaches.</h1>
      <p className="page-lede">
        {account.iam_users.length} users and {account.iam_roles.length} roles, evaluated from their policy documents.
        Wildcards, deny precedence and the escalation actions are checked for real; conditions are not evaluated, and
        the page says so rather than pretending a grant does not exist.
      </p>

      <div className="grid-2 mt-24">
        <section className="card">
          <div className="card-head">
            <h2 className="card-title">Principals</h2>
            <span className="card-hint">ranked by escalation reach</span>
          </div>
          <table className="table">
            <thead>
              <tr>
                <th>Principal</th>
                <th>Reach</th>
              </tr>
            </thead>
            <tbody>
              {principals.map((principal) => (
                <tr
                  key={principal.name}
                  className="row-button"
                  role="button"
                  tabIndex={0}
                  aria-selected={principal.name === active?.name}
                  onClick={() => setSelected(principal.name)}
                  onKeyDown={(event) => {
                    if (event.key === 'Enter' || event.key === ' ') {
                      event.preventDefault()
                      setSelected(principal.name)
                    }
                  }}
                >
                  <td>
                    <div className="mono" style={{ fontSize: 12.5 }}>{principal.name}</div>
                    <div className="tiny muted">{principal.kind} · {principal.detail}</div>
                  </td>
                  <td>
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                      {principal.risk.wildcardAction && principal.risk.wildcardResource ? (
                        <span className="chip bad">every action · every resource</span>
                      ) : principal.risk.wildcardResource ? (
                        <span className="chip">wildcard resource</span>
                      ) : null}
                      {principal.risk.escalation.length > 0 ? (
                        <span className="chip bad">{principal.risk.escalation.length} escalation actions</span>
                      ) : (
                        <span className="chip good">no escalation path</span>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>

        <div className="stack">
          {active ? (
            <>
              <section className="card">
                <div className="card-head">
                  <h2 className="card-title">{active.name}</h2>
                  <span className="card-hint">{active.kind}</span>
                </div>
                <div className="card-body">
                  <p className="prose">{active.risk.note}</p>
                  <dl className="kv mt-16">
                    <dt>attached</dt>
                    <dd className="mono tiny">{active.attached.join(', ') || 'none'}</dd>
                    <dt>mfa</dt>
                    <dd>{active.mfa === null ? 'not applicable (role)' : active.mfa ? 'enabled' : 'off'}</dd>
                    <dt>key age</dt>
                    <dd>{active.keyAge === null ? 'no access key' : `${active.keyAge} days`}</dd>
                    <dt>escalation</dt>
                    <dd className="mono tiny">{active.risk.escalation.join(', ') || 'none found'}</dd>
                  </dl>
                </div>
              </section>

              <section className="card">
                <div className="card-head">
                  <h2 className="card-title">Policy documents</h2>
                  <span className="card-hint">{active.documents.length || active.attached.length} attached</span>
                </div>
                <div className="card-body">
                  {active.documents.length > 0 ? (
                    <pre className="code">{JSON.stringify(active.documents, null, 1)}</pre>
                  ) : (
                    <p className="prose">
                      {active.name} is attached to the managed policy{' '}
                      <b>{active.attached.join(', ') || 'none'}</b>. Its action set is spelled out in the page, so the
                      evaluation below is the same one the findings use.
                    </p>
                  )}
                </div>
              </section>

              <section className="card">
                <div className="card-head">
                  <h2 className="card-title">Ask the evaluator</h2>
                  <span className="card-hint">explicit deny wins</span>
                </div>
                <div className="card-body">
                  <div style={{ display: 'grid', gap: 10 }}>
                    <label className="tiny muted" htmlFor="action-input">Action</label>
                    <input
                      id="action-input"
                      value={action}
                      onChange={(event) => setAction(event.target.value)}
                      style={{ border: '1px solid var(--line-strong)', background: 'var(--paper-2)', padding: '8px 10px', fontFamily: 'var(--mono)', fontSize: 12 }}
                    />
                    <label className="tiny muted" htmlFor="resource-input">Resource ARN</label>
                    <input
                      id="resource-input"
                      value={resource}
                      onChange={(event) => setResource(event.target.value)}
                      style={{ border: '1px solid var(--line-strong)', background: 'var(--paper-2)', padding: '8px 10px', fontFamily: 'var(--mono)', fontSize: 12 }}
                    />
                    <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                      <span
                        className={`chip ${decision === 'allow' ? 'bad' : decision === 'deny' ? 'good' : ''}`}
                        style={{ fontSize: 11 }}
                      >
                        {decision === 'allow' ? 'allowed' : decision === 'deny' ? 'explicitly denied' : 'no matching grant'}
                      </span>
                      <span className="tiny muted">
                        {decision === 'allow'
                          ? 'This principal can do it, so the finding is real.'
                          : decision === 'deny'
                            ? 'A Deny statement blocks it before any Allow is considered.'
                            : 'Nothing in the attached documents grants it.'}
                      </span>
                    </div>
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 4 }}>
                      {['iam:PassRole', 's3:GetObject', 'iam:CreatePolicyVersion', 'kms:Decrypt', 'sts:AssumeRole'].map((preset) => (
                        <button key={preset} type="button" className="chip" onClick={() => { setAction(preset); setResource('*') }}>
                          {preset}
                        </button>
                      ))}
                    </div>
                  </div>
                </div>
              </section>
            </>
          ) : null}
        </div>
      </div>

      <p className="tiny muted mt-24" style={{ margin: 0 }}>
        Managed policy action sets used for the evaluation: {Object.keys(MANAGED_ACTION_SETS).join(', ')}. Conditions
        are skipped, so a conditional grant is reported as absent rather than assumed.
      </p>
    </main>
  )
}
