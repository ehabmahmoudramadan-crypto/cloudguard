import { useCallback, useEffect, useMemo, useState } from 'react'
import type { Account } from './lib/types'
import type { Finding } from './lib/checks'
import { scoreAccount, type Posture } from './lib/score'
import Overview from './views/Overview'
import Findings from './views/Findings'
import IamView from './views/Iam'
import Compliance from './views/Compliance'
import Method from './views/Method'

export type View = 'overview' | 'findings' | 'iam' | 'compliance' | 'method'

const NAV: { id: View; label: string; icon: JSX.Element }[] = [
  {
    id: 'overview',
    label: 'Posture',
    icon: (
      <svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4">
        <path d="M2 12a6 6 0 1 1 12 0" />
        <path d="M8 12 11 7" />
      </svg>
    ),
  },
  {
    id: 'findings',
    label: 'Findings',
    icon: (
      <svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4">
        <path d="M2 4h12M2 8h12M2 12h7" />
      </svg>
    ),
  },
  {
    id: 'iam',
    label: 'Identity',
    icon: (
      <svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4">
        <circle cx="8" cy="5.5" r="2.6" />
        <path d="M3 14c0-2.6 2.2-4.4 5-4.4s5 1.8 5 4.4" />
      </svg>
    ),
  },
  {
    id: 'compliance',
    label: 'Controls',
    icon: (
      <svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4">
        <rect x="2.5" y="2.5" width="11" height="11" />
        <path d="M5 8.2 7 10l4-4.4" />
      </svg>
    ),
  },
  {
    id: 'method',
    label: 'Method',
    icon: (
      <svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4">
        <path d="M3 13V3h6l4 4v6z" />
        <path d="M9 3v4h4M5.5 9h5M5.5 11.5h3" />
      </svg>
    ),
  },
]

function readHash(): View {
  const value = window.location.hash.replace(/^#\/?/, '')
  return (['overview', 'findings', 'iam', 'compliance', 'method'] as View[]).includes(value as View)
    ? (value as View)
    : 'overview'
}

export default function App() {
  const base = import.meta.env.BASE_URL
  const [account, setAccount] = useState<Account | null>(null)
  const [initial, setInitial] = useState<Account | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [view, setView] = useState<View>(readHash())
  const [selected, setSelected] = useState<string | null>(null)
  const [lastFix, setLastFix] = useState<{ before: number; after: number; label: string } | null>(null)

  useEffect(() => {
    fetch(`${base}data/account.json`)
      .then((response) => {
        if (!response.ok) throw new Error(`account.json returned ${response.status}`)
        return response.json()
      })
      .then((data: Account) => {
        setAccount(data)
        setInitial(JSON.parse(JSON.stringify(data)) as Account)
      })
      .catch((cause: Error) => setError(cause.message))
  }, [base])

  useEffect(() => {
    const onHash = () => setView(readHash())
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  const posture: Posture | null = useMemo(() => (account ? scoreAccount(account) : null), [account])

  const go = useCallback((next: View) => {
    window.location.hash = `#/${next}`
    setView(next)
  }, [])

  const applyFix = useCallback(
    (finding: Finding) => {
      setAccount((current) => {
        if (!current) return current
        const before = scoreAccount(current).score
        const next = finding.fix(current)
        const after = scoreAccount(next).score
        setLastFix({ before, after, label: finding.fixLabel })
        return next
      })
      setSelected(null)
    },
    [],
  )

  const reset = useCallback(() => {
    if (!initial) return
    setAccount(JSON.parse(JSON.stringify(initial)) as Account)
    setLastFix(null)
    setSelected(null)
  }, [initial])

  const dirty = Boolean(account && initial && JSON.stringify(account) !== JSON.stringify(initial))

  return (
    <div className="app">
      <a className="skip-link" href="#main">
        Skip to the audit
      </a>
      <aside className="rail">
        <div className="brand">
          <div className="brand-mark">
            <span className="brand-glyph" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4">
                <path d="M8 1.8 14 5v6l-6 3.2L2 11V5l6-3.2Z" />
                <path d="M5.8 8 7.4 9.7 10.4 6.3" stroke="#7fd0b4" />
              </svg>
            </span>
            <span className="brand-name">
              Cloud<span>Guard</span>
            </span>
          </div>
          <div className="brand-sub">cloud security posture</div>
        </div>

        <nav className="nav" aria-label="Sections">
          {NAV.map((item) => (
            <button
              key={item.id}
              type="button"
              className="nav-item"
              aria-current={view === item.id ? 'page' : undefined}
              onClick={() => go(item.id)}
            >
              {item.icon}
              {item.label}
              {item.id === 'findings' && posture ? <span className="nav-count">{posture.findings.length}</span> : null}
            </button>
          ))}
        </nav>

        <div className="rail-foot">
          <div>account <b>{account?.account_id ?? '-'}</b></div>
          <div>region <b>{account?.region ?? '-'}</b></div>
          <div>{posture ? `${posture.findings.length} open findings` : 'loading'}</div>
        </div>
      </aside>

      <div className="main">
        <header className="topbar">
          <span className="topbar-title">
            {account ? `fixture account · generated ${account.fixture.generated_on} · seed ${account.fixture.seed}` : 'loading fixture'}
          </span>
          <span className="topbar-spacer" />
          {posture ? (
            <span className="pill">
              <span className={`dot ${posture.bySeverity.critical > 0 ? 'warn' : ''}`} />
              {posture.bySeverity.critical} critical
            </span>
          ) : null}
          {posture ? <span className="pill">score {posture.score} / 100</span> : null}
          {dirty ? (
            <button className="btn btn-ghost btn-sm" type="button" onClick={reset}>
              Reset account
            </button>
          ) : null}
        </header>

        {error ? (
          <main className="page" id="main">
            <div className="card">
              <div className="card-body">
                <h1 className="page-title">The account fixture did not load</h1>
                <p className="page-lede">
                  {error}. The page reads <span className="mono">data/account.json</span> from the same directory.
                </p>
              </div>
            </div>
          </main>
        ) : !account || !posture ? (
          <main className="page" id="main">
            <div className="stack" aria-busy="true">
              <div className="skeleton" style={{ height: 180 }} />
              <div className="skeleton" style={{ width: '70%' }} />
              <div className="skeleton" style={{ width: '52%' }} />
            </div>
          </main>
        ) : view === 'overview' ? (
          <Overview posture={posture} account={account} onOpenFindings={() => go('findings')} onFix={applyFix} lastFix={lastFix} />
        ) : view === 'findings' ? (
          <Findings posture={posture} account={account} selected={selected} onSelect={setSelected} onFix={applyFix} lastFix={lastFix} />
        ) : view === 'iam' ? (
          <IamView account={account} />
        ) : view === 'compliance' ? (
          <Compliance posture={posture} onOpenFindings={() => go('findings')} />
        ) : (
          <Method posture={posture} account={account} />
        )}

        <footer className="footer">
          <span>CloudGuard · audit runs in the browser</span>
          <span>{account ? `fixture ${account.fixture.generated_on}` : ''}</span>
          <span>
            <a href="https://github.com/ehabmahmoudramadan-crypto/cloudguard" target="_blank" rel="noreferrer">
              source
            </a>
          </span>
          <span>synthetic account · no AWS credentials</span>
        </footer>
      </div>
    </div>
  )
}
