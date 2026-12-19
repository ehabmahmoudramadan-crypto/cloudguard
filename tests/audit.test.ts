import { describe, expect, it } from 'vitest'
import account from '../public/data/account.json'
import { CHECKS, runChecks } from '../src/lib/checks'
import { evaluate } from '../src/lib/iam'
import { fixCurve, remediatedScore, scoreAccount } from '../src/lib/score'
import type { Account } from '../src/lib/types'

const fixture = account as unknown as Account

describe('audit against the fixture account', () => {
  const findings = runChecks(fixture)

  it('finds the planted misconfigurations', () => {
    const byCheck = new Map<string, number>()
    for (const finding of findings) byCheck.set(finding.checkId, (byCheck.get(finding.checkId) ?? 0) + 1)
    expect(byCheck.get('CG-IAM-01')).toBe(1) // root access key
    expect(byCheck.get('CG-S3-01')).toBe(2) // two public bucket policies
    expect(byCheck.get('CG-NET-03')).toBe(1) // open-all security group
    expect(byCheck.get('CG-DB-01')).toBe(1) // public database
    expect(findings.length).toBeGreaterThan(15)
  })

  it('scores the fixture below the remediated ceiling', () => {
    const posture = scoreAccount(fixture)
    expect(posture.score).toBeLessThan(75)
    expect(posture.grade).toMatch(/[CDF]/)
    expect(remediatedScore(fixture)).toBe(100)
  })

  it('produces a monotonic fix curve that ends at the ceiling', () => {
    const curve = fixCurve(fixture, 12)
    for (let i = 1; i < curve.length; i += 1) {
      expect(curve[i].score).toBeGreaterThanOrEqual(curve[i - 1].score)
    }
    expect(curve[curve.length - 1].score).toBeGreaterThan(curve[0].score)
  })

  it('never reports a check id that is not registered', () => {
    const ids = new Set(CHECKS.map((check) => check.id))
    for (const finding of findings) expect(ids.has(finding.checkId)).toBe(true)
  })
})

describe('policy evaluation', () => {
  const document = {
    Version: '2012-10-17',
    Statement: [
      { Effect: 'Allow' as const, Action: ['s3:Get*'], Resource: 'arn:aws:s3:::bucket/*' },
      { Effect: 'Deny' as const, Action: 's3:GetObject', Resource: 'arn:aws:s3:::bucket/secret/*' },
    ],
  }

  it('matches wildcards in the action', () => {
    expect(evaluate([document], 's3:GetBucketPolicy', 'arn:aws:s3:::bucket/a')).toBe('allow')
  })

  it('lets an explicit deny win', () => {
    expect(evaluate([document], 's3:GetObject', 'arn:aws:s3:::bucket/secret/key')).toBe('deny')
  })

  it('reports no grant when nothing matches', () => {
    expect(evaluate([document], 'iam:CreateUser', '*')).toBe('none')
  })
})
