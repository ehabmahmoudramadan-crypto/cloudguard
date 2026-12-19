/**
 * Posture scoring.
 *
 * The score is deliberately arithmetic rather than a model, so an analyst can
 * check it by hand:
 *
 *   failRate(check) = failing resources / resources the check looked at
 *   points(check)   = severityWeight × meanExposure × failRate
 *   maxPoints       = sum over every check of severityWeight × 1.6
 *   score           = 100 × (1 − points / maxPoints)
 *
 * severityWeight is 10 critical, 6 high, 3 medium, 1 low. exposureMultiplier is
 * 1.0 for an internal resource and rises to 1.6 for something internet-facing and
 * data-bearing, so the same finding hurts more on a bucket of customer records
 * than on an empty dev bucket. 1.6 is the ceiling used in maxPoints, which means a
 * clean account scores exactly 100.
 *
 * Fixing a finding recomputes the score from a patched copy of the account. The
 * curve on the research screen applies the fixes one at a time in the order that
 * buys the most points first, which is the order an on-call engineer should work
 * them.
 */

import { CHECKS, runChecks, type Finding, type Severity } from './checks'
import type { Account } from './types'

export const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 10,
  high: 6,
  medium: 3,
  low: 1,
}

export const MAX_EXPOSURE = 1.6

export interface Posture {
  score: number
  grade: 'A' | 'B' | 'C' | 'D' | 'F'
  points: number
  maxPoints: number
  findings: Finding[]
  bySeverity: Record<Severity, number>
  byArea: { area: string; failing: number; total: number; points: number }[]
}

export function findingPoints(finding: Finding): number {
  return SEVERITY_WEIGHT[finding.severity] * finding.exposure
}

export function scoreAccount(account: Account): Posture {
  const findings = runChecks(account)

  const perCheck = new Map<string, { failing: number; exposure: number }>()
  for (const finding of findings) {
    const entry = perCheck.get(finding.checkId) ?? { failing: 0, exposure: 0 }
    entry.failing += 1
    entry.exposure += finding.exposure
    perCheck.set(finding.checkId, entry)
  }

  let points = 0
  for (const check of CHECKS) {
    const entry = perCheck.get(check.id)
    if (!entry) continue
    const universe = Math.max(1, check.universe(account))
    const failRate = Math.min(1, entry.failing / universe)
    const meanExposure = entry.exposure / entry.failing
    points += SEVERITY_WEIGHT[check.severity] * meanExposure * failRate
  }
  const maxPoints = CHECKS.reduce((total, check) => total + SEVERITY_WEIGHT[check.severity] * MAX_EXPOSURE, 0)
  const score = Math.max(0, Math.min(100, Math.round(100 * (1 - points / maxPoints))))

  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 }
  for (const finding of findings) bySeverity[finding.severity] += 1

  const areas = new Map<string, { failing: number; total: number; points: number }>()
  for (const check of CHECKS) {
    const entry = areas.get(check.area) ?? { failing: 0, total: 0, points: 0 }
    entry.total += 1
    areas.set(check.area, entry)
  }
  const failingChecks = new Set<string>()
  for (const finding of findings) {
    const entry = areas.get(finding.area)
    if (!entry) continue
    entry.points += findingPoints(finding)
    if (!failingChecks.has(finding.checkId)) {
      failingChecks.add(finding.checkId)
      entry.failing += 1
    }
  }

  return {
    score,
    grade: gradeFor(score),
    points: Math.round(points * 10) / 10,
    maxPoints: Math.round(maxPoints * 10) / 10,
    findings,
    bySeverity,
    byArea: [...areas.entries()]
      .map(([area, entry]) => ({ area, ...entry }))
      .sort((a, b) => b.points - a.points),
  }
}

export function gradeFor(score: number): Posture['grade'] {
  if (score >= 90) return 'A'
  if (score >= 80) return 'B'
  if (score >= 65) return 'C'
  if (score >= 50) return 'D'
  return 'F'
}

export interface FixImpact {
  finding: Finding
  before: number
  after: number
  delta: number
}

/** Score after applying exactly one finding's fix. */
export function impactOf(account: Account, finding: Finding, baseline?: number): FixImpact {
  const before = baseline ?? scoreAccount(account).score
  const after = scoreAccount(finding.fix(account)).score
  return { finding, before, after, delta: after - before }
}

/** Every finding's marginal impact, biggest first. */
export function rankFixes(account: Account): FixImpact[] {
  const before = scoreAccount(account).score
  return runChecks(account)
    .map((finding) => impactOf(account, finding, before))
    .sort((a, b) => b.delta - a.delta)
}

/**
 * Apply the top `count` fixes in rank order and record the score after each, so
 * the chart shows the real curve rather than an estimate.
 */
export function fixCurve(account: Account, count = 12): { applied: number; score: number; label: string }[] {
  const ranked = rankFixes(account)
  const curve: { applied: number; score: number; label: string }[] = [
    { applied: 0, score: scoreAccount(account).score, label: 'today' },
  ]
  let current = account
  ranked.slice(0, count).forEach((impact, index) => {
    current = impact.finding.fix(current)
    curve.push({
      applied: index + 1,
      score: scoreAccount(current).score,
      label: impact.finding.title,
    })
  })
  return curve
}

/** Apply a set of fixes at once (the "fix everything selected" button). */
export function applyFixes(account: Account, findings: Finding[]): Account {
  return findings.reduce((current, finding) => finding.fix(current), account)
}

/** Score with every finding in the account fixed: the ceiling for this fixture. */
export function remediatedScore(account: Account): number {
  return scoreAccount(applyFixes(account, runChecks(account))).score
}
