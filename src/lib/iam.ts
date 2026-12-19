/**
 * IAM policy evaluation.
 *
 * A small, honest subset of the AWS evaluation logic: explicit Deny wins, then
 * any Allow that matches action and resource. Wildcards are globs (`*` any run
 * of characters, `?` one character). NotAction is supported for the common case
 * of a policy that grants everything except a list.
 *
 * Conditions are not evaluated: if a statement carries a Condition it is
 * treated as not applying, and the UI says so. That is the safe direction for a
 * permission *report* (we under-claim rather than over-claim a grant) and it is
 * the reason the findings page never calls a principal "unprivileged".
 */

import type { PolicyDocument, Statement } from './types'

export type Decision = 'allow' | 'deny' | 'none'

function globToRegExp(pattern: string): RegExp {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.')
  return new RegExp(`^${escaped}$`, 'i')
}

function asArray(value: string | string[] | undefined): string[] {
  if (value === undefined) return []
  return Array.isArray(value) ? value : [value]
}

function actionMatches(statement: Statement, action: string): boolean {
  const actions = asArray(statement.Action)
  const notActions = asArray(statement.NotAction)
  if (notActions.length > 0) {
    // NotAction means "everything except these"
    return !notActions.some((pattern) => globToRegExp(pattern).test(action))
  }
  return actions.some((pattern) => globToRegExp(pattern).test(action))
}

function resourceMatches(statement: Statement, resource: string): boolean {
  const resources = asArray(statement.Resource)
  return resources.some((pattern) => globToRegExp(pattern).test(resource))
}

export function evaluate(policies: PolicyDocument[], action: string, resource: string): Decision {
  let allowed = false
  for (const policy of policies) {
    for (const statement of policy.Statement) {
      if (statement.Condition) continue // not evaluated, see the file header
      if (!actionMatches(statement, action)) continue
      if (!resourceMatches(statement, resource)) continue
      if (statement.Effect === 'Deny') return 'deny'
      allowed = true
    }
  }
  return allowed ? 'allow' : 'none'
}

/** Actions that turn a role into a way to become another, more privileged one. */
export const ESCALATION_ACTIONS = [
  'iam:CreatePolicyVersion',
  'iam:SetDefaultPolicyVersion',
  'iam:AttachUserPolicy',
  'iam:AttachRolePolicy',
  'iam:PutUserPolicy',
  'iam:PutRolePolicy',
  'iam:PassRole',
  'iam:CreateAccessKey',
  'iam:UpdateAssumeRolePolicy',
  'sts:AssumeRole',
  'lambda:CreateFunction',
  'lambda:UpdateFunctionCode',
]

export interface PrincipalRisk {
  principal: string
  kind: 'user' | 'role'
  wildcardAction: boolean
  wildcardResource: boolean
  escalation: string[]
  note: string
}

export function analysePrincipal(
  name: string,
  kind: 'user' | 'role',
  documents: PolicyDocument[],
): PrincipalRisk {
  const wildcardAction = documents.some((policy) =>
    policy.Statement.some((statement) => {
      if (statement.Effect !== 'Allow') return false
      const actions = asArray(statement.Action).map((action) => action.toLowerCase())
      const notActions = asArray(statement.NotAction).map((action) => action.toLowerCase())
      return actions.includes('*') || notActions.length > 0
    }),
  )

  const wildcardResource = documents.some((policy) =>
    policy.Statement.some(
      (statement) =>
        statement.Effect === 'Allow' && asArray(statement.Resource).some((resource) => resource === '*'),
    ),
  )

  const escalation = ESCALATION_ACTIONS.filter(
    (action) => evaluate(documents, action, '*') === 'allow',
  )

  const parts: string[] = []
  if (wildcardAction && wildcardResource) parts.push('every action on every resource')
  else if (wildcardAction) parts.push('every action')
  else if (wildcardResource) parts.push('named actions on every resource')
  if (escalation.length) parts.push(`${escalation.length} privilege-escalation action${escalation.length === 1 ? '' : 's'}`)

  return {
    principal: name,
    kind,
    wildcardAction,
    wildcardResource,
    escalation,
    note: parts.length ? `Can reach ${parts.join(', ')}.` : 'No wildcard grant and no escalation action found.',
  }
}
