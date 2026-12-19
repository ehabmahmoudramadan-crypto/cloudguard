/**
 * The audit.
 *
 * Each check is a function over the fixture account that returns the findings it
 * can prove from the data, plus a fix that returns a patched copy of the account.
 * Nothing here calls AWS: the page has no credentials and no server, so the
 * checks run against the committed fixture and the fix buttons really do
 * recompute the score from a patched copy.
 *
 * Control IDs are this project's own. The `area` field names the CIS AWS
 * Foundations Benchmark area a check belongs to; the logic is not CIS tooling and
 * the app says so.
 */

import { analysePrincipal } from './iam'
import type { Account, Bucket, IamRole, IamUser, Instance, SecurityGroup } from './types'

export type Severity = 'critical' | 'high' | 'medium' | 'low'

export interface Finding {
  checkId: string
  title: string
  area: string
  severity: Severity
  resource: string
  resourceKind: 'bucket' | 'user' | 'role' | 'security-group' | 'database' | 'kms' | 'instance' | 'account'
  exposure: number
  evidence: string
  why: string
  fixLabel: string
  fix: (account: Account) => Account
}

export interface Check {
  id: string
  title: string
  area: string
  severity: Severity
  /** How many resources this check looks at, used to normalise the score. */
  universe: (account: Account) => number
  run: (account: Account) => Finding[]
}

const clone = (account: Account): Account => JSON.parse(JSON.stringify(account)) as Account

function patchBucket(account: Account, name: string, change: (bucket: Bucket) => void): Account {
  const next = clone(account)
  const bucket = next.s3_buckets.find((item) => item.name === name)
  if (bucket) change(bucket)
  return next
}

function patchUser(account: Account, name: string, change: (user: IamUser) => void): Account {
  const next = clone(account)
  const user = next.iam_users.find((item) => item.name === name)
  if (user) change(user)
  return next
}

function patchRole(account: Account, name: string, change: (role: IamRole) => void): Account {
  const next = clone(account)
  const role = next.iam_roles.find((item) => item.name === name)
  if (role) change(role)
  return next
}

function patchGroup(account: Account, id: string, change: (group: SecurityGroup) => void): Account {
  const next = clone(account)
  const group = next.security_groups.find((item) => item.id === id)
  if (group) change(group)
  return next
}

const bucketExposure = (bucket: Bucket): number => {
  if (bucket.data_class === 'customer-pii') return 1.6
  if (bucket.data_class === 'financial') return 1.5
  if (bucket.data_class === 'audit') return 1.2
  if (bucket.data_class === 'public') return 1
  return 1.1
}

const isOpenToWorld = (cidr: string): boolean => cidr === '0.0.0.0/0' || cidr === '::/0'

export const CHECKS: Check[] = [
  // ---------------------------------------------------------------- identity
  {
    id: 'CG-IAM-01',
    title: 'Root account has an access key',
    area: 'Identity and access management',
    severity: 'critical',
    universe: () => 1,
    run: (account) =>
      account.root.access_keys > 0
        ? [{
            checkId: 'CG-IAM-01',
            title: 'Root account has an access key',
            area: 'Identity and access management',
            severity: 'critical',
            resource: 'root',
            resourceKind: 'account',
            exposure: 1.6,
            evidence: `${account.root.access_keys} active access key on the root user, last used ${account.root.last_used_days} days ago.`,
            why: 'A leaked root key is full control of the account with no permission boundary and no way to scope the damage.',
            fixLabel: 'Delete the root access key',
            fix: (current) => {
              const next = clone(current)
              next.root.access_keys = 0
              return next
            },
          }]
        : [],
  },
  {
    id: 'CG-IAM-02',
    title: 'Root account has no MFA',
    area: 'Identity and access management',
    severity: 'critical',
    universe: () => 1,
    run: (account) =>
      account.root.mfa
        ? []
        : [{
            checkId: 'CG-IAM-02',
            title: 'Root account has no MFA',
            area: 'Identity and access management',
            severity: 'critical',
            resource: 'root',
            resourceKind: 'account',
            exposure: 1.5,
            evidence: `MFA is off for ${account.root.email}.`,
            why: 'Without MFA on root, a password alone is enough to take the whole account.',
            fixLabel: 'Turn on root MFA',
            fix: (current) => {
              const next = clone(current)
              next.root.mfa = true
              return next
            },
          }],
  },
  {
    id: 'CG-IAM-03',
    title: 'Console user without MFA',
    area: 'Identity and access management',
    severity: 'high',
    universe: (account) => account.iam_users.filter((user) => user.console).length,
    run: (account) =>
      account.iam_users
        .filter((user) => user.console && !user.mfa)
        .map((user) => ({
          checkId: 'CG-IAM-03',
          title: 'Console user without MFA',
          area: 'Identity and access management',
          severity: 'high' as Severity,
          resource: user.name,
          resourceKind: 'user' as const,
          exposure: 1.2,
          evidence: `${user.name} can sign in to the console and has no MFA device. Last used ${user.last_used_days} days ago.`,
          why: 'Console access plus no second factor is the path most credential-phishing attacks take.',
          fixLabel: `Require MFA for ${user.name}`,
          fix: (current) => patchUser(current, user.name, (target) => { target.mfa = true }),
        })),
  },
  {
    id: 'CG-IAM-04',
    title: 'Access key older than 90 days',
    area: 'Identity and access management',
    severity: 'medium',
    universe: (account) => account.iam_users.filter((user) => user.key_age_days !== null).length,
    run: (account) =>
      account.iam_users
        .filter((user) => user.key_age_days !== null && (user.key_age_days as number) > 90)
        .map((user) => ({
          checkId: 'CG-IAM-04',
          title: 'Access key older than 90 days',
          area: 'Identity and access management',
          severity: 'medium' as Severity,
          resource: user.name,
          resourceKind: 'user' as const,
          exposure: 1.1,
          evidence: `Key is ${user.key_age_days} days old.`,
          why: 'Long-lived keys outlive the people and systems that needed them, and rotation is the only way to know a copy is not still in use.',
          fixLabel: `Rotate the key for ${user.name}`,
          fix: (current) => patchUser(current, user.name, (target) => { target.key_age_days = 0 }),
        })),
  },
  {
    id: 'CG-IAM-05',
    title: 'Dormant principal still has credentials',
    area: 'Identity and access management',
    severity: 'medium',
    universe: (account) => account.iam_users.length,
    run: (account) =>
      account.iam_users
        .filter((user) => user.last_used_days > 90)
        .map((user) => ({
          checkId: 'CG-IAM-05',
          title: 'Dormant principal still has credentials',
          area: 'Identity and access management',
          severity: 'medium' as Severity,
          resource: user.name,
          resourceKind: 'user' as const,
          exposure: 1.15,
          evidence: `No activity for ${user.last_used_days} days, ${user.policies.length} policy attachment${user.policies.length === 1 ? '' : 's'} still active.`,
          why: 'An account nobody watches is the one whose compromise nobody notices.',
          fixLabel: `Disable ${user.name}`,
          fix: (current) => patchUser(current, user.name, (target) => {
            target.policies = []
            target.console = false
            target.key_age_days = null
          }),
        })),
  },
  {
    id: 'CG-IAM-06',
    title: 'Principal with every action on every resource',
    area: 'Identity and access management',
    severity: 'critical',
    universe: (account) => account.iam_users.length + account.iam_roles.length,
    run: (account) => {
      const findings: Finding[] = []
      for (const user of account.iam_users) {
        if (user.policies.includes('AdministratorAccess')) {
          findings.push({
            checkId: 'CG-IAM-06',
            title: 'Principal with every action on every resource',
            area: 'Identity and access management',
            severity: 'critical',
            resource: user.name,
            resourceKind: 'user',
            exposure: 1.5,
            evidence: `${user.name} is attached to AdministratorAccess.`,
            why: 'One credential with every permission turns any single mistake or leak into a full account compromise.',
            fixLabel: `Scope ${user.name} to a job role`,
            fix: (current) => patchUser(current, user.name, (target) => {
              target.policies = ['ReadOnlyAccess']
            }),
          })
        }
      }
      for (const role of account.iam_roles) {
        const risk = analysePrincipal(role.name, 'role', role.policies.map((policy) => policy.document))
        if (risk.wildcardAction && risk.wildcardResource) {
          findings.push({
            checkId: 'CG-IAM-06',
            title: 'Principal with every action on every resource',
            area: 'Identity and access management',
            severity: 'critical',
            resource: role.name,
            resourceKind: 'role',
            exposure: 1.5,
            evidence: `Inline policy on ${role.name} allows Action "*" on Resource "*".`,
            why: 'A role every workload can assume is a shared master key: any one compromised workload inherits all of it.',
            fixLabel: `Scope ${role.name} to what it needs`,
            fix: (current) => patchRole(current, role.name, (target) => {
              for (const policy of target.policies) {
                policy.document.Statement = [{
                  Effect: 'Allow',
                  Action: ['s3:GetObject', 's3:PutObject'],
                  Resource: 'arn:aws:s3:::cg-invoices-prod/*',
                }]
              }
            }),
          })
        }
      }
      return findings
    },
  },
  {
    id: 'CG-IAM-07',
    title: 'Role can escalate its own privileges',
    area: 'Identity and access management',
    severity: 'high',
    universe: (account) => account.iam_roles.length,
    run: (account) =>
      account.iam_roles
        .map((role) => ({
          role,
          risk: analysePrincipal(role.name, 'role', role.policies.map((policy) => policy.document)),
        }))
        .filter(({ risk }) => risk.escalation.length >= 2)
        .map(({ role, risk }) => ({
          checkId: 'CG-IAM-07',
          title: 'Role can escalate its own privileges',
          area: 'Identity and access management',
          severity: 'high' as Severity,
          resource: role.name,
          resourceKind: 'role' as const,
          exposure: 1.4,
          evidence: `Reaches ${risk.escalation.slice(0, 4).join(', ')}.`,
          why: 'PassRole plus a compute-create action is the classic route from a limited role to administrator without ever touching IAM directly.',
          fixLabel: `Remove the escalation pair from ${role.name}`,
          fix: (current) => patchRole(current, role.name, (target) => {
            for (const policy of target.policies) {
              policy.document.Statement = policy.document.Statement
                .map((statement) => {
                  const actions = Array.isArray(statement.Action) ? statement.Action : [statement.Action]
                  const kept = actions.includes('*')
                    ? ['s3:GetObject', 's3:PutObject']
                    : actions.filter((action) =>
                      !['iam:PassRole', 'lambda:CreateFunction', 'iam:CreatePolicyVersion', 'iam:AttachRolePolicy'].includes(action))
                  return { ...statement, Action: kept }
                })
                .filter((statement) => (Array.isArray(statement.Action) ? statement.Action.length > 0 : true))
            }
          }),
        })),
  },

  // ----------------------------------------------------------------- storage
  {
    id: 'CG-S3-01',
    title: 'Bucket policy allows public read',
    area: 'Storage',
    severity: 'critical',
    universe: (account) => account.s3_buckets.length,
    run: (account) =>
      account.s3_buckets
        .filter((bucket) => bucket.policy_public)
        .map((bucket) => ({
          checkId: 'CG-S3-01',
          title: 'Bucket policy allows public read',
          area: 'Storage',
          severity: 'critical' as Severity,
          resource: bucket.name,
          resourceKind: 'bucket' as const,
          exposure: bucketExposure(bucket),
          evidence: `Policy grants Principal "*" read access. ${bucket.objects.toLocaleString()} objects, ${bucket.size_gb.toFixed(1)} GB, classified ${bucket.data_class}.`,
          why: 'A public bucket policy is readable by anyone who guesses or scrapes the name, and object listings make guessing unnecessary.',
          fixLabel: `Make ${bucket.name} private`,
          fix: (current) => patchBucket(current, bucket.name, (target) => {
            target.policy_public = false
            target.public_access_block.BlockPublicPolicy = true
            target.public_access_block.RestrictPublicBuckets = true
          }),
        })),
  },
  {
    id: 'CG-S3-02',
    title: 'Block Public Access is not fully on',
    area: 'Storage',
    severity: 'high',
    universe: (account) => account.s3_buckets.length,
    run: (account) =>
      account.s3_buckets
        .filter((bucket) => !Object.values(bucket.public_access_block).every(Boolean))
        .map((bucket) => {
          const off = Object.entries(bucket.public_access_block)
            .filter(([, value]) => !value)
            .map(([key]) => key)
          return {
            checkId: 'CG-S3-02',
            title: 'Block Public Access is not fully on',
            area: 'Storage',
            severity: 'high' as Severity,
            resource: bucket.name,
            resourceKind: 'bucket' as const,
            exposure: bucketExposure(bucket),
            evidence: `${off.length} of 4 Block Public Access settings are off: ${off.join(', ')}.`,
            why: 'The account-level guard is what stops the next public policy from being possible at all, and it is one switch.',
            fixLabel: `Turn on all Block Public Access settings for ${bucket.name}`,
            fix: (current) => patchBucket(current, bucket.name, (target) => {
              target.public_access_block = {
                BlockPublicAcls: true, IgnorePublicAcls: true,
                BlockPublicPolicy: true, RestrictPublicBuckets: true,
              }
            }),
          }
        }),
  },
  {
    id: 'CG-S3-03',
    title: 'Bucket is not encrypted at rest',
    area: 'Storage',
    severity: 'high',
    universe: (account) => account.s3_buckets.length,
    run: (account) =>
      account.s3_buckets
        .filter((bucket) => !bucket.encryption)
        .map((bucket) => ({
          checkId: 'CG-S3-03',
          title: 'Bucket is not encrypted at rest',
          area: 'Storage',
          severity: 'high' as Severity,
          resource: bucket.name,
          resourceKind: 'bucket' as const,
          exposure: bucketExposure(bucket),
          evidence: `No default encryption. ${bucket.size_gb.toFixed(1)} GB of ${bucket.data_class} data.`,
          why: 'Encryption at rest is the difference between a stolen disk or a mis-scoped snapshot being data loss or being an incident.',
          fixLabel: `Turn on default encryption for ${bucket.name}`,
          fix: (current) => patchBucket(current, bucket.name, (target) => { target.encryption = 'aws:kms' }),
        })),
  },
  {
    id: 'CG-S3-04',
    title: 'Bucket has no versioning',
    area: 'Storage',
    severity: 'medium',
    universe: (account) => account.s3_buckets.length,
    run: (account) =>
      account.s3_buckets
        .filter((bucket) => bucket.versioning !== 'Enabled')
        .map((bucket) => ({
          checkId: 'CG-S3-04',
          title: 'Bucket has no versioning',
          area: 'Storage',
          severity: 'medium' as Severity,
          resource: bucket.name,
          resourceKind: 'bucket' as const,
          exposure: bucketExposure(bucket),
          evidence: `Versioning is ${bucket.versioning}.`,
          why: 'Without versioning, a ransomware write or an accidental delete is unrecoverable in place.',
          fixLabel: `Enable versioning on ${bucket.name}`,
          fix: (current) => patchBucket(current, bucket.name, (target) => { target.versioning = 'Enabled' }),
        })),
  },
  {
    id: 'CG-S3-05',
    title: 'Bucket access is not logged',
    area: 'Storage',
    severity: 'low',
    universe: (account) => account.s3_buckets.length,
    run: (account) =>
      account.s3_buckets
        .filter((bucket) => !bucket.logging)
        .map((bucket) => ({
          checkId: 'CG-S3-05',
          title: 'Bucket access is not logged',
          area: 'Storage',
          severity: 'low' as Severity,
          resource: bucket.name,
          resourceKind: 'bucket' as const,
          exposure: bucketExposure(bucket),
          evidence: 'No server access logging target.',
          why: 'Object-level reads are invisible without access logs, which is exactly the access an attacker wants.',
          fixLabel: `Log access to ${bucket.name}`,
          fix: (current) => patchBucket(current, bucket.name, (target) => { target.logging = 'cg-access-logs' }),
        })),
  },

  // ----------------------------------------------------------------- logging
  {
    id: 'CG-LOG-01',
    title: 'CloudTrail is not enabled in all regions',
    area: 'Logging and monitoring',
    severity: 'high',
    universe: () => 1,
    run: (account) =>
      account.cloudtrail.all_regions
        ? []
        : [{
            checkId: 'CG-LOG-01',
            title: 'CloudTrail is not enabled in all regions',
            area: 'Logging and monitoring',
            severity: 'high',
            resource: account.cloudtrail.trails[0]?.name ?? 'cloudtrail',
            resourceKind: 'account',
            exposure: 1.35,
            evidence: 'No organisation-wide multi-region trail: only the home region is recorded.',
            why: 'Attackers work in the regions nobody looks at. A regional trail leaves the cheapest places to create a key or a user unwatched.',
            fixLabel: 'Make the trail multi-region',
            fix: (current) => {
              const next = clone(current)
              next.cloudtrail.all_regions = true
              if (next.cloudtrail.trails[0]) next.cloudtrail.trails[0].multi_region = true
              return next
            },
          }],
  },
  {
    id: 'CG-LOG-02',
    title: 'CloudTrail log file validation is off',
    area: 'Logging and monitoring',
    severity: 'medium',
    universe: (account) => account.cloudtrail.trails.length,
    run: (account) =>
      account.cloudtrail.trails
        .filter((trail) => !trail.log_validation)
        .map((trail) => ({
          checkId: 'CG-LOG-02',
          title: 'CloudTrail log file validation is off',
          area: 'Logging and monitoring',
          severity: 'medium' as Severity,
          resource: trail.name,
          resourceKind: 'account' as const,
          exposure: 1.2,
          evidence: 'No digest files, so tampering with delivered logs cannot be proven.',
          why: 'Logs an attacker can edit are logs that will not convict them.',
          fixLabel: `Turn on log validation for ${trail.name}`,
          fix: (current) => {
            const next = clone(current)
            const target = next.cloudtrail.trails.find((item) => item.name === trail.name)
            if (target) target.log_validation = true
            return next
          },
        })),
  },
  {
    id: 'CG-LOG-03',
    title: 'Trail is not actually logging',
    area: 'Logging and monitoring',
    severity: 'high',
    universe: (account) => account.cloudtrail.trails.length,
    run: (account) =>
      account.cloudtrail.trails
        .filter((trail) => !trail.is_logging)
        .map((trail) => ({
          checkId: 'CG-LOG-03',
          title: 'Trail is not actually logging',
          area: 'Logging and monitoring',
          severity: 'high' as Severity,
          resource: trail.name,
          resourceKind: 'account' as const,
          exposure: 1.3,
          evidence: 'Trail exists but IsLogging is false.',
          why: 'A trail that exists but is stopped looks like coverage in every inventory view and records nothing.',
          fixLabel: `Start logging on ${trail.name}`,
          fix: (current) => {
            const next = clone(current)
            const target = next.cloudtrail.trails.find((item) => item.name === trail.name)
            if (target) target.is_logging = true
            return next
          },
        })),
  },
  {
    id: 'CG-LOG-04',
    title: 'GuardDuty is not enabled in every region',
    area: 'Logging and monitoring',
    severity: 'medium',
    universe: () => 1,
    run: (account) =>
      account.guardduty.regions_enabled.length > 1
        ? []
        : [{
            checkId: 'CG-LOG-04',
            title: 'GuardDuty is not enabled in every region',
            area: 'Logging and monitoring',
            severity: 'medium',
            resource: 'guardduty',
            resourceKind: 'account',
            exposure: 1.2,
            evidence: `Enabled in ${account.guardduty.regions_enabled.join(', ')} only.`,
            why: 'Detection in one region is detection of a fraction of the account.',
            fixLabel: 'Enable GuardDuty in all regions',
            fix: (current) => {
              const next = clone(current)
              next.guardduty.regions_enabled = ['eu-west-1', 'us-east-1', 'ap-south-1']
              return next
            },
          }],
  },
  {
    id: 'CG-LOG-05',
    title: 'Security Hub is off',
    area: 'Logging and monitoring',
    severity: 'low',
    universe: () => 1,
    run: (account) =>
      account.securityhub.enabled
        ? []
        : [{
            checkId: 'CG-LOG-05',
            title: 'Security Hub is off',
            area: 'Logging and monitoring',
            severity: 'low',
            resource: 'securityhub',
            resourceKind: 'account',
            exposure: 1.1,
            evidence: 'No aggregated findings standard in the account.',
            why: 'Without one findings standard, every tool reports in its own format and nobody owns the aggregate.',
            fixLabel: 'Enable Security Hub',
            fix: (current) => {
              const next = clone(current)
              next.securityhub.enabled = true
              return next
            },
          }],
  },

  // -------------------------------------------------------------- networking
  {
    id: 'CG-NET-01',
    title: 'Security group allows SSH from anywhere',
    area: 'Networking',
    severity: 'critical',
    universe: (account) => account.security_groups.length,
    run: (account) =>
      account.security_groups.flatMap((group) =>
        group.ingress
          .filter((rule) => rule.proto !== 'all' && rule.from <= 22 && rule.to >= 22 && isOpenToWorld(rule.cidr))
          .map((rule) => ({
            checkId: 'CG-NET-01',
            title: 'Security group allows SSH from anywhere',
            area: 'Networking',
            severity: 'critical' as Severity,
            resource: group.name,
            resourceKind: 'security-group' as const,
            exposure: 1.45,
            evidence: `${group.id} admits ${rule.cidr} on tcp/22 (${rule.description}).`,
            why: 'An open SSH port is a password-guessing target from the whole internet, every minute of every day.',
            fixLabel: `Close SSH to the world on ${group.name}`,
            fix: (current) => patchGroup(current, group.id, (target) => {
              target.ingress = target.ingress.map((item) =>
                item.from <= 22 && item.to >= 22 && isOpenToWorld(item.cidr) ? { ...item, cidr: '10.40.0.0/16' } : item)
            }),
          })),
      ),
  },
  {
    id: 'CG-NET-02',
    title: 'Security group allows RDP from anywhere',
    area: 'Networking',
    severity: 'high',
    universe: (account) => account.security_groups.length,
    run: (account) =>
      account.security_groups.flatMap((group) =>
        group.ingress
          .filter((rule) => rule.proto !== 'all' && rule.from <= 3389 && rule.to >= 3389 && isOpenToWorld(rule.cidr))
          .map(() => ({
            checkId: 'CG-NET-02',
            title: 'Security group allows RDP from anywhere',
            area: 'Networking',
            severity: 'high' as Severity,
            resource: group.name,
            resourceKind: 'security-group' as const,
            exposure: 1.4,
            evidence: `${group.id} admits the world on tcp/3389.`,
            why: 'Exposed RDP is the entry point for most hands-on-keyboard ransomware.',
            fixLabel: `Close RDP to the world on ${group.name}`,
            fix: (current) => patchGroup(current, group.id, (target) => {
              target.ingress = target.ingress.map((item) =>
                item.from <= 3389 && item.to >= 3389 && isOpenToWorld(item.cidr) ? { ...item, cidr: '10.40.0.0/16' } : item)
            }),
          })),
      ),
  },
  {
    id: 'CG-NET-03',
    title: 'Security group allows every port from anywhere',
    area: 'Networking',
    severity: 'critical',
    universe: (account) => account.security_groups.length,
    run: (account) =>
      account.security_groups.flatMap((group) =>
        group.ingress
          .filter((rule) => rule.proto === 'all' && isOpenToWorld(rule.cidr))
          .map((rule) => ({
            checkId: 'CG-NET-03',
            title: 'Security group allows every port from anywhere',
            area: 'Networking',
            severity: 'critical' as Severity,
            resource: group.name,
            resourceKind: 'security-group' as const,
            exposure: 1.5,
            evidence: `${group.id} admits ${rule.cidr} on every protocol and port (${rule.description}).`,
            why: 'This is not one open service, it is every service on the instance, including the ones you have not started yet.',
            fixLabel: `Remove the open-all rule on ${group.name}`,
            fix: (current) => patchGroup(current, group.id, (target) => {
              target.ingress = target.ingress.filter((item) => !(item.proto === 'all' && isOpenToWorld(item.cidr)))
            }),
          })),
      ),
  },
  {
    id: 'CG-NET-04',
    title: 'Instance with a public IP and no IMDSv2',
    area: 'Networking',
    severity: 'high',
    universe: (account) => account.ec2_instances.length,
    run: (account) =>
      account.ec2_instances
        .filter((instance) => instance.public_ip && !instance.imdsv2)
        .map((instance: Instance) => ({
          checkId: 'CG-NET-04',
          title: 'Instance with a public IP and no IMDSv2',
          area: 'Networking',
          severity: 'high' as Severity,
          resource: instance.id,
          resourceKind: 'instance' as const,
          exposure: 1.35,
          evidence: `${instance.id} (${instance.env}) has a public address and IMDSv1 reachable.`,
          why: 'IMDSv1 plus any server-side request forgery equals the instance role credentials, which is how most cloud breaches start.',
          fixLabel: `Require IMDSv2 on ${instance.id}`,
          fix: (current) => {
            const next = clone(current)
            const target = next.ec2_instances.find((item) => item.id === instance.id)
            if (target) target.imdsv2 = true
            return next
          },
        })),
  },

  // ---------------------------------------------------------------- database
  {
    id: 'CG-DB-01',
    title: 'Database is publicly accessible',
    area: 'Storage',
    severity: 'critical',
    universe: (account) => account.rds_instances.length,
    run: (account) =>
      account.rds_instances
        .filter((database) => database.public)
        .map((database) => ({
          checkId: 'CG-DB-01',
          title: 'Database is publicly accessible',
          area: 'Storage',
          severity: 'critical' as Severity,
          resource: database.id,
          resourceKind: 'database' as const,
          exposure: 1.55,
          evidence: `${database.id} (${database.engine}, ${database.size_gb} GB) has a public endpoint.`,
          why: 'A public database endpoint is reachable by every scanner on the internet before your own team knows it exists.',
          fixLabel: `Make ${database.id} private`,
          fix: (current) => {
            const next = clone(current)
            const target = next.rds_instances.find((item) => item.id === database.id)
            if (target) target.public = false
            return next
          },
        })),
  },
  {
    id: 'CG-DB-02',
    title: 'Database storage is not encrypted',
    area: 'Storage',
    severity: 'high',
    universe: (account) => account.rds_instances.length,
    run: (account) =>
      account.rds_instances
        .filter((database) => !database.encrypted)
        .map((database) => ({
          checkId: 'CG-DB-02',
          title: 'Database storage is not encrypted',
          area: 'Storage',
          severity: 'high' as Severity,
          resource: database.id,
          resourceKind: 'database' as const,
          exposure: 1.35,
          evidence: `${database.id} has no storage encryption.`,
          why: 'Unencrypted volumes make every snapshot a plaintext copy of production.',
          fixLabel: `Encrypt ${database.id}`,
          fix: (current) => {
            const next = clone(current)
            const target = next.rds_instances.find((item) => item.id === database.id)
            if (target) target.encrypted = true
            return next
          },
        })),
  },
  {
    id: 'CG-DB-03',
    title: 'Database backup retention is too short',
    area: 'Storage',
    severity: 'medium',
    universe: (account) => account.rds_instances.length,
    run: (account) =>
      account.rds_instances
        .filter((database) => database.backup_retention < 7)
        .map((database) => ({
          checkId: 'CG-DB-03',
          title: 'Database backup retention is too short',
          area: 'Storage',
          severity: 'medium' as Severity,
          resource: database.id,
          resourceKind: 'database' as const,
          exposure: 1.2,
          evidence: `${database.backup_retention} day${database.backup_retention === 1 ? '' : 's'} of automated backups.`,
          why: 'A destructive change noticed after a week cannot be rolled back from a one-day window.',
          fixLabel: `Set 14-day retention on ${database.id}`,
          fix: (current) => {
            const next = clone(current)
            const target = next.rds_instances.find((item) => item.id === database.id)
            if (target) target.backup_retention = 14
            return next
          },
        })),
  },

  // ------------------------------------------------------------------- keys
  {
    id: 'CG-KMS-01',
    title: 'KMS key rotation is off',
    area: 'Storage',
    severity: 'low',
    universe: (account) => account.kms_keys.length,
    run: (account) =>
      account.kms_keys
        .filter((key) => !key.rotation)
        .map((key) => ({
          checkId: 'CG-KMS-01',
          title: 'KMS key rotation is off',
          area: 'Storage',
          severity: 'low' as Severity,
          resource: key.alias,
          resourceKind: 'kms' as const,
          exposure: 1.1,
          evidence: `${key.alias} (${key.id}) has automatic rotation disabled, owned by ${key.owner}.`,
          why: 'Rotation bounds how long a single compromised key material stays useful.',
          fixLabel: `Turn on rotation for ${key.alias}`,
          fix: (current) => {
            const next = clone(current)
            const target = next.kms_keys.find((item) => item.id === key.id)
            if (target) target.rotation = true
            return next
          },
        })),
  },
  {
    id: 'CG-EBS-01',
    title: 'EBS default encryption is off',
    area: 'Storage',
    severity: 'medium',
    universe: () => 1,
    run: (account) =>
      account.ebs_default_encryption
        ? []
        : [{
            checkId: 'CG-EBS-01',
            title: 'EBS default encryption is off',
            area: 'Storage',
            severity: 'medium',
            resource: account.region,
            resourceKind: 'account',
            exposure: 1.2,
            evidence: `New volumes in ${account.region} are created unencrypted unless each caller remembers to opt in.`,
            why: 'A default is what happens when nobody thinks about it, which is most of the time.',
            fixLabel: 'Turn on EBS default encryption',
            fix: (current) => {
              const next = clone(current)
              next.ebs_default_encryption = true
              return next
            },
          }],
  },
]

export function runChecks(account: Account): Finding[] {
  return CHECKS.flatMap((check) => check.run(account))
}
