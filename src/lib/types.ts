/** Shapes of the fixture account. Field names follow the AWS APIs the audit
 *  would read, so the checks read like they are working against boto3 output. */

export interface BucketPublicAccessBlock {
  BlockPublicAcls: boolean
  IgnorePublicAcls: boolean
  BlockPublicPolicy: boolean
  RestrictPublicBuckets: boolean
}

export interface Bucket {
  name: string
  public_access_block: BucketPublicAccessBlock
  policy_public: boolean
  encryption: string | null
  versioning: 'Enabled' | 'Suspended' | 'Disabled'
  logging: string | null
  objects: number
  size_gb: number
  data_class: 'public' | 'internal' | 'financial' | 'customer-pii' | 'audit'
  owner: string
}

export interface Statement {
  Effect: 'Allow' | 'Deny'
  Action: string | string[]
  NotAction?: string | string[]
  Resource: string | string[]
  Condition?: Record<string, unknown>
}

export interface PolicyDocument {
  Version: string
  Statement: Statement[]
}

export interface InlinePolicy {
  name: string
  document: PolicyDocument
}

export interface IamUser {
  name: string
  mfa: boolean
  console: boolean
  key_age_days: number | null
  policies: string[]
  last_used_days: number
}

export interface IamRole {
  name: string
  assume_policy_service: string
  policies: InlinePolicy[]
}

export interface SecurityGroupRule {
  proto: string
  from: number
  to: number
  cidr: string
  description: string
}

export interface SecurityGroup {
  id: string
  name: string
  ingress: SecurityGroupRule[]
}

export interface Database {
  id: string
  engine: string
  public: boolean
  encrypted: boolean
  backup_retention: number
  multi_az: boolean
  size_gb: number
}

export interface KmsKey {
  id: string
  alias: string
  rotation: boolean
  owner: string
}

export interface Instance {
  id: string
  type: string
  public_ip: boolean
  sg: string
  role: string | null
  env: 'prod' | 'dev'
  imdsv2: boolean
}

export interface Activity {
  days_ago: number
  principal: string
  action: string
  resource: string
  result: 'allowed' | 'denied'
  source_ip: string
}

export interface Account {
  fixture: {
    generated_by: string
    seed: number
    generated_on: string
    note: string
  }
  account_id: string
  region: string
  root: { mfa: boolean; access_keys: number; last_used_days: number; email: string }
  cloudtrail: {
    trails: {
      name: string
      multi_region: boolean
      log_validation: boolean
      s3_bucket: string
      is_logging: boolean
    }[]
    all_regions: boolean
  }
  guardduty: { detectors: { id: string; status: string; region: string }[]; regions_enabled: string[] }
  securityhub: { enabled: boolean }
  ebs_default_encryption: boolean
  s3_buckets: Bucket[]
  iam_users: IamUser[]
  iam_roles: IamRole[]
  security_groups: SecurityGroup[]
  rds_instances: Database[]
  kms_keys: KmsKey[]
  ec2_instances: Instance[]
  activity: Activity[]
}
