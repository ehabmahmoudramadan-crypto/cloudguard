"""Generate the fixture AWS account CloudGuard audits.

This is a synthetic account, not a capture of a real one: names, ARNs and
policies are invented, and every misconfiguration in it was placed on purpose so
the audit has something to find. The generator is committed so the fixture can be
reproduced and diffed; the output is a plain JSON file the page loads.

Shapes follow the AWS APIs loosely (iam:ListUsers/ListPolicies, s3:GetBucket*,
ec2:DescribeSecurityGroups, rds:DescribeDBInstances, cloudtrail:DescribeTrails,
kms:ListKeys, guardduty:ListDetectors) so the audit code reads like it is working
against boto3 output rather than a bespoke schema.

Usage: python research/make_account.py > public/data/account.json
"""

from __future__ import annotations

import json
from datetime import date, timedelta

SEED = 20261219
TODAY = date(2026, 12, 19)


def days_ago(n: int) -> str:
    return (TODAY - timedelta(days=n)).isoformat()


ACCOUNT_ID = "741255890312"
REGION = "eu-west-1"

BUCKETS = [
    {
        "name": "cg-invoices-prod",
        "public_access_block": {"BlockPublicAcls": True, "IgnorePublicAcls": True,
                                "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
        "policy_public": False,
        "encryption": "aws:kms",
        "versioning": "Enabled",
        "logging": "cg-access-logs",
        "objects": 1284093,
        "size_gb": 412.6,
        "data_class": "financial",
        "owner": "billing-platform",
    },
    {
        "name": "cg-static-assets",
        "public_access_block": {"BlockPublicAcls": True, "IgnorePublicAcls": True,
                                "BlockPublicPolicy": False, "RestrictPublicBuckets": False},
        "policy_public": True,
        "encryption": None,
        "versioning": "Suspended",
        "logging": None,
        "objects": 88211,
        "size_gb": 64.2,
        "data_class": "public",
        "owner": "web-team",
    },
    {
        "name": "cg-analytics-dump",
        "public_access_block": {"BlockPublicAcls": False, "IgnorePublicAcls": False,
                                "BlockPublicPolicy": False, "RestrictPublicBuckets": False},
        "policy_public": True,
        "encryption": None,
        "versioning": "Disabled",
        "logging": None,
        "objects": 4410,
        "size_gb": 921.8,
        "data_class": "customer-pii",
        "owner": "data-eng",
    },
    {
        "name": "cg-cloudtrail-logs",
        "public_access_block": {"BlockPublicAcls": True, "IgnorePublicAcls": True,
                                "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
        "policy_public": False,
        "encryption": "AES256",
        "versioning": "Enabled",
        "logging": None,
        "objects": 331002,
        "size_gb": 88.1,
        "data_class": "audit",
        "owner": "security",
    },
    {
        "name": "cg-ml-models",
        "public_access_block": {"BlockPublicAcls": True, "IgnorePublicAcls": True,
                                "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
        "policy_public": False,
        "encryption": "aws:kms",
        "versioning": "Enabled",
        "logging": "cg-access-logs",
        "objects": 210,
        "size_gb": 12.4,
        "data_class": "internal",
        "owner": "ml-platform",
    },
    {
        "name": "cg-backups-eu",
        "public_access_block": {"BlockPublicAcls": True, "IgnorePublicAcls": True,
                                "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
        "policy_public": False,
        "encryption": "AES256",
        "versioning": "Enabled",
        "logging": None,
        "objects": 91240,
        "size_gb": 2048.0,
        "data_class": "financial",
        "owner": "platform",
    },
]

USERS = [
    {"name": "a.rahman", "mfa": True, "console": True, "key_age_days": 42,
     "policies": ["ReadOnlyAccess"], "last_used_days": 1},
    {"name": "svc-deploy", "mfa": False, "console": False, "key_age_days": 412,
     "policies": ["AdministratorAccess"], "last_used_days": 0},
    {"name": "svc-etl", "mfa": False, "console": False, "key_age_days": 96,
     "policies": ["AmazonS3FullAccess"], "last_used_days": 2},
    {"name": "m.hassan", "mfa": True, "console": True, "key_age_days": None,
     "policies": ["PowerUserAccess"], "last_used_days": 3},
    {"name": "intern-2026", "mfa": False, "console": True, "key_age_days": None,
     "policies": ["AmazonS3ReadOnlyAccess", "CloudWatchLogsReadOnlyAccess"], "last_used_days": 61},
    {"name": "svc-legacy-report", "mfa": False, "console": False, "key_age_days": 903,
     "policies": ["AmazonS3FullAccess"], "last_used_days": 244},
]

ROLES = [
    {
        "name": "cg-app-runtime",
        "assume_policy_service": "ec2.amazonaws.com",
        "policies": [{
            "name": "app-runtime-inline",
            "document": {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
                     "Resource": "arn:aws:s3:::cg-invoices-prod/*"},
                    {"Effect": "Allow", "Action": ["kms:Decrypt", "kms:GenerateDataKey"],
                     "Resource": "arn:aws:kms:eu-west-1:741255890312:key/9d1b2c"},
                ],
            },
        }],
    },
    {
        "name": "cg-ci-deployer",
        "assume_policy_service": "ec2.amazonaws.com",
        "policies": [{
            "name": "ci-deployer-inline",
            "document": {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "*", "Resource": "*"},
                ],
            },
        }],
    },
    {
        "name": "cg-lambda-batch",
        "assume_policy_service": "lambda.amazonaws.com",
        "policies": [{
            "name": "batch-inline",
            "document": {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": ["iam:PassRole", "lambda:CreateFunction",
                                                   "lambda:InvokeFunction"], "Resource": "*"},
                    {"Effect": "Allow", "Action": ["s3:*"], "Resource": "*"},
                ],
            },
        }],
    },
]

SECURITY_GROUPS = [
    {"id": "sg-0a1b2c3d", "name": "prod-api", "ingress": [
        {"proto": "tcp", "from": 443, "to": 443, "cidr": "0.0.0.0/0", "description": "public https"},
        {"proto": "tcp", "from": 22, "to": 22, "cidr": "10.40.0.0/16", "description": "bastion"},
    ]},
    {"id": "sg-0e4f5a6b", "name": "legacy-bastion", "ingress": [
        {"proto": "tcp", "from": 22, "to": 22, "cidr": "0.0.0.0/0", "description": "anywhere ssh"},
        {"proto": "tcp", "from": 3389, "to": 3389, "cidr": "0.0.0.0/0", "description": "anywhere rdp"},
    ]},
    {"id": "sg-0c7d8e9f", "name": "data-tier", "ingress": [
        {"proto": "tcp", "from": 5432, "to": 5432, "cidr": "10.40.0.0/16", "description": "app subnets"},
    ]},
    {"id": "sg-0b2c4d6e", "name": "dev-open", "ingress": [
        {"proto": "all", "from": 0, "to": 65535, "cidr": "0.0.0.0/0", "description": "debug rule left open"},
    ]},
]

DATABASES = [
    {"id": "db-prod-orders", "engine": "postgres", "public": False, "encrypted": True,
     "backup_retention": 14, "multi_az": True, "size_gb": 640},
    {"id": "db-analytics", "engine": "postgres", "public": True, "encrypted": False,
     "backup_retention": 1, "multi_az": False, "size_gb": 1800},
    {"id": "db-staging", "engine": "mysql", "public": False, "encrypted": True,
     "backup_retention": 0, "multi_az": False, "size_gb": 120},
]

KMS_KEYS = [
    {"id": "9d1b2c", "alias": "alias/cg-invoices", "rotation": True, "owner": "billing-platform"},
    {"id": "4f7a10", "alias": "alias/cg-analytics", "rotation": False, "owner": "data-eng"},
    {"id": "7c2d55", "alias": "alias/cg-backups", "rotation": True, "owner": "platform"},
]

ACCOUNT = {
    "fixture": {
        "generated_by": "research/make_account.py",
        "seed": SEED,
        "generated_on": TODAY.isoformat(),
        "note": ("Synthetic AWS account. Not a capture of a real account: every resource "
                 "and misconfiguration below was written by the generator."),
    },
    "account_id": ACCOUNT_ID,
    "region": REGION,
    "root": {"mfa": False, "access_keys": 1, "last_used_days": 388, "email": "root@cloudguard.example"},
    "cloudtrail": {
        "trails": [
            {"name": "cg-org-trail", "multi_region": True, "log_validation": False,
             "s3_bucket": "cg-cloudtrail-logs", "is_logging": True},
        ],
        "all_regions": False,
    },
    "guardduty": {"detectors": [{"id": "gd-1", "status": "ENABLED", "region": REGION}],
                  "regions_enabled": [REGION]},
    "securityhub": {"enabled": False},
    "ebs_default_encryption": False,
    "s3_buckets": BUCKETS,
    "iam_users": USERS,
    "iam_roles": ROLES,
    "security_groups": SECURITY_GROUPS,
    "rds_instances": DATABASES,
    "kms_keys": KMS_KEYS,
    "ec2_instances": [
        {"id": "i-0a91", "type": "m6i.large", "public_ip": True, "sg": "sg-0e4f5a6b",
         "role": "cg-ci-deployer", "env": "prod", "imdsv2": False},
        {"id": "i-0b22", "type": "m6i.large", "public_ip": False, "sg": "sg-0a1b2c3d",
         "role": "cg-app-runtime", "env": "prod", "imdsv2": True},
        {"id": "i-0c33", "type": "t3.medium", "public_ip": True, "sg": "sg-0b2c4d6e",
         "role": "cg-lambda-batch", "env": "dev", "imdsv2": True},
        {"id": "i-0d44", "type": "t3.small", "public_ip": False, "sg": "sg-0c7d8e9f",
         "role": None, "env": "dev", "imdsv2": True},
    ],
    "activity": [
        {"days_ago": 1, "principal": "svc-deploy", "action": "s3:PutBucketPolicy",
         "resource": "cg-static-assets", "result": "allowed", "source_ip": "203.0.113.44"},
        {"days_ago": 2, "principal": "svc-legacy-report", "action": "s3:GetObject",
         "resource": "cg-analytics-dump/exports/2026-11.csv", "result": "allowed",
         "source_ip": "198.51.100.7"},
        {"days_ago": 3, "principal": "intern-2026", "action": "iam:CreateAccessKey",
         "resource": "intern-2026", "result": "denied", "source_ip": "198.51.100.61"},
        {"days_ago": 4, "principal": "root", "action": "iam:CreateUser",
         "resource": "svc-legacy-report", "result": "allowed", "source_ip": "192.0.2.19"},
        {"days_ago": 6, "principal": "cg-ci-deployer", "action": "iam:PutRolePolicy",
         "resource": "cg-ci-deployer", "result": "allowed", "source_ip": "203.0.113.90"},
        {"days_ago": 9, "principal": "svc-etl", "action": "s3:PutObjectAcl",
         "resource": "cg-analytics-dump", "result": "allowed", "source_ip": "203.0.113.12"},
    ],
}


if __name__ == "__main__":
    print(json.dumps(ACCOUNT, indent=1))
