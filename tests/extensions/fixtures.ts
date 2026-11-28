/**
 * Shared fixtures for the extension tests.
 *
 * Kept in one place so every test proves the same thing about the same check: a
 * pattern that fires on a wildcard IAM action, with one fixture that has it and
 * one that does not.
 */

export const WILDCARD_DOCUMENT = `version: arniko.check/1
id: acme/no-wildcard-action
name: IAM policy grants a wildcard action
severity: high
confidence: high
description: A statement that allows '*' lets the principal do anything the account can do.
remediation: Name the actions the workload needs.
targets:
  include: ["**/*.tf"]
match:
  all:
    - kind: text
      pattern: 'Action\\s*=\\s*"\\*"'
examples:
  - name: wildcard-policy
    files:
      main.tf: |
        resource "aws_iam_policy" "admin" {
          policy = <<POLICY
          {
            Action = "*"
          }
          POLICY
        }
    expect:
      - file: main.tf
        line: 4
  - name: named-actions
    files:
      main.tf: |
        resource "aws_iam_policy" "read" {
          policy = <<POLICY
          {
            Action = "s3:GetObject"
          }
          POLICY
        }
    expect: []
`;

export const VULNERABLE_TF = `resource "aws_iam_policy" "admin" {
  policy = <<POLICY
  {
    Action = "*"
  }
  POLICY
}
`;

export const CLEAN_TF = `resource "aws_iam_policy" "read" {
  policy = <<POLICY
  {
    Action = "s3:GetObject"
  }
  POLICY
}
`;

/**
 * An infrastructure check in the shipped pack format, which an extension bundle
 * adopts rather than reimplements.
 */
export const PUBLIC_ACL_PACK = `checks:
  - id: ACME_PUBLIC_BUCKET_ACL
    name: S3 bucket grants public read through its ACL
    framework: terraform
    severity: high
    category: GENERAL_SECURITY
    resource_types: [aws_s3_bucket]
    definition:
      cond_type: attribute
      attribute: acl
      operator: not_equals
      value: public-read
examples:
  - check: ACME_PUBLIC_BUCKET_ACL
    name: public-acl
    files:
      main.tf: |
        resource "aws_s3_bucket" "logs" {
          bucket = "logs"
          acl    = "public-read"
        }
    expect:
      - file: main.tf
        line: 1
  - check: ACME_PUBLIC_BUCKET_ACL
    name: private-acl
    files:
      main.tf: |
        resource "aws_s3_bucket" "logs" {
          bucket = "logs"
          acl    = "private"
        }
    expect: []
`;
