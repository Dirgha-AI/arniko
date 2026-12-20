# IaC check coverage

This page states what the IaC pack covers and what it does not. The
per-framework totals are asserted in `tests/iac/pack.test.ts`. Both
tables below are generated from the pack by `scripts/iac-coverage.mjs`, and
`tests/iac/coverage-doc.test.ts` fails when this page and the pack disagree.

## Counts per framework

Checkov's figures are the measured file counts from the Checkov source study at
commit `deeca7d`, on the captain drive under `handoffs/peer-study/`. Ours are the
checks in the pack today.

<!-- coverage:counts:start -->
| Framework | Checkov | Arniko | Share |
|---|---|---|---|
| ARM template and Azure export | — | 14 | — |
| CloudFormation | 159 | 54 | 34% |
| Dockerfile | 13 | 16 | 123% |
| Cloud Asset Inventory export | — | 15 | — |
| IAM policy and RBAC document | — | 16 | — |
| Kubernetes | 125 | 84 | 67% |
| Terraform | 1021 | 252 | 25% |
| **Total** | **1318** | **451** | **31%** |
<!-- coverage:counts:end -->

Check-level share is not the same as coverage. Checkov counts every rule it
ships, including `CKV2_*` graph checks and properties this reader does not
evaluate. A row here means a check exists, fires on a violation, and passes on a
compliant twin. Nothing more.

## Why the gap is a data gap

A check is a YAML entry, not code:

```yaml
  - id: ARNIKO_TF_S3_VERSIONING
    checkov: CKV_AWS_21
    name: S3 bucket has versioning enabled
    framework: terraform
    severity: medium
    category: BACKUP_AND_RECOVERY
    resource_types: [aws_s3_bucket]
    definition:
      or:
        - cond_type: attribute
          attribute: versioning.*.enabled
          operator: is_true
        - cond_type: connection
          resource_types: [aws_s3_bucket]
          connected_resource_types: [aws_s3_bucket_versioning]
          operator: exists
```

Everything a new check needs exists. That is the 28 operators, the AND/OR/NOT
tree, connection leaves, the three-valued evaluation and the derived facts for
the correlated cases. It also includes the fixture trees that show a check fires
on a violation and not on a compliant twin. Adding checks is authoring YAML
against Checkov's published check ids, at roughly ten lines each.

## What a check may assume about what it read

A check answers `passed`, `failed`, `unknown` or `skipped`, and each of the four
is a statement about evidence. Three rules keep the fourth from standing in for
the first.

**A wildcard is an identity over an object and an iteration over a list.** A path
like `policy.*.Statement.*.Action` reads one document or many, and a policy
written as `{ … }`, as `jsonencode({ … })`, or as a heredoc of JSON is read as the
same document. A path that tries to descend into a scalar answers `unknown`,
never `passed`. A policy held in a string this reader cannot parse is such a
scalar.

**Absence is stated per check, not assumed.** The default reading of a missing
attribute is the operator's own. That reading is right where the provider's
default for that attribute is the secure one: an S3 bucket with no `acl` is
private. Where the default is the vulnerability, the leaf says
`when_missing: fail`, so silence cannot pass.

Two examples are a Kinesis stream with no `encryption_type` and a GCP firewall
with no `source_ranges`. Both are visible in the check file rather than buried in
the operator's implementation.

**A correlated condition reads a derived fact.** A condition on
`ingress.*.from_port` and one on `ingress.*.cidr_blocks` are answered against
different entries of a repeated block. The parsers therefore compute the ports that are
open to every address, per whole entry, and the check reads `_derived.*`.
Terraform, CloudFormation and the Cloud Asset Inventory reader work this way.

## Declared and deployed are two facts

A template says what a plan will build. An export says what exists. Both are
judged by the same checks, and the file records which one it was.

An ARM property written as `[parameters('httpsOnly')]` is an expression this
reader does not evaluate, so the check reading it answers `unknown` and quotes the
expression. An exported record has no expressions: every value is the one the
provider applied, so the same check decides. A template is therefore worth
scanning for what it states plainly, and an export is worth scanning for
everything.

An export can also carry a resource without its body. `az resource list` returns
names, types and locations, and a Cloud Asset Inventory export taken without
`--content-type=resource` records an asset and not its configuration. Every check
over such a resource answers `unknown` with the reason, because an export of names
is not evidence about configuration. `arniko iac` states how many files it could
not analyse, and a run that judged nothing exits 2.

The accounting around all of it is in `src/iac/scan.ts`. A file that was read is
in `sources`. A file that should have parsed and did not is in `unreadable`.

A file that is infrastructure in a form this reader does not evaluate, such as an
unrendered Helm template, is in `excluded`. A tree with no resource to judge is
`skipped` with that reason. `arniko iac` exits 2 in that case.

## What every check has to prove

Each check has a directory under `tests/fixtures/iac/pack/<framework>/<ID>/` with
three cases, and `tests/iac/fixtures.test.ts` runs the check against each one.

- `vulnerable`: the resource the check was written to catch, which must fail.
- `safe`: the compliant twin of that resource, which must pass.
- `absent` or `absent-safe`: the same resource with the attribute omitted.

The third case is the one that catches the defect this pack is most exposed to.
A negative operator passes when the attribute is missing, so a check can report a
resource clean without ever reading the value it was written to judge.

The file name states which way absence falls. `absent` means the provider's
default is the insecure value and the check must fail. `absent-safe` means the
default is the secure value and it must pass. A directory with neither name fails
the suite, so no check gets to leave the question unasked.

## What is covered

<!-- coverage:checks:start -->
| Check | Checkov | Framework | Severity | Category | Resource types |
|---|---|---|---|---|---|
| `ARNIKO_ARM_ACR_ADMIN_USER` | — | arm | medium | IAM | `microsoft.containerregistry/registries` |
| `ARNIKO_ARM_ACR_PUBLIC_NETWORK` | — | arm | medium | NETWORKING | `microsoft.containerregistry/registries` |
| `ARNIKO_ARM_KEYVAULT_NETWORK_ACL` | — | arm | high | NETWORKING | `microsoft.keyvault/vaults` |
| `ARNIKO_ARM_KEYVAULT_PURGE_PROTECTION` | — | arm | medium | BACKUP_AND_RECOVERY | `microsoft.keyvault/vaults` |
| `ARNIKO_ARM_KEYVAULT_SOFT_DELETE` | — | arm | medium | BACKUP_AND_RECOVERY | `microsoft.keyvault/vaults` |
| `ARNIKO_ARM_NSG_RDP_FROM_INTERNET` | — | arm | critical | NETWORKING | `microsoft.network/networksecuritygroups/securityrules` |
| `ARNIKO_ARM_NSG_SSH_FROM_INTERNET` | — | arm | critical | NETWORKING | `microsoft.network/networksecuritygroups/securityrules` |
| `ARNIKO_ARM_SQL_PUBLIC_NETWORK` | — | arm | high | NETWORKING | `microsoft.sql/servers` |
| `ARNIKO_ARM_STORAGE_HTTPS_ONLY` | — | arm | high | NETWORKING | `microsoft.storage/storageaccounts` |
| `ARNIKO_ARM_STORAGE_MIN_TLS` | — | arm | high | ENCRYPTION | `microsoft.storage/storageaccounts` |
| `ARNIKO_ARM_STORAGE_NETWORK_DEFAULT_DENY` | — | arm | high | NETWORKING | `microsoft.storage/storageaccounts` |
| `ARNIKO_ARM_STORAGE_PUBLIC_BLOB` | — | arm | critical | GENERAL_SECURITY | `microsoft.storage/storageaccounts` |
| `ARNIKO_ARM_STORAGE_SHARED_KEY` | — | arm | medium | IAM | `microsoft.storage/storageaccounts` |
| `ARNIKO_ARM_WEB_HTTPS_ONLY` | — | arm | high | NETWORKING | `microsoft.web/sites` |
| `ARNIKO_CFN_ALB_LISTENER_HTTPS` | CKV_AWS_2 | cloudformation | high | NETWORKING | `AWS::ElasticLoadBalancingV2::Listener` |
| `ARNIKO_CFN_ALB_LISTENER_TLS12` | CKV_AWS_103 | cloudformation | high | NETWORKING | `AWS::ElasticLoadBalancingV2::Listener` |
| `ARNIKO_CFN_ALB_NOT_INTERNET_FACING` | — | cloudformation | medium | NETWORKING | `AWS::ElasticLoadBalancingV2::LoadBalancer` |
| `ARNIKO_CFN_APIGW_ACCESS_LOG` | CKV_AWS_76 | cloudformation | medium | LOGGING | `AWS::ApiGateway::Stage` |
| `ARNIKO_CFN_APIGW_CACHING` | CKV_AWS_120 | cloudformation | medium | GENERAL_SECURITY | `AWS::ApiGateway::Stage` |
| `ARNIKO_CFN_APIGW_XRAY` | CKV_AWS_73 | cloudformation | low | LOGGING | `AWS::ApiGateway::Stage` |
| `ARNIKO_CFN_CLOUDFRONT_ORIGIN_HTTPS` | CKV2_AWS_72 | cloudformation | high | NETWORKING | `AWS::CloudFront::Distribution` |
| `ARNIKO_CFN_CLOUDFRONT_TLS12` | CKV_AWS_174 | cloudformation | high | NETWORKING | `AWS::CloudFront::Distribution` |
| `ARNIKO_CFN_CLOUDFRONT_VIEWER_HTTPS` | CKV_AWS_34 | cloudformation | high | NETWORKING | `AWS::CloudFront::Distribution` |
| `ARNIKO_CFN_CLOUDFRONT_WAF` | CKV_AWS_68 | cloudformation | high | NETWORKING | `AWS::CloudFront::Distribution` |
| `ARNIKO_CFN_CLOUDTRAIL_KMS` | CKV_AWS_35 | cloudformation | high | ENCRYPTION | `AWS::CloudTrail::Trail` |
| `ARNIKO_CFN_CLOUDTRAIL_LOG_VALIDATION` | CKV_AWS_36 | cloudformation | medium | LOGGING | `AWS::CloudTrail::Trail` |
| `ARNIKO_CFN_CLOUDTRAIL_MULTI_REGION` | CKV_AWS_67 | cloudformation | high | LOGGING | `AWS::CloudTrail::Trail` |
| `ARNIKO_CFN_DYNAMODB_KMS` | CKV_AWS_119 | cloudformation | high | ENCRYPTION | `AWS::DynamoDB::Table` |
| `ARNIKO_CFN_DYNAMODB_PITR` | CKV_AWS_28 | cloudformation | medium | BACKUP_AND_RECOVERY | `AWS::DynamoDB::Table` |
| `ARNIKO_CFN_EBS_ENCRYPTED` | CKV_AWS_3 | cloudformation | high | ENCRYPTION | `AWS::EC2::Volume` |
| `ARNIKO_CFN_EC2_INSTANCE_EBS_ENCRYPTED` | — | cloudformation | high | ENCRYPTION | `AWS::EC2::Instance` |
| `ARNIKO_CFN_EC2_INSTANCE_IMDSV2` | — | cloudformation | high | GENERAL_SECURITY | `AWS::EC2::Instance` |
| `ARNIKO_CFN_EC2_INSTANCE_NO_PUBLIC_IP` | CKV_AWS_88 | cloudformation | high | NETWORKING | `AWS::EC2::Instance` |
| `ARNIKO_CFN_ECS_EFS_TRANSIT_ENCRYPTION` | CKV_AWS_97 | cloudformation | high | ENCRYPTION | `AWS::ECS::TaskDefinition` |
| `ARNIKO_CFN_EFS_ENCRYPTED` | CKV_AWS_42 | cloudformation | high | ENCRYPTION | `AWS::EFS::FileSystem` |
| `ARNIKO_CFN_EKS_SECRETS_ENCRYPTION` | CKV_AWS_58 | cloudformation | high | ENCRYPTION | `AWS::EKS::Cluster` |
| `ARNIKO_CFN_ELASTICACHE_AT_REST` | CKV_AWS_29 | cloudformation | high | ENCRYPTION | `AWS::ElastiCache::ReplicationGroup` |
| `ARNIKO_CFN_ELASTICACHE_TRANSIT` | CKV_AWS_30 | cloudformation | high | ENCRYPTION | `AWS::ElastiCache::ReplicationGroup` |
| `ARNIKO_CFN_IAM_POLICY_NOT_ON_USER` | CKV_AWS_40 | cloudformation | medium | IAM | `AWS::IAM::Policy` |
| `ARNIKO_CFN_IAM_ROLE_TRUST_PRINCIPAL` | CKV_AWS_60 | cloudformation | critical | IAM | `AWS::IAM::Role` |
| `ARNIKO_CFN_IAM_WILDCARD_ACTION` | CKV_AWS_63 | cloudformation | critical | IAM | `AWS::IAM::Policy`, `AWS::IAM::RolePolicy`, `AWS::IAM::ManagedPolicy` |
| `ARNIKO_CFN_KMS_ROTATION` | CKV_AWS_7 | cloudformation | medium | ENCRYPTION | `AWS::KMS::Key` |
| `ARNIKO_CFN_LAMBDA_DLQ` | CKV_AWS_116 | cloudformation | medium | BACKUP_AND_RECOVERY | `AWS::Lambda::Function` |
| `ARNIKO_CFN_LAMBDA_ENV_KMS` | CKV_AWS_173 | cloudformation | high | ENCRYPTION | `AWS::Lambda::Function` |
| `ARNIKO_CFN_LAMBDA_VPC` | CKV_AWS_117 | cloudformation | medium | NETWORKING | `AWS::Lambda::Function` |
| `ARNIKO_CFN_LAUNCH_CONFIG_EBS_ENCRYPTED` | CKV_AWS_8 | cloudformation | high | ENCRYPTION | `AWS::AutoScaling::LaunchConfiguration` |
| `ARNIKO_CFN_LAUNCH_TEMPLATE_IMDSV2` | CKV_AWS_79 | cloudformation | high | GENERAL_SECURITY | `AWS::EC2::LaunchTemplate` |
| `ARNIKO_CFN_LOG_GROUP_KMS` | CKV_AWS_158 | cloudformation | medium | ENCRYPTION | `AWS::Logs::LogGroup` |
| `ARNIKO_CFN_LOG_GROUP_RETENTION` | CKV_AWS_66 | cloudformation | medium | LOGGING | `AWS::Logs::LogGroup` |
| `ARNIKO_CFN_NACL_EGRESS_ALL_TRAFFIC` | — | cloudformation | high | NETWORKING | `AWS::EC2::NetworkAclEntry` |
| `ARNIKO_CFN_NACL_INGRESS_ALL_TRAFFIC` | — | cloudformation | critical | NETWORKING | `AWS::EC2::NetworkAclEntry` |
| `ARNIKO_CFN_OPENSEARCH_AUDIT_LOG` | CKV_AWS_317 | cloudformation | high | LOGGING | `AWS::OpenSearchService::Domain` |
| `ARNIKO_CFN_RDS_ENCRYPTED` | CKV_AWS_16 | cloudformation | high | ENCRYPTION | `AWS::RDS::DBInstance`, `AWS::RDS::DBCluster` |
| `ARNIKO_CFN_RDS_PUBLIC` | CKV_AWS_17 | cloudformation | critical | NETWORKING | `AWS::RDS::DBInstance` |
| `ARNIKO_CFN_REDSHIFT_ENCRYPTED` | CKV_AWS_64 | cloudformation | high | ENCRYPTION | `AWS::Redshift::Cluster` |
| `ARNIKO_CFN_REDSHIFT_NOT_PUBLIC` | CKV_AWS_87 | cloudformation | critical | NETWORKING | `AWS::Redshift::Cluster` |
| `ARNIKO_CFN_S3_BLOCK_PUBLIC` | CKV_AWS_53 | cloudformation | high | NETWORKING | `AWS::S3::Bucket` |
| `ARNIKO_CFN_S3_ENCRYPTION` | CKV_AWS_19 | cloudformation | high | ENCRYPTION | `AWS::S3::Bucket` |
| `ARNIKO_CFN_S3_PUBLIC_ACL` | CKV_AWS_20 | cloudformation | critical | NETWORKING | `AWS::S3::Bucket` |
| `ARNIKO_CFN_S3_VERSIONING` | CKV_AWS_21 | cloudformation | medium | BACKUP_AND_RECOVERY | `AWS::S3::Bucket` |
| `ARNIKO_CFN_SECRET_KMS` | CKV_AWS_149 | cloudformation | high | SECRETS | `AWS::SecretsManager::Secret` |
| `ARNIKO_CFN_SG_OPEN_HTTP` | CKV_AWS_260 | cloudformation | medium | NETWORKING | `AWS::EC2::SecurityGroup`, `AWS::EC2::SecurityGroupIngress` |
| `ARNIKO_CFN_SG_OPEN_RDP` | CKV_AWS_25 | cloudformation | high | NETWORKING | `AWS::EC2::SecurityGroup`, `AWS::EC2::SecurityGroupIngress` |
| `ARNIKO_CFN_SG_OPEN_SSH` | CKV_AWS_24 | cloudformation | high | NETWORKING | `AWS::EC2::SecurityGroup`, `AWS::EC2::SecurityGroupIngress` |
| `ARNIKO_CFN_SG_OPEN_TO_WORLD` | — | cloudformation | critical | NETWORKING | `AWS::EC2::SecurityGroup`, `AWS::EC2::SecurityGroupIngress` |
| `ARNIKO_CFN_SNS_ENCRYPTED` | CKV_AWS_26 | cloudformation | high | ENCRYPTION | `AWS::SNS::Topic` |
| `ARNIKO_CFN_SQS_ENCRYPTED` | CKV_AWS_27 | cloudformation | high | ENCRYPTION | `AWS::SQS::Queue` |
| `ARNIKO_CFN_WAF_KNOWN_BAD_INPUTS` | CKV_AWS_192 | cloudformation | high | GENERAL_SECURITY | `AWS::WAFv2::WebACL` |
| `ARNIKO_DOCKER_BASE_IMAGE_TAGGED` | CKV_DOCKER_7 | dockerfile | medium | SUPPLY_CHAIN | `Dockerfile` |
| `ARNIKO_DOCKER_FROM_ALIAS_UNIQUE` | CKV_DOCKER_11 | dockerfile | low | GENERAL_SECURITY | `Dockerfile` |
| `ARNIKO_DOCKER_HEALTHCHECK` | CKV_DOCKER_2 | dockerfile | low | GENERAL_SECURITY | `Dockerfile` |
| `ARNIKO_DOCKER_LAST_USER_NOT_ROOT` | CKV_DOCKER_8 | dockerfile | high | GENERAL_SECURITY | `Dockerfile` |
| `ARNIKO_DOCKER_NO_ADD` | CKV_DOCKER_4 | dockerfile | low | GENERAL_SECURITY | `Dockerfile` |
| `ARNIKO_DOCKER_NO_APT` | CKV_DOCKER_9 | dockerfile | low | SUPPLY_CHAIN | `Dockerfile` |
| `ARNIKO_DOCKER_NO_APT_UPGRADE` | — | dockerfile | low | GENERAL_SECURITY | `Dockerfile` |
| `ARNIKO_DOCKER_NO_CURL_PIPE_SHELL` | — | dockerfile | high | GENERAL_SECURITY | `Dockerfile` |
| `ARNIKO_DOCKER_NO_LONE_UPDATE` | CKV_DOCKER_5 | dockerfile | low | GENERAL_SECURITY | `Dockerfile` |
| `ARNIKO_DOCKER_NO_MAINTAINER` | CKV_DOCKER_6 | dockerfile | low | GENERAL_SECURITY | `Dockerfile` |
| `ARNIKO_DOCKER_NO_SECRET_LITERAL` | — | dockerfile | critical | SECRETS | `Dockerfile` |
| `ARNIKO_DOCKER_NO_SSH_EXPOSED` | CKV_DOCKER_1 | dockerfile | medium | NETWORKING | `Dockerfile` |
| `ARNIKO_DOCKER_NO_SUDO` | — | dockerfile | medium | GENERAL_SECURITY | `Dockerfile` |
| `ARNIKO_DOCKER_NO_WORLD_WRITABLE` | — | dockerfile | medium | GENERAL_SECURITY | `Dockerfile` |
| `ARNIKO_DOCKER_USER_DECLARED` | CKV_DOCKER_3 | dockerfile | high | GENERAL_SECURITY | `Dockerfile` |
| `ARNIKO_DOCKER_WORKDIR_ABSOLUTE` | CKV_DOCKER_10 | dockerfile | low | GENERAL_SECURITY | `Dockerfile` |
| `ARNIKO_GCP_BUCKET_CMEK` | — | gcp-asset | medium | ENCRYPTION | `storage.googleapis.com/bucket` |
| `ARNIKO_GCP_BUCKET_PUBLIC_PREVENTION` | — | gcp-asset | critical | GENERAL_SECURITY | `storage.googleapis.com/bucket` |
| `ARNIKO_GCP_BUCKET_UNIFORM_ACCESS` | — | gcp-asset | high | IAM | `storage.googleapis.com/bucket` |
| `ARNIKO_GCP_BUCKET_VERSIONING` | — | gcp-asset | low | BACKUP_AND_RECOVERY | `storage.googleapis.com/bucket` |
| `ARNIKO_GCP_FIREWALL_ALL_PORTS_WORLD` | — | gcp-asset | critical | NETWORKING | `compute.googleapis.com/firewall` |
| `ARNIKO_GCP_FIREWALL_RDP_WORLD` | — | gcp-asset | critical | NETWORKING | `compute.googleapis.com/firewall` |
| `ARNIKO_GCP_FIREWALL_SSH_WORLD` | — | gcp-asset | critical | NETWORKING | `compute.googleapis.com/firewall` |
| `ARNIKO_GCP_GKE_NETWORK_POLICY` | — | gcp-asset | high | NETWORKING | `container.googleapis.com/cluster` |
| `ARNIKO_GCP_GKE_PRIVATE_NODES` | — | gcp-asset | high | NETWORKING | `container.googleapis.com/cluster` |
| `ARNIKO_GCP_INSTANCE_EXTERNAL_IP` | — | gcp-asset | medium | NETWORKING | `compute.googleapis.com/instance` |
| `ARNIKO_GCP_INSTANCE_SHIELDED_BOOT` | — | gcp-asset | medium | GENERAL_SECURITY | `compute.googleapis.com/instance` |
| `ARNIKO_GCP_KMS_ROTATION` | — | gcp-asset | medium | ENCRYPTION | `cloudkms.googleapis.com/cryptokey` |
| `ARNIKO_GCP_SQL_PUBLIC_IP` | — | gcp-asset | high | NETWORKING | `sqladmin.googleapis.com/instance` |
| `ARNIKO_GCP_SQL_REQUIRE_TLS` | — | gcp-asset | high | ENCRYPTION | `sqladmin.googleapis.com/instance` |
| `ARNIKO_GCP_SQL_WORLD_AUTHORIZED_NETWORK` | — | gcp-asset | critical | NETWORKING | `sqladmin.googleapis.com/instance` |
| `ARNIKO_AZURE_RBAC_DELEGATED_ASSIGNMENT` | — | iam | medium | IAM | `RoleAssignment` |
| `ARNIKO_AZURE_RBAC_OWNER_AT_SUBSCRIPTION` | — | iam | high | IAM | `RoleAssignment` |
| `ARNIKO_AZURE_RBAC_TENANT_ROOT_SCOPE` | — | iam | high | IAM | `RoleDefinition` |
| `ARNIKO_AZURE_RBAC_USER_ACCESS_ADMIN` | — | iam | high | IAM | `RoleAssignment` |
| `ARNIKO_AZURE_RBAC_WILDCARD_WITHOUT_EXCLUSION` | — | iam | critical | IAM | `RoleDefinition` |
| `ARNIKO_GCP_IAM_PRIMITIVE_ROLE` | — | iam | high | IAM | `IamBinding` |
| `ARNIKO_GCP_IAM_PUBLIC_MEMBER` | — | iam | critical | IAM | `IamBinding` |
| `ARNIKO_GCP_IAM_SA_IMPERSONATION` | — | iam | medium | IAM | `IamBinding` |
| `ARNIKO_IAM_ADMIN_ALLOW_ALL` | CKV_AWS_62 | iam | critical | IAM | `PolicyStatement` |
| `ARNIKO_IAM_FULL_ACTION_WILDCARD` | CKV_AWS_49 | iam | critical | IAM | `PolicyStatement` |
| `ARNIKO_IAM_NOT_ACTION` | — | iam | high | IAM | `PolicyStatement` |
| `ARNIKO_IAM_NOT_PRINCIPAL` | — | iam | high | IAM | `PolicyStatement` |
| `ARNIKO_IAM_PUBLIC_PRINCIPAL` | — | iam | critical | IAM | `PolicyStatement` |
| `ARNIKO_IAM_SERVICE_WILDCARD_ALL_RESOURCES` | — | iam | high | IAM | `PolicyStatement` |
| `ARNIKO_IAM_STATEMENT_EFFECT_DECLARED` | — | iam | medium | GENERAL_SECURITY | `PolicyStatement` |
| `ARNIKO_IAM_TRUST_WITHOUT_CONDITION` | — | iam | high | IAM | `PolicyStatement` |
| `ARNIKO_K8S_ADDED_CAPABILITIES` | CKV_K8S_25 | kubernetes | high | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_AUTOMOUNT_TOKEN` | CKV_K8S_38 | kubernetes | medium | IAM | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_BINDING_ANONYMOUS` | — | kubernetes | critical | IAM | `RoleBinding`, `ClusterRoleBinding` |
| `ARNIKO_K8S_BINDING_AUTHENTICATED` | — | kubernetes | high | IAM | `RoleBinding`, `ClusterRoleBinding` |
| `ARNIKO_K8S_BINDING_CLUSTER_ADMIN` | — | kubernetes | critical | IAM | `RoleBinding`, `ClusterRoleBinding` |
| `ARNIKO_K8S_BINDING_CREATION` | CKV_K8S_157 | kubernetes | high | IAM | `Role`, `ClusterRole` |
| `ARNIKO_K8S_BINDING_SYSTEM_MASTERS` | — | kubernetes | critical | IAM | `RoleBinding`, `ClusterRoleBinding` |
| `ARNIKO_K8S_BINDING_WILDCARD_SUBJECT` | — | kubernetes | critical | IAM | `RoleBinding`, `ClusterRoleBinding` |
| `ARNIKO_K8S_CERTIFICATE_SIGNING_APPROVAL` | CKV_K8S_156 | kubernetes | high | IAM | `ClusterRole` |
| `ARNIKO_K8S_CLUSTER_CRITICAL_PRIORITY` | — | kubernetes | medium | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_CLUSTERROLE_AGGREGATION` | — | kubernetes | medium | IAM | `ClusterRole` |
| `ARNIKO_K8S_CONTAINER_PROC_MOUNT_UNMASKED` | — | kubernetes | high | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_CONTAINER_RUN_AS_NON_ROOT_DISABLED` | — | kubernetes | high | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_CONTAINER_RUN_AS_ROOT` | — | kubernetes | high | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_CONTAINER_SECCOMP_UNCONFINED` | — | kubernetes | high | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_CONTAINER_SECURITY_CONTEXT` | CKV_K8S_30 | kubernetes | medium | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_CPU_REQUESTS` | CKV_K8S_10 | kubernetes | low | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_CRONJOB_CONCURRENCY` | — | kubernetes | low | GENERAL_SECURITY | `CronJob` |
| `ARNIKO_K8S_DASHBOARD_DEPLOYED` | CKV_K8S_33 | kubernetes | high | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_DEFAULT_NAMESPACE` | CKV_K8S_21 | kubernetes | medium | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Service`, `ConfigMap`, `Secret`, `ServiceAccount` |
| `ARNIKO_K8S_DEFAULT_SERVICE_ACCOUNT_OBJECT` | CKV_K8S_41 | kubernetes | medium | IAM | `ServiceAccount` |
| `ARNIKO_K8S_DEFAULT_SERVICE_ACCOUNT_SUBJECT` | CKV_K8S_42 | kubernetes | high | IAM | `RoleBinding`, `ClusterRoleBinding` |
| `ARNIKO_K8S_DOCKER_SOCKET` | CKV_K8S_27 | kubernetes | critical | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_DROP_CAPABILITIES` | CKV_K8S_37 | kubernetes | medium | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_ENV_CREDENTIAL_LITERAL` | — | kubernetes | high | SECRETS | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_ESCALATION_VERBS` | CKV_K8S_158 | kubernetes | critical | IAM | `Role`, `ClusterRole` |
| `ARNIKO_K8S_GIT_SYNC` | CKV_K8S_159 | kubernetes | low | SUPPLY_CHAIN | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_HIGH_UID` | CKV_K8S_40 | kubernetes | low | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_HOST_IPC` | CKV_K8S_18 | kubernetes | high | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_HOST_NETWORK` | CKV_K8S_19 | kubernetes | high | NETWORKING | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_HOST_PID` | CKV_K8S_17 | kubernetes | high | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_HOST_PORT` | CKV_K8S_26 | kubernetes | medium | NETWORKING | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_HOSTPATH_VOLUME` | — | kubernetes | high | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_IMAGE_DIGEST` | CKV_K8S_43 | kubernetes | medium | SUPPLY_CHAIN | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_IMAGE_LATEST` | CKV_K8S_14 | kubernetes | medium | SUPPLY_CHAIN | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_IMAGE_PULL_POLICY` | CKV_K8S_15 | kubernetes | low | SUPPLY_CHAIN | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_IMPERSONATION` | CKV2_K8S_3 | kubernetes | critical | IAM | `Role`, `ClusterRole` |
| `ARNIKO_K8S_INGRESS_NO_TLS` | — | kubernetes | medium | ENCRYPTION | `Ingress` |
| `ARNIKO_K8S_INGRESS_TLS_WITHOUT_SECRET` | — | kubernetes | low | ENCRYPTION | `Ingress` |
| `ARNIKO_K8S_INGRESS_WILDCARD_HOST` | — | kubernetes | medium | NETWORKING | `Ingress` |
| `ARNIKO_K8S_INIT_CONTAINER_PRIVILEGED` | — | kubernetes | critical | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_INIT_CONTAINER_READ_ONLY_ROOT` | — | kubernetes | medium | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_INIT_CONTAINER_ROOT` | — | kubernetes | high | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_JOB_RUN_TIME_LIMIT` | — | kubernetes | low | GENERAL_SECURITY | `Job`, `CronJob` |
| `ARNIKO_K8S_JOB_TTL` | — | kubernetes | low | GENERAL_SECURITY | `Job` |
| `ARNIKO_K8S_LIVENESS_PROBE` | CKV_K8S_8 | kubernetes | low | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet` |
| `ARNIKO_K8S_LOADBALANCER_SERVICE` | — | kubernetes | low | NETWORKING | `Service` |
| `ARNIKO_K8S_MEMORY_LIMITS` | CKV_K8S_13 | kubernetes | medium | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_MEMORY_REQUESTS` | CKV_K8S_12 | kubernetes | low | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_NETWORK_POLICY_ALL_NAMESPACES` | — | kubernetes | medium | NETWORKING | `NetworkPolicy` |
| `ARNIKO_K8S_NETWORK_POLICY_ALLOW_ALL_EGRESS` | — | kubernetes | high | NETWORKING | `NetworkPolicy` |
| `ARNIKO_K8S_NETWORK_POLICY_ALLOW_ALL_INGRESS` | — | kubernetes | high | NETWORKING | `NetworkPolicy` |
| `ARNIKO_K8S_NETWORK_POLICY_EGRESS_TYPE` | — | kubernetes | high | NETWORKING | `NetworkPolicy` |
| `ARNIKO_K8S_NETWORK_POLICY_OPEN_IPBLOCK` | — | kubernetes | high | NETWORKING | `NetworkPolicy` |
| `ARNIKO_K8S_POD_DEFAULT_SERVICE_ACCOUNT` | — | kubernetes | medium | IAM | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_POD_EXEC_ACCESS` | CKV2_K8S_2 | kubernetes | critical | IAM | `Role`, `ClusterRole` |
| `ARNIKO_K8S_POD_SECURITY_CONTEXT` | CKV_K8S_29 | kubernetes | medium | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_PRIVILEGE_ESCALATION` | CKV_K8S_20 | kubernetes | high | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_PRIVILEGED_CONTAINER` | CKV_K8S_16 | kubernetes | critical | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob`, `ReplicaSet`, `ReplicationController` |
| `ARNIKO_K8S_READ_ONLY_ROOT` | CKV_K8S_22 | kubernetes | medium | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_READINESS_PROBE` | CKV_K8S_9 | kubernetes | low | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_RESOURCE_LIMITS` | CKV_K8S_11 | kubernetes | medium | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_ROLE_GRANTS_NODES` | — | kubernetes | high | IAM | `Role`, `ClusterRole` |
| `ARNIKO_K8S_RUN_AS_NON_ROOT` | CKV_K8S_23 | kubernetes | high | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_SECCOMP_PROFILE` | CKV_K8S_31 | kubernetes | medium | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_SECRET_ENV_VARS` | CKV_K8S_35 | kubernetes | medium | SECRETS | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_SECRET_STRING_DATA` | — | kubernetes | high | SECRETS | `Secret` |
| `ARNIKO_K8S_SECRET_VOLUME_MODE` | — | kubernetes | medium | SECRETS | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_SECRETS_ACCESS` | CKV2_K8S_5 | kubernetes | high | IAM | `Role`, `ClusterRole` |
| `ARNIKO_K8S_SERVICE_ACCOUNT_AUTOMOUNT` | — | kubernetes | medium | IAM | `ServiceAccount` |
| `ARNIKO_K8S_SERVICE_ACCOUNT_STATIC_TOKEN` | — | kubernetes | high | IAM | `ServiceAccount` |
| `ARNIKO_K8S_SERVICE_EXTERNAL_IPS` | — | kubernetes | high | NETWORKING | `Service` |
| `ARNIKO_K8S_SERVICE_EXTERNAL_NAME` | — | kubernetes | low | NETWORKING | `Service` |
| `ARNIKO_K8S_SERVICE_NODEPORT` | — | kubernetes | medium | NETWORKING | `Service` |
| `ARNIKO_K8S_SERVICE_STATUS_WRITE` | CKV2_K8S_4 | kubernetes | high | IAM | `Role`, `ClusterRole` |
| `ARNIKO_K8S_SHARE_PROCESS_NAMESPACE` | — | kubernetes | medium | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_SYS_ADMIN_CAPABILITY` | CKV_K8S_39 | kubernetes | critical | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_TILLER_ACCESSIBLE` | CKV_K8S_45 | kubernetes | high | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_TILLER_DEPLOYED` | CKV_K8S_34 | kubernetes | high | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_TILLER_SERVICE` | CKV_K8S_44 | kubernetes | high | NETWORKING | `Service` |
| `ARNIKO_K8S_TOLERATION_UNRESTRICTED` | — | kubernetes | medium | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_UNSAFE_SYSCTL` | — | kubernetes | high | GENERAL_SECURITY | `Pod`, `Deployment`, `StatefulSet`, `DaemonSet`, `Job`, `CronJob` |
| `ARNIKO_K8S_WEBHOOK_CONFIGURATION_ACCESS` | CKV_K8S_155 | kubernetes | critical | IAM | `ClusterRole` |
| `ARNIKO_K8S_WILDCARD_ROLE` | CKV_K8S_49 | kubernetes | critical | IAM | `Role`, `ClusterRole` |
| `ARNIKO_TF_APIGW_ACCESS_LOGGING` | CKV_AWS_76 | terraform | medium | LOGGING | `aws_api_gateway_stage`, `aws_apigatewayv2_stage` |
| `ARNIKO_TF_APIGW_DEPLOYMENT_CREATE_FIRST` | CKV_AWS_217 | terraform | low | GENERAL_SECURITY | `aws_api_gateway_deployment` |
| `ARNIKO_TF_APIGW_METHOD_AUTH` | CKV_AWS_59 | terraform | high | IAM | `aws_api_gateway_method` |
| `ARNIKO_TF_APIGW_METHOD_SETTINGS_CACHE` | CKV_AWS_225 | terraform | low | GENERAL_SECURITY | `aws_api_gateway_method_settings` |
| `ARNIKO_TF_APIGW_METHOD_SETTINGS_DATA_TRACE` | CKV_AWS_276 | terraform | high | LOGGING | `aws_api_gateway_method_settings` |
| `ARNIKO_TF_APIGW_V2_ROUTE_AUTH` | CKV_AWS_309 | terraform | high | IAM | `aws_apigatewayv2_route` |
| `ARNIKO_TF_APIGW_XRAY` | CKV_AWS_73 | terraform | low | LOGGING | `aws_api_gateway_stage` |
| `ARNIKO_TF_ASG_ELB_HEALTH_CHECK` | CKV2_AWS_15 | terraform | medium | NETWORKING | `aws_autoscaling_group` |
| `ARNIKO_TF_ASG_LAUNCH_TEMPLATE` | CKV_AWS_315 | terraform | medium | GENERAL_SECURITY | `aws_autoscaling_group` |
| `ARNIKO_TF_ATHENA_DATABASE_ENCRYPTED` | CKV_AWS_77 | terraform | medium | ENCRYPTION | `aws_athena_database` |
| `ARNIKO_TF_ATHENA_WORKGROUP_OVERRIDE` | CKV_AWS_82 | terraform | medium | GENERAL_SECURITY | `aws_athena_workgroup` |
| `ARNIKO_TF_AZURE_ACR_ADMIN_DISABLED` | CKV_AZURE_137 | terraform | medium | IAM | `azurerm_container_registry` |
| `ARNIKO_TF_AZURE_ACR_CONTENT_TRUST` | CKV_AZURE_164 | terraform | medium | SUPPLY_CHAIN | `azurerm_container_registry` |
| `ARNIKO_TF_AZURE_AKS_AUTHORIZED_IP_RANGES` | CKV_AZURE_6 | terraform | high | NETWORKING | `azurerm_kubernetes_cluster` |
| `ARNIKO_TF_AZURE_AKS_NETWORK_POLICY` | CKV_AZURE_7 | terraform | high | NETWORKING | `azurerm_kubernetes_cluster` |
| `ARNIKO_TF_AZURE_AKS_PRIVATE_CLUSTER` | CKV_AZURE_115 | terraform | high | NETWORKING | `azurerm_kubernetes_cluster` |
| `ARNIKO_TF_AZURE_AKS_RBAC` | CKV_AZURE_5 | terraform | high | IAM | `azurerm_kubernetes_cluster` |
| `ARNIKO_TF_AZURE_APP_GATEWAY_WAF` | CKV_AZURE_120 | terraform | critical | NETWORKING | `azurerm_application_gateway` |
| `ARNIKO_TF_AZURE_APP_SERVICE_CLIENT_CERT` | CKV_AZURE_17 | terraform | medium | GENERAL_SECURITY | `azurerm_app_service` |
| `ARNIKO_TF_AZURE_APP_SERVICE_HTTPS_ONLY` | CKV_AZURE_14 | terraform | high | NETWORKING | `azurerm_app_service` |
| `ARNIKO_TF_AZURE_APP_SERVICE_TLS` | CKV_AZURE_15 | terraform | high | ENCRYPTION | `azurerm_app_service` |
| `ARNIKO_TF_AZURE_DIAGNOSTIC_SETTING_DESTINATION` | — | terraform | medium | LOGGING | `azurerm_monitor_diagnostic_setting` |
| `ARNIKO_TF_AZURE_FUNCTION_APP_HTTPS_ONLY` | CKV_AZURE_70 | terraform | high | NETWORKING | `azurerm_function_app` |
| `ARNIKO_TF_AZURE_KEYVAULT_NETWORK_ACL` | CKV_AZURE_109 | terraform | high | NETWORKING | `azurerm_key_vault` |
| `ARNIKO_TF_AZURE_KEYVAULT_PURGE_PROTECTION` | CKV_AZURE_110 | terraform | medium | BACKUP_AND_RECOVERY | `azurerm_key_vault` |
| `ARNIKO_TF_AZURE_KEYVAULT_SOFT_DELETE` | CKV_AZURE_111 | terraform | medium | BACKUP_AND_RECOVERY | `azurerm_key_vault` |
| `ARNIKO_TF_AZURE_LOG_ANALYTICS_PUBLIC_QUERY` | — | terraform | medium | NETWORKING | `azurerm_log_analytics_workspace` |
| `ARNIKO_TF_AZURE_MANAGED_DISK_PUBLIC_NETWORK` | CKV_AZURE_251 | terraform | medium | NETWORKING | `azurerm_managed_disk` |
| `ARNIKO_TF_AZURE_MSSQL_DATABASE_TDE` | CKV2_AZURE_25 | terraform | high | ENCRYPTION | `azurerm_mssql_database` |
| `ARNIKO_TF_AZURE_MSSQL_PUBLIC_NETWORK` | CKV_AZURE_113 | terraform | high | NETWORKING | `azurerm_mssql_server` |
| `ARNIKO_TF_AZURE_MSSQL_TLS` | CKV_AZURE_52 | terraform | high | ENCRYPTION | `azurerm_mssql_server` |
| `ARNIKO_TF_AZURE_MYSQL_SSL` | CKV_AZURE_28 | terraform | high | ENCRYPTION | `azurerm_mysql_server` |
| `ARNIKO_TF_AZURE_NSG_RDP_FROM_INTERNET` | CKV_AZURE_9 | terraform | critical | NETWORKING | `azurerm_network_security_rule` |
| `ARNIKO_TF_AZURE_NSG_SSH_FROM_INTERNET` | CKV_AZURE_10 | terraform | critical | NETWORKING | `azurerm_network_security_rule` |
| `ARNIKO_TF_AZURE_POSTGRES_PUBLIC_NETWORK` | CKV_AZURE_68 | terraform | high | NETWORKING | `azurerm_postgresql_server` |
| `ARNIKO_TF_AZURE_POSTGRES_THREAT_DETECTION` | CKV_AZURE_128 | terraform | medium | GENERAL_SECURITY | `azurerm_postgresql_server` |
| `ARNIKO_TF_AZURE_POSTGRES_TLS` | CKV_AZURE_147 | terraform | high | ENCRYPTION | `azurerm_postgresql_server` |
| `ARNIKO_TF_AZURE_PUBLIC_IP_BASIC_SKU` | — | terraform | low | NETWORKING | `azurerm_public_ip` |
| `ARNIKO_TF_AZURE_REDIS_NON_SSL_PORT` | CKV_AZURE_91 | terraform | high | ENCRYPTION | `azurerm_redis_cache` |
| `ARNIKO_TF_AZURE_REDIS_TLS` | CKV_AZURE_148 | terraform | high | ENCRYPTION | `azurerm_redis_cache` |
| `ARNIKO_TF_AZURE_ROLE_ASSIGNMENT_OWNER_SUBSCRIPTION` | — | terraform | high | IAM | `azurerm_role_assignment` |
| `ARNIKO_TF_AZURE_SQL_THREAT_DETECTION` | CKV2_AZURE_13 | terraform | medium | GENERAL_SECURITY | `azurerm_sql_server` |
| `ARNIKO_TF_AZURE_STORAGE_CONTAINER_PRIVATE` | CKV_AZURE_34 | terraform | high | NETWORKING | `azurerm_storage_container` |
| `ARNIKO_TF_AZURE_STORAGE_HTTPS` | CKV_AZURE_3 | terraform | high | ENCRYPTION | `azurerm_storage_account` |
| `ARNIKO_TF_AZURE_STORAGE_INFRA_ENCRYPTION` | — | terraform | medium | ENCRYPTION | `azurerm_storage_account` |
| `ARNIKO_TF_AZURE_STORAGE_NETWORK_DEFAULT_DENY` | CKV_AZURE_35 | terraform | high | NETWORKING | `azurerm_storage_account` |
| `ARNIKO_TF_AZURE_STORAGE_PUBLIC_ACCESS` | CKV_AZURE_59 | terraform | high | NETWORKING | `azurerm_storage_account` |
| `ARNIKO_TF_AZURE_STORAGE_SHARED_KEY` | CKV2_AZURE_40 | terraform | medium | IAM | `azurerm_storage_account` |
| `ARNIKO_TF_AZURE_STORAGE_TLS` | CKV_AZURE_44 | terraform | high | ENCRYPTION | `azurerm_storage_account` |
| `ARNIKO_TF_AZURE_VM_ENCRYPTION_AT_HOST` | — | terraform | medium | ENCRYPTION | `azurerm_linux_virtual_machine` |
| `ARNIKO_TF_AZURE_VM_PASSWORD_AUTH` | CKV_AZURE_149 | terraform | high | IAM | `azurerm_linux_virtual_machine` |
| `ARNIKO_TF_BACKUP_VAULT_CMK` | CKV_AWS_166 | terraform | high | ENCRYPTION | `aws_backup_vault` |
| `ARNIKO_TF_CLOUDFRONT_ACCESS_LOGGING` | — | terraform | medium | LOGGING | `aws_cloudfront_distribution` |
| `ARNIKO_TF_CLOUDFRONT_RESPONSE_HEADERS` | CKV2_AWS_32 | terraform | low | GENERAL_SECURITY | `aws_cloudfront_distribution` |
| `ARNIKO_TF_CLOUDFRONT_ROOT_OBJECT` | CKV_AWS_305 | terraform | low | GENERAL_SECURITY | `aws_cloudfront_distribution` |
| `ARNIKO_TF_CLOUDFRONT_TLS_VERSION` | CKV_AWS_174 | terraform | high | ENCRYPTION | `aws_cloudfront_distribution` |
| `ARNIKO_TF_CLOUDFRONT_VIEWER_PROTOCOL` | CKV_AWS_34 | terraform | high | NETWORKING | `aws_cloudfront_distribution` |
| `ARNIKO_TF_CLOUDFRONT_WAF` | CKV_AWS_68 | terraform | medium | NETWORKING | `aws_cloudfront_distribution` |
| `ARNIKO_TF_CLOUDTRAIL_KMS` | CKV_AWS_35 | terraform | high | ENCRYPTION | `aws_cloudtrail` |
| `ARNIKO_TF_CLOUDTRAIL_LOG_VALIDATION` | CKV_AWS_36 | terraform | high | LOGGING | `aws_cloudtrail` |
| `ARNIKO_TF_CLOUDTRAIL_MULTI_REGION` | CKV_AWS_67 | terraform | high | LOGGING | `aws_cloudtrail` |
| `ARNIKO_TF_CONFIG_RECORDS_ALL_RESOURCES` | CKV2_AWS_48 | terraform | medium | LOGGING | `aws_config_configuration_recorder` |
| `ARNIKO_TF_DMS_ENDPOINT_CMK` | CKV_AWS_296 | terraform | medium | ENCRYPTION | `aws_dms_endpoint` |
| `ARNIKO_TF_DMS_ENDPOINT_SSL` | CKV2_AWS_49 | terraform | high | ENCRYPTION | `aws_dms_endpoint` |
| `ARNIKO_TF_DMS_PRIVATE` | CKV_AWS_89 | terraform | critical | NETWORKING | `aws_dms_replication_instance` |
| `ARNIKO_TF_DOCDB_CMK` | CKV_AWS_182 | terraform | high | ENCRYPTION | `aws_docdb_cluster` |
| `ARNIKO_TF_DOCDB_ENCRYPTED` | CKV_AWS_74 | terraform | high | ENCRYPTION | `aws_docdb_cluster` |
| `ARNIKO_TF_DYNAMODB_CMK` | CKV_AWS_119 | terraform | high | ENCRYPTION | `aws_dynamodb_table` |
| `ARNIKO_TF_DYNAMODB_ENCRYPTED` | — | terraform | high | ENCRYPTION | `aws_dynamodb_table` |
| `ARNIKO_TF_DYNAMODB_REPLICA_CMK` | CKV_AWS_271 | terraform | high | ENCRYPTION | `aws_dynamodb_table_replica` |
| `ARNIKO_TF_EBS_DEFAULT_ENCRYPTION` | CKV_AWS_106 | terraform | high | ENCRYPTION | `aws_ebs_encryption_by_default` |
| `ARNIKO_TF_EBS_ENCRYPTED` | CKV_AWS_3 | terraform | high | ENCRYPTION | `aws_ebs_volume` |
| `ARNIKO_TF_EBS_VOLUME_CMK` | CKV_AWS_189 | terraform | medium | ENCRYPTION | `aws_ebs_volume` |
| `ARNIKO_TF_EC2_DETAILED_MONITORING` | CKV_AWS_126 | terraform | low | LOGGING | `aws_instance` |
| `ARNIKO_TF_EC2_IAM_INSTANCE_PROFILE` | CKV2_AWS_41 | terraform | medium | IAM | `aws_instance` |
| `ARNIKO_TF_EC2_IMDSV2_REQUIRED` | CKV_AWS_79 | terraform | high | GENERAL_SECURITY | `aws_instance`, `aws_launch_template`, `aws_launch_configuration` |
| `ARNIKO_TF_EC2_NO_PUBLIC_IP` | CKV_AWS_88 | terraform | high | NETWORKING | `aws_instance`, `aws_launch_template` |
| `ARNIKO_TF_EC2_ROOT_VOLUME_ENCRYPTED` | CKV_AWS_8 | terraform | high | ENCRYPTION | `aws_instance`, `aws_launch_configuration` |
| `ARNIKO_TF_EC2_USER_DATA_SECRETS` | CKV_AWS_46 | terraform | high | SECRETS | `aws_instance`, `aws_launch_template`, `aws_launch_configuration` |
| `ARNIKO_TF_ECR_IMMUTABLE_TAGS` | CKV_AWS_51 | terraform | medium | SUPPLY_CHAIN | `aws_ecr_repository` |
| `ARNIKO_TF_ECR_SCAN_ON_PUSH` | CKV_AWS_163 | terraform | medium | GENERAL_SECURITY | `aws_ecr_repository` |
| `ARNIKO_TF_ECS_CONTAINER_INSIGHTS` | CKV_AWS_65 | terraform | low | LOGGING | `aws_ecs_cluster` |
| `ARNIKO_TF_ECS_CONTAINER_NOT_PRIVILEGED` | CKV_AWS_334 | terraform | high | GENERAL_SECURITY | `aws_ecs_task_definition` |
| `ARNIKO_TF_ECS_EXEC_LOGGING` | CKV_AWS_223 | terraform | medium | LOGGING | `aws_ecs_cluster` |
| `ARNIKO_TF_ECS_NO_HOST_PID` | CKV_AWS_335 | terraform | high | GENERAL_SECURITY | `aws_ecs_task_definition` |
| `ARNIKO_TF_ECS_READONLY_ROOT` | CKV_AWS_336 | terraform | medium | GENERAL_SECURITY | `aws_ecs_task_definition` |
| `ARNIKO_TF_ECS_SERVICE_NO_PUBLIC_IP` | CKV_AWS_333 | terraform | high | NETWORKING | `aws_ecs_service` |
| `ARNIKO_TF_EFS_ACCESS_POINT_ROOT` | CKV_AWS_329 | terraform | medium | GENERAL_SECURITY | `aws_efs_access_point` |
| `ARNIKO_TF_EFS_ACCESS_POINT_USER` | CKV_AWS_330 | terraform | medium | GENERAL_SECURITY | `aws_efs_access_point` |
| `ARNIKO_TF_EFS_CMK` | CKV_AWS_184 | terraform | medium | ENCRYPTION | `aws_efs_file_system` |
| `ARNIKO_TF_EFS_ENCRYPTED` | CKV_AWS_42 | terraform | high | ENCRYPTION | `aws_efs_file_system` |
| `ARNIKO_TF_EKS_CONTROL_PLANE_LOGGING` | CKV_AWS_37 | terraform | medium | LOGGING | `aws_eks_cluster` |
| `ARNIKO_TF_EKS_NODE_GROUP_REMOTE_ACCESS` | CKV_AWS_100 | terraform | high | NETWORKING | `aws_eks_node_group` |
| `ARNIKO_TF_EKS_PRIVATE_ENDPOINT` | CKV_AWS_39 | terraform | high | NETWORKING | `aws_eks_cluster` |
| `ARNIKO_TF_EKS_PUBLIC_ACCESS_CIDRS` | CKV_AWS_38 | terraform | high | NETWORKING | `aws_eks_cluster` |
| `ARNIKO_TF_EKS_SECRETS_ENCRYPTION` | CKV_AWS_58 | terraform | high | ENCRYPTION | `aws_eks_cluster` |
| `ARNIKO_TF_ELASTICACHE_AT_REST` | CKV_AWS_29 | terraform | high | ENCRYPTION | `aws_elasticache_replication_group` |
| `ARNIKO_TF_ELASTICACHE_BACKUP` | CKV_AWS_134 | terraform | medium | BACKUP_AND_RECOVERY | `aws_elasticache_cluster` |
| `ARNIKO_TF_ELASTICACHE_CMK` | CKV_AWS_191 | terraform | medium | ENCRYPTION | `aws_elasticache_replication_group` |
| `ARNIKO_TF_ELASTICACHE_FAILOVER` | CKV2_AWS_50 | terraform | medium | BACKUP_AND_RECOVERY | `aws_elasticache_replication_group` |
| `ARNIKO_TF_ELASTICACHE_SUBNET_GROUP` | CKV_AWS_323 | terraform | medium | NETWORKING | `aws_elasticache_cluster` |
| `ARNIKO_TF_ELASTICACHE_TRANSIT` | CKV_AWS_30 | terraform | high | ENCRYPTION | `aws_elasticache_replication_group` |
| `ARNIKO_TF_ELB_ACCESS_LOGGING` | CKV_AWS_92 | terraform | medium | LOGGING | `aws_elb` |
| `ARNIKO_TF_ELB_CROSS_ZONE` | CKV_AWS_138 | terraform | low | NETWORKING | `aws_elb` |
| `ARNIKO_TF_ELB_LISTENER_TLS` | CKV_AWS_376 | terraform | high | ENCRYPTION | `aws_elb` |
| `ARNIKO_TF_FIREHOSE_CMK` | CKV_AWS_241 | terraform | medium | ENCRYPTION | `aws_kinesis_firehose_delivery_stream` |
| `ARNIKO_TF_FIREHOSE_ENCRYPTED` | CKV_AWS_240 | terraform | high | ENCRYPTION | `aws_kinesis_firehose_delivery_stream` |
| `ARNIKO_TF_FSX_CMK` | CKV_AWS_178 | terraform | medium | ENCRYPTION | `aws_fsx_ontap_file_system` |
| `ARNIKO_TF_GCP_BIGQUERY_CMEK` | CKV_GCP_81 | terraform | medium | ENCRYPTION | `google_bigquery_dataset` |
| `ARNIKO_TF_GCP_BIGQUERY_PUBLIC_ACCESS` | CKV_GCP_15 | terraform | critical | IAM | `google_bigquery_dataset` |
| `ARNIKO_TF_GCP_BUCKET_CMEK` | — | terraform | medium | ENCRYPTION | `google_storage_bucket` |
| `ARNIKO_TF_GCP_BUCKET_IAM_ALL_USERS` | CKV_GCP_28 | terraform | critical | IAM | `google_storage_bucket_iam_member` |
| `ARNIKO_TF_GCP_BUCKET_LOGGING` | CKV_GCP_62 | terraform | medium | LOGGING | `google_storage_bucket` |
| `ARNIKO_TF_GCP_BUCKET_PUBLIC` | CKV_GCP_114 | terraform | critical | NETWORKING | `google_storage_bucket` |
| `ARNIKO_TF_GCP_BUCKET_RETENTION` | CKV2_GCP_4 | terraform | medium | BACKUP_AND_RECOVERY | `google_storage_bucket` |
| `ARNIKO_TF_GCP_BUCKET_UBLA` | CKV_GCP_29 | terraform | high | IAM | `google_storage_bucket` |
| `ARNIKO_TF_GCP_BUCKET_VERSIONING` | CKV_GCP_78 | terraform | medium | BACKUP_AND_RECOVERY | `google_storage_bucket` |
| `ARNIKO_TF_GCP_CLUSTER_CLIENT_CERTIFICATE` | CKV_GCP_13 | terraform | medium | IAM | `google_container_cluster` |
| `ARNIKO_TF_GCP_CLUSTER_LEGACY_ABAC` | CKV_GCP_7 | terraform | high | IAM | `google_container_cluster` |
| `ARNIKO_TF_GCP_CLUSTER_MASTER_AUTHORIZED_NETWORKS` | CKV_GCP_20 | terraform | high | NETWORKING | `google_container_cluster` |
| `ARNIKO_TF_GCP_CLUSTER_NETWORK_POLICY` | CKV_GCP_12 | terraform | high | NETWORKING | `google_container_cluster` |
| `ARNIKO_TF_GCP_CLUSTER_PRIVATE_NODES` | CKV_GCP_64 | terraform | high | NETWORKING | `google_container_cluster` |
| `ARNIKO_TF_GCP_CLUSTER_SHIELDED_NODES` | CKV_GCP_71 | terraform | medium | GENERAL_SECURITY | `google_container_cluster` |
| `ARNIKO_TF_GCP_FIREWALL_ALL_PORTS` | CKV2_GCP_12 | terraform | critical | NETWORKING | `google_compute_firewall` |
| `ARNIKO_TF_GCP_FIREWALL_HTTP_OPEN` | CKV_GCP_106 | terraform | high | NETWORKING | `google_compute_firewall` |
| `ARNIKO_TF_GCP_FIREWALL_OPEN` | — | terraform | critical | NETWORKING | `google_compute_firewall` |
| `ARNIKO_TF_GCP_FIREWALL_RDP_OPEN` | CKV_GCP_3 | terraform | critical | NETWORKING | `google_compute_firewall` |
| `ARNIKO_TF_GCP_FIREWALL_SSH_OPEN` | CKV_GCP_2 | terraform | critical | NETWORKING | `google_compute_firewall` |
| `ARNIKO_TF_GCP_INSTANCE_BLOCK_PROJECT_SSH_KEYS` | CKV_GCP_32 | terraform | medium | IAM | `google_compute_instance` |
| `ARNIKO_TF_GCP_INSTANCE_IP_FORWARDING` | CKV_GCP_36 | terraform | medium | NETWORKING | `google_compute_instance` |
| `ARNIKO_TF_GCP_INSTANCE_OS_LOGIN` | CKV_GCP_34 | terraform | medium | IAM | `google_compute_instance` |
| `ARNIKO_TF_GCP_INSTANCE_PUBLIC_IP` | CKV_GCP_40 | terraform | high | NETWORKING | `google_compute_instance` |
| `ARNIKO_TF_GCP_INSTANCE_SERIAL_PORT` | CKV_GCP_35 | terraform | medium | GENERAL_SECURITY | `google_compute_instance` |
| `ARNIKO_TF_GCP_INSTANCE_SERVICE_ACCOUNT_SCOPE` | CKV_GCP_31 | terraform | high | IAM | `google_compute_instance` |
| `ARNIKO_TF_GCP_INSTANCE_SHIELDED_VM` | CKV_GCP_39 | terraform | medium | GENERAL_SECURITY | `google_compute_instance` |
| `ARNIKO_TF_GCP_KMS_ROTATION` | CKV_GCP_43 | terraform | medium | ENCRYPTION | `google_kms_crypto_key` |
| `ARNIKO_TF_GCP_PROJECT_IAM_DEFAULT_SERVICE_ACCOUNT` | CKV_GCP_46 | terraform | medium | IAM | `google_project_iam_binding` |
| `ARNIKO_TF_GCP_PROJECT_IAM_PRIMITIVE_ROLES` | CKV_GCP_117 | terraform | critical | IAM | `google_project_iam_binding` |
| `ARNIKO_TF_GCP_PROJECT_IAM_PUBLIC_MEMBERS` | — | terraform | critical | IAM | `google_project_iam_member` |
| `ARNIKO_TF_GCP_PUBSUB_CMEK` | CKV_GCP_83 | terraform | medium | ENCRYPTION | `google_pubsub_topic` |
| `ARNIKO_TF_GCP_SECRET_CMEK` | — | terraform | medium | ENCRYPTION | `google_secret_manager_secret` |
| `ARNIKO_TF_GCP_SQL_AUTHORIZED_NETWORKS` | CKV_GCP_11 | terraform | critical | NETWORKING | `google_sql_database_instance` |
| `ARNIKO_TF_GCP_SQL_BACKUPS` | CKV_GCP_14 | terraform | high | BACKUP_AND_RECOVERY | `google_sql_database_instance` |
| `ARNIKO_TF_GCP_SQL_POINT_IN_TIME_RECOVERY` | — | terraform | medium | BACKUP_AND_RECOVERY | `google_sql_database_instance` |
| `ARNIKO_TF_GCP_SQL_PUBLIC_IP` | CKV_GCP_60 | terraform | high | NETWORKING | `google_sql_database_instance` |
| `ARNIKO_TF_GCP_SQL_REQUIRE_SSL` | CKV_GCP_6 | terraform | high | ENCRYPTION | `google_sql_database_instance` |
| `ARNIKO_TF_GCP_SUBNET_FLOW_LOGS` | CKV_GCP_26 | terraform | medium | LOGGING | `google_compute_subnetwork` |
| `ARNIKO_TF_GUARDDUTY_ENABLED` | CKV_AWS_238 | terraform | high | GENERAL_SECURITY | `aws_guardduty_detector` |
| `ARNIKO_TF_IAM_ACCESS_KEY_NOT_ROOT` | CKV_AWS_348 | terraform | critical | IAM | `aws_iam_access_key` |
| `ARNIKO_TF_IAM_PASSWORD_LOWERCASE` | CKV_AWS_11 | terraform | medium | IAM | `aws_iam_account_password_policy` |
| `ARNIKO_TF_IAM_PASSWORD_MAX_AGE` | CKV_AWS_9 | terraform | medium | IAM | `aws_iam_account_password_policy` |
| `ARNIKO_TF_IAM_PASSWORD_MIN_LENGTH` | CKV_AWS_10 | terraform | high | IAM | `aws_iam_account_password_policy` |
| `ARNIKO_TF_IAM_PASSWORD_NUMBERS` | CKV_AWS_12 | terraform | medium | IAM | `aws_iam_account_password_policy` |
| `ARNIKO_TF_IAM_PASSWORD_REUSE` | CKV_AWS_13 | terraform | medium | IAM | `aws_iam_account_password_policy` |
| `ARNIKO_TF_IAM_PASSWORD_SYMBOLS` | CKV_AWS_14 | terraform | medium | IAM | `aws_iam_account_password_policy` |
| `ARNIKO_TF_IAM_PASSWORD_UPPERCASE` | CKV_AWS_15 | terraform | medium | IAM | `aws_iam_account_password_policy` |
| `ARNIKO_TF_IAM_POLICY_DOCUMENT_NO_WILDCARD_PRINCIPAL` | CKV_AWS_283 | terraform | critical | IAM | `data.aws_iam_policy_document` |
| `ARNIKO_TF_IAM_WILDCARD_ACTION` | CKV_AWS_63 | terraform | critical | IAM | `aws_iam_policy`, `aws_iam_role_policy`, `aws_iam_group_policy`, `aws_iam_user_policy` |
| `ARNIKO_TF_IAM_WILDCARD_RESOURCE` | CKV_AWS_355 | terraform | high | IAM | `aws_iam_policy`, `aws_iam_role_policy`, `aws_iam_group_policy`, `aws_iam_user_policy` |
| `ARNIKO_TF_KEYSPACES_CMK` | CKV_AWS_265 | terraform | high | ENCRYPTION | `aws_keyspaces_table` |
| `ARNIKO_TF_KINESIS_CMK` | CKV_AWS_185 | terraform | high | ENCRYPTION | `aws_kinesis_stream` |
| `ARNIKO_TF_KINESIS_ENCRYPTED` | CKV_AWS_43 | terraform | high | ENCRYPTION | `aws_kinesis_stream` |
| `ARNIKO_TF_KINESIS_VIDEO_CMK` | CKV_AWS_177 | terraform | medium | ENCRYPTION | `aws_kinesis_video_stream` |
| `ARNIKO_TF_KMS_KEY_ENABLED` | CKV_AWS_227 | terraform | high | ENCRYPTION | `aws_kms_key` |
| `ARNIKO_TF_KMS_ROTATION` | CKV_AWS_7 | terraform | medium | ENCRYPTION | `aws_kms_key` |
| `ARNIKO_TF_LAMBDA_CODE_SIGNING` | CKV_AWS_272 | terraform | medium | SUPPLY_CHAIN | `aws_lambda_function` |
| `ARNIKO_TF_LAMBDA_CONCURRENCY_LIMIT` | CKV_AWS_115 | terraform | low | GENERAL_SECURITY | `aws_lambda_function` |
| `ARNIKO_TF_LAMBDA_DLQ` | CKV_AWS_116 | terraform | medium | BACKUP_AND_RECOVERY | `aws_lambda_function` |
| `ARNIKO_TF_LAMBDA_ENV_KMS` | CKV_AWS_173 | terraform | medium | ENCRYPTION | `aws_lambda_function` |
| `ARNIKO_TF_LAMBDA_IN_VPC` | CKV_AWS_117 | terraform | medium | NETWORKING | `aws_lambda_function` |
| `ARNIKO_TF_LAMBDA_PERMISSION_NOT_PUBLIC` | CKV_AWS_301 | terraform | critical | IAM | `aws_lambda_permission` |
| `ARNIKO_TF_LAMBDA_PERMISSION_SOURCE` | CKV_AWS_364 | terraform | high | IAM | `aws_lambda_permission` |
| `ARNIKO_TF_LAMBDA_RUNTIME_SUPPORTED` | CKV_AWS_363 | terraform | high | SUPPLY_CHAIN | `aws_lambda_function` |
| `ARNIKO_TF_LAMBDA_XRAY` | CKV_AWS_50 | terraform | low | LOGGING | `aws_lambda_function` |
| `ARNIKO_TF_LAUNCH_CONFIG_NO_PUBLIC_IP` | CKV_AWS_389 | terraform | high | NETWORKING | `aws_launch_configuration` |
| `ARNIKO_TF_LAUNCH_METADATA_HOP_LIMIT` | CKV_AWS_341 | terraform | medium | GENERAL_SECURITY | `aws_launch_template`, `aws_launch_configuration` |
| `ARNIKO_TF_LB_ACCESS_LOGGING` | CKV_AWS_91 | terraform | medium | LOGGING | `aws_lb`, `aws_alb` |
| `ARNIKO_TF_LB_DELETION_PROTECTION` | CKV_AWS_150 | terraform | low | GENERAL_SECURITY | `aws_lb`, `aws_alb` |
| `ARNIKO_TF_LB_DROP_INVALID_HEADERS` | CKV_AWS_131 | terraform | medium | NETWORKING | `aws_lb`, `aws_alb` |
| `ARNIKO_TF_LB_HTTP_REDIRECT` | CKV2_AWS_20 | terraform | high | NETWORKING | `aws_lb_listener`, `aws_alb_listener` |
| `ARNIKO_TF_LB_LISTENER_HTTPS` | CKV_AWS_2 | terraform | high | NETWORKING | `aws_lb_listener`, `aws_alb_listener` |
| `ARNIKO_TF_LB_LISTENER_TLS12` | CKV_AWS_103 | terraform | high | ENCRYPTION | `aws_lb_listener`, `aws_alb_listener` |
| `ARNIKO_TF_LOG_GROUP_KMS` | CKV_AWS_158 | terraform | high | ENCRYPTION | `aws_cloudwatch_log_group` |
| `ARNIKO_TF_LOG_GROUP_RETENTION` | CKV_AWS_338 | terraform | medium | LOGGING | `aws_cloudwatch_log_group` |
| `ARNIKO_TF_MEMORYDB_CMK` | CKV_AWS_201 | terraform | high | ENCRYPTION | `aws_memorydb_cluster` |
| `ARNIKO_TF_MQ_AUDIT_LOGGING` | CKV_AWS_197 | terraform | medium | LOGGING | `aws_mq_broker` |
| `ARNIKO_TF_MQ_GENERAL_LOGGING` | CKV_AWS_48 | terraform | medium | LOGGING | `aws_mq_broker` |
| `ARNIKO_TF_MQ_PRIVATE` | CKV_AWS_69 | terraform | critical | NETWORKING | `aws_mq_broker` |
| `ARNIKO_TF_MSK_ENCRYPTED` | CKV_AWS_81 | terraform | high | ENCRYPTION | `aws_msk_cluster` |
| `ARNIKO_TF_MSK_LOGGING` | CKV_AWS_80 | terraform | medium | LOGGING | `aws_msk_cluster` |
| `ARNIKO_TF_MSK_PRIVATE_BROKERS` | CKV_AWS_291 | terraform | high | NETWORKING | `aws_msk_cluster` |
| `ARNIKO_TF_NEPTUNE_DELETION_PROTECTION` | CKV2_AWS_58 | terraform | medium | BACKUP_AND_RECOVERY | `aws_neptune_cluster` |
| `ARNIKO_TF_NEPTUNE_ENCRYPTED` | CKV_AWS_44 | terraform | high | ENCRYPTION | `aws_neptune_cluster` |
| `ARNIKO_TF_NEPTUNE_IAM_AUTH` | CKV_AWS_359 | terraform | medium | IAM | `aws_neptune_cluster` |
| `ARNIKO_TF_NEPTUNE_LOGGING` | CKV_AWS_101 | terraform | medium | LOGGING | `aws_neptune_cluster` |
| `ARNIKO_TF_OPENSEARCH_AT_REST` | CKV_AWS_5 | terraform | high | ENCRYPTION | `aws_elasticsearch_domain`, `aws_opensearch_domain` |
| `ARNIKO_TF_OPENSEARCH_FINE_GRAINED_ACCESS` | CKV2_AWS_52 | terraform | medium | IAM | `aws_elasticsearch_domain`, `aws_opensearch_domain` |
| `ARNIKO_TF_OPENSEARCH_HTTPS` | CKV_AWS_83 | terraform | high | ENCRYPTION | `aws_elasticsearch_domain`, `aws_opensearch_domain` |
| `ARNIKO_TF_OPENSEARCH_LOGGING` | CKV_AWS_84 | terraform | medium | LOGGING | `aws_elasticsearch_domain`, `aws_opensearch_domain` |
| `ARNIKO_TF_OPENSEARCH_NODE_TO_NODE` | CKV_AWS_6 | terraform | high | ENCRYPTION | `aws_elasticsearch_domain`, `aws_opensearch_domain` |
| `ARNIKO_TF_OPENSEARCH_TLS_POLICY` | CKV_AWS_228 | terraform | medium | ENCRYPTION | `aws_elasticsearch_domain`, `aws_opensearch_domain` |
| `ARNIKO_TF_OPENSEARCH_VPC` | CKV_AWS_137 | terraform | high | NETWORKING | `aws_elasticsearch_domain`, `aws_opensearch_domain` |
| `ARNIKO_TF_QLDB_DELETION_PROTECTION` | CKV_AWS_172 | terraform | medium | BACKUP_AND_RECOVERY | `aws_qldb_ledger` |
| `ARNIKO_TF_RDS_AUTO_MINOR_UPGRADE` | CKV_AWS_226 | terraform | low | GENERAL_SECURITY | `aws_db_instance` |
| `ARNIKO_TF_RDS_BACKUP_RETENTION` | — | terraform | medium | BACKUP_AND_RECOVERY | `aws_db_instance` |
| `ARNIKO_TF_RDS_CLUSTER_CMK` | CKV_AWS_327 | terraform | high | ENCRYPTION | `aws_rds_cluster` |
| `ARNIKO_TF_RDS_CLUSTER_DELETION_PROTECTION` | CKV_AWS_139 | terraform | medium | BACKUP_AND_RECOVERY | `aws_rds_cluster` |
| `ARNIKO_TF_RDS_CLUSTER_IAM_AUTH` | CKV_AWS_162 | terraform | medium | IAM | `aws_rds_cluster` |
| `ARNIKO_TF_RDS_DELETION_PROTECTION` | CKV_AWS_293 | terraform | medium | BACKUP_AND_RECOVERY | `aws_db_instance` |
| `ARNIKO_TF_RDS_ENCRYPTED` | CKV_AWS_16 | terraform | high | ENCRYPTION | `aws_db_instance`, `aws_rds_cluster` |
| `ARNIKO_TF_RDS_ENHANCED_MONITORING` | CKV_AWS_118 | terraform | medium | LOGGING | `aws_db_instance` |
| `ARNIKO_TF_RDS_IAM_AUTH` | CKV_AWS_161 | terraform | medium | IAM | `aws_db_instance` |
| `ARNIKO_TF_RDS_LOGS_EXPORTED` | CKV_AWS_129 | terraform | medium | LOGGING | `aws_db_instance` |
| `ARNIKO_TF_RDS_MULTI_AZ` | CKV_AWS_157 | terraform | medium | BACKUP_AND_RECOVERY | `aws_db_instance` |
| `ARNIKO_TF_RDS_PERFORMANCE_INSIGHTS` | CKV_AWS_353 | terraform | low | LOGGING | `aws_db_instance` |
| `ARNIKO_TF_RDS_PUBLIC` | CKV_AWS_17 | terraform | critical | NETWORKING | `aws_db_instance`, `aws_rds_cluster_instance` |
| `ARNIKO_TF_REDSHIFT_CMK` | CKV_AWS_142 | terraform | medium | ENCRYPTION | `aws_redshift_cluster` |
| `ARNIKO_TF_REDSHIFT_ENCRYPTED` | CKV_AWS_64 | terraform | high | ENCRYPTION | `aws_redshift_cluster` |
| `ARNIKO_TF_REDSHIFT_PRIVATE` | CKV_AWS_87 | terraform | critical | NETWORKING | `aws_redshift_cluster` |
| `ARNIKO_TF_REDSHIFT_SNAPSHOTS` | CKV_AWS_343 | terraform | medium | BACKUP_AND_RECOVERY | `aws_redshift_cluster` |
| `ARNIKO_TF_REDSHIFT_VPC` | CKV_AWS_154 | terraform | high | NETWORKING | `aws_redshift_cluster` |
| `ARNIKO_TF_S3_ACL_PUBLIC_WRITE` | CKV_AWS_57 | terraform | critical | NETWORKING | `aws_s3_bucket_acl` |
| `ARNIKO_TF_S3_BLOCK_PUBLIC_ACLS` | CKV_AWS_53 | terraform | high | NETWORKING | `aws_s3_bucket_public_access_block` |
| `ARNIKO_TF_S3_ENCRYPTION` | CKV_AWS_19 | terraform | high | ENCRYPTION | `aws_s3_bucket` |
| `ARNIKO_TF_S3_HAS_PUBLIC_ACCESS_BLOCK` | — | terraform | high | NETWORKING | `aws_s3_bucket` |
| `ARNIKO_TF_S3_LIFECYCLE_ABORT_INCOMPLETE` | CKV_AWS_300 | terraform | low | BACKUP_AND_RECOVERY | `aws_s3_bucket_lifecycle_configuration` |
| `ARNIKO_TF_S3_LOGGING` | CKV_AWS_18 | terraform | medium | LOGGING | `aws_s3_bucket` |
| `ARNIKO_TF_S3_OWNERSHIP_ACLS_DISABLED` | CKV2_AWS_65 | terraform | medium | GENERAL_SECURITY | `aws_s3_bucket_ownership_controls` |
| `ARNIKO_TF_S3_PAB_BLOCK_PUBLIC_POLICY` | CKV_AWS_54 | terraform | high | GENERAL_SECURITY | `aws_s3_bucket_public_access_block` |
| `ARNIKO_TF_S3_PAB_IGNORE_PUBLIC_ACLS` | CKV_AWS_55 | terraform | high | GENERAL_SECURITY | `aws_s3_bucket_public_access_block` |
| `ARNIKO_TF_S3_PAB_RESTRICT_PUBLIC_BUCKETS` | CKV_AWS_56 | terraform | high | GENERAL_SECURITY | `aws_s3_bucket_public_access_block` |
| `ARNIKO_TF_S3_PUBLIC_ACL` | CKV_AWS_20 | terraform | critical | NETWORKING | `aws_s3_bucket` |
| `ARNIKO_TF_S3_VERSIONING` | CKV_AWS_21 | terraform | medium | BACKUP_AND_RECOVERY | `aws_s3_bucket` |
| `ARNIKO_TF_S3_VERSIONING_STATUS` | — | terraform | medium | BACKUP_AND_RECOVERY | `aws_s3_bucket_versioning` |
| `ARNIKO_TF_SAGEMAKER_DIRECT_INTERNET` | CKV_AWS_122 | terraform | high | NETWORKING | `aws_sagemaker_notebook_instance` |
| `ARNIKO_TF_SECRET_CMK` | CKV_AWS_149 | terraform | high | SECRETS | `aws_secretsmanager_secret` |
| `ARNIKO_TF_SG_OPEN_RDP` | CKV_AWS_25 | terraform | high | NETWORKING | `aws_security_group`, `aws_security_group_rule` |
| `ARNIKO_TF_SG_OPEN_SSH` | CKV_AWS_24 | terraform | high | NETWORKING | `aws_security_group`, `aws_security_group_rule` |
| `ARNIKO_TF_SG_OPEN_TO_WORLD` | — | terraform | critical | NETWORKING | `aws_security_group`, `aws_security_group_rule` |
| `ARNIKO_TF_SNS_ENCRYPTED` | CKV_AWS_26 | terraform | high | ENCRYPTION | `aws_sns_topic` |
| `ARNIKO_TF_SNS_POLICY_PUBLIC` | CKV_AWS_169 | terraform | critical | IAM | `aws_sns_topic_policy` |
| `ARNIKO_TF_SQS_CMK` | CKV2_AWS_73 | terraform | medium | ENCRYPTION | `aws_sqs_queue` |
| `ARNIKO_TF_SQS_ENCRYPTED` | CKV_AWS_27 | terraform | high | ENCRYPTION | `aws_sqs_queue` |
| `ARNIKO_TF_SQS_POLICY_ALL_ACTIONS` | CKV_AWS_72 | terraform | high | IAM | `aws_sqs_queue_policy` |
| `ARNIKO_TF_SQS_POLICY_PUBLIC` | CKV_AWS_168 | terraform | critical | IAM | `aws_sqs_queue_policy` |
| `ARNIKO_TF_SSM_CMK` | CKV_AWS_337 | terraform | medium | ENCRYPTION | `aws_ssm_parameter` |
| `ARNIKO_TF_SSM_SECURE_STRING` | CKV2_AWS_34 | terraform | high | SECRETS | `aws_ssm_parameter` |
| `ARNIKO_TF_SUBNET_NO_PUBLIC_IP` | CKV_AWS_130 | terraform | high | NETWORKING | `aws_subnet` |
| `ARNIKO_TF_TARGET_GROUP_HEALTH_CHECK` | CKV_AWS_261 | terraform | low | GENERAL_SECURITY | `aws_lb_target_group`, `aws_alb_target_group` |
| `ARNIKO_TF_TARGET_GROUP_HTTPS` | CKV_AWS_378 | terraform | high | ENCRYPTION | `aws_lb_target_group`, `aws_alb_target_group` |
| `ARNIKO_TF_TIMESTREAM_CMK` | CKV_AWS_160 | terraform | high | ENCRYPTION | `aws_timestreamwrite_database` |
| `ARNIKO_TF_WAF_WEB_ACL_HAS_RULES` | CKV_AWS_175 | terraform | medium | NETWORKING | `aws_wafv2_web_acl`, `aws_waf_web_acl` |
<!-- coverage:checks:end -->

## What is not covered

- **Terraform, AWS**: ECS task definitions, API Gateway beyond a stage, ELB
  listeners without Terraform, and the service-specific checks Checkov writes for
  hundreds of resource types this pack does not name. The 1,021 Terraform checks
  in Checkov include many that overlap; we do not claim their count.
- **Terraform, Azure and GCP**: a first set per provider. Checkov has several
  hundred between them.
- **Terraform, graph checks (`CKV2_*`)**: the connection leaf supports them, but
  only a few `CKV2` checks are authored.
- **Terraform plan files**: this reader parses HCL, not `terraform plan` JSON.
  Checkov's plan path is 570 lines of merging three plan sections.
- **Kubernetes**: the kubelet and API-server command-line checks (`CKV_K8S_68`
  onward) describe control-plane process flags that a manifest does not carry.
  Helm templates that have not been rendered are named in `excluded`, not judged.
- **CloudFormation**: nested stacks, `Fn::If` branches, and the SAM transform.
- **ARM templates**: a `copy` loop declares one resource here whatever its count,
  because the check judges the configuration and every instance of the loop carries
  the same one. A nested deployment (`Microsoft.Resources/deployments`) is judged
  as the deployment resource and not through to the template it names. A rule whose
  `properties` is a parameter is reported `unknown` with the expression quoted. A
  parameterised NSG template therefore answers no question about its rules until it
  is exported with the values applied.
- **Azure exports**: an export that carries no `properties` answers `unknown` on
  every check, which is the honest answer and not a coverage claim.
- **Cloud Asset Inventory exports**: only the asset types the pack names are
  judged. The `data` field is the provider's own resource JSON, so a field the
  API omits is treated as absent rather than as the default it implies.
- **Other frameworks**: Bicep, Ansible, Helm, Kustomize, Serverless, OpenAPI, and
  the CI-pipeline frameworks Checkov also covers.
- **A module boundary**: a connection leaf between a resource and one a child
  module declares inside that module answers `failed`, because the edge is not in
  the graph. The honest state there is `unknown`, and it stays `failed` until a
  module boundary becomes something the graph can express. A bucket versioned
  through a child module reports `ARNIKO_TF_S3_VERSIONING` failed today.
- **Go rule fixtures**: four of the six Go rule classes have no behavioural
  fixture. `tests/scanners/first-party-rules.test.ts` derives its languages from
  disk, so only the declarative assertion reaches them.

## What a scan cannot answer without a credential

Arniko judges an exported configuration. Terraform state, CloudFormation
templates, ARM templates, exported Azure resources, Cloud Asset Inventory
exports, Kubernetes manifests, IAM policy documents and Dockerfiles are all files.
A scan needs no credential to read them. Some cloud checks ask a question that
only the provider's control plane can answer:

- Whether the root user enrolled an MFA device.
- Whether GuardDuty or Security Hub is enabled.
- What the account-level S3 block public access setting is.
- What a bucket's effective public access is, after every policy and block is
  combined.
- Whether Microsoft Defender for Cloud is on for a subscription, and whether a
  subscription's activity log reaches anywhere.
- Whether a GCP project has OS Login enforced, and whether its audit logs are
  turned on.

Those live in `rules/probes/cloud.yml`. A probe is resolved only when the scanned
tree holds a resource of the same provider and service. It is reported as
`needs_credentials`, with the exact call that would answer it, and it is counted
apart from every verdict.

The `probesConsidered` field states how many probes were asked about. On the 26
probes the catalogue holds today, across the three providers, `0 of 26` reads
differently from `26 of 26`.

A probe is never a pass. A scan that reported one as `passed` would be answering
a question it never asked, which is the defect class the rules above exist to
prevent.

A probe does not change the exit code. `arniko iac` exits 1 when a check failed
and 2 when nothing could be analysed, and an unanswered probe is neither. The
console and the JSON both carry it, so a person reading the scan is told, and a
CI gate reading only the exit status is not. `unknown` has always behaved this
way, and the two are the same kind of statement: this scan did not answer.

## Provenance

A check names the Checkov check it reimplements in `checkov:` only when its
condition really is that check. The ids were read from Checkov's published policy
index (`checkov.io/5.Policy Index`) on 24 November 2026, not from memory. The
list is on the captain drive under `handoffs/SAL-160/`; it is not in this repo. A check with no single
Checkov counterpart leaves the field out rather than pointing at a check it does
not implement.

The conditions are written against the attribute shape `src/iac/parse.ts`
produces, which is Checkov's own shape — an attribute map where a repeated block
is a list. Two conditions cannot be correlated across a repeated block otherwise.
No Checkov source file was copied. The source study on the captain drive records
what was read from it.
