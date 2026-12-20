/**
 * Structural validators for the two SBOM formats Arniko emits and reads.
 *
 * These are offline, dependency-free checks of the fields a consumer relies on:
 * identity, version, component references, digests, licences and every edge
 * endpoint. They are not a replacement for the published JSON schemas — the
 * tests run the official CycloneDX 1.6 schema validator beside them — but they
 * are what runs in the process that writes or ingests a document, with no
 * network and no schema fetch.
 */

export interface ValidationIssue {
  /** JSON-style path to the offending value. */
  path: string;
  message: string;
}

const CYCLONEDX_SPEC_VERSION = '1.6';
const SPDX_SPEC_VERSION = 'SPDX-2.3';

const HASH_ALGORITHMS = new Set([
  'MD5',
  'SHA-1',
  'SHA-256',
  'SHA-384',
  'SHA-512',
  'SHA3-256',
  'SHA3-384',
  'SHA3-512',
  'BLAKE2b-256',
  'BLAKE2b-384',
  'BLAKE2b-512',
  'BLAKE3',
]);

const HASH_CONTENT = /^([a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}|[a-fA-F0-9]{96}|[a-fA-F0-9]{128})$/;
const UUID_URN = /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SPDX_ID = /^SPDXRef-[A-Za-z0-9.-]+$/;
const SPDX_CHECKSUM_ALGORITHMS = new Set(['SHA1', 'SHA256', 'SHA384', 'SHA512', 'MD5', 'SHA3-256', 'SHA3-384', 'SHA3-512', 'BLAKE2b-256', 'BLAKE2b-384', 'BLAKE2b-512', 'BLAKE3']);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim() !== '';
}

function checkProperties(value: unknown, path: string, issues: ValidationIssue[]): void {
  if (value === undefined) return;
  if (!Array.isArray(value)) {
    issues.push({ path, message: 'must be an array' });
    return;
  }
  value.forEach((entry, index) => {
    if (!isRecord(entry) || !isNonEmptyString(entry.name) || typeof entry.value !== 'string') {
      issues.push({ path: `${path}[${index}]`, message: 'must be an object with string name and value' });
    }
  });
}

/** CycloneDX 1.6 JSON structural validation. Empty list means valid. */
export function validateCycloneDxDocument(value: unknown): ValidationIssue[] {
  const issues: ValidationIssue[] = [];
  if (!isRecord(value)) return [{ path: '$', message: 'must be a JSON object' }];

  if (value.bomFormat !== 'CycloneDX') issues.push({ path: '$.bomFormat', message: "must be 'CycloneDX'" });
  if (value.specVersion !== CYCLONEDX_SPEC_VERSION) {
    issues.push({ path: '$.specVersion', message: `must be '${CYCLONEDX_SPEC_VERSION}'` });
  }
  if (!isNonEmptyString(value.serialNumber) || !UUID_URN.test(value.serialNumber)) {
    issues.push({ path: '$.serialNumber', message: 'must be a urn:uuid identifier' });
  }
  if (typeof value.version !== 'number' || !Number.isInteger(value.version) || value.version < 1) {
    issues.push({ path: '$.version', message: 'must be a positive integer' });
  }

  let rootRef: string | null = null;
  if (!isRecord(value.metadata)) {
    issues.push({ path: '$.metadata', message: 'must be an object' });
  } else {
    const metadata = value.metadata;
    if (!isNonEmptyString(metadata.timestamp) || Number.isNaN(Date.parse(metadata.timestamp))) {
      issues.push({ path: '$.metadata.timestamp', message: 'must be an ISO-8601 timestamp' });
    }
    if (metadata.tools !== undefined) {
      if (isRecord(metadata.tools)) {
        if (metadata.tools.components !== undefined) {
          if (!Array.isArray(metadata.tools.components)) {
            issues.push({ path: '$.metadata.tools.components', message: 'must be an array' });
          } else {
            metadata.tools.components.forEach((tool, index) => {
              if (
                !isRecord(tool) ||
                !isNonEmptyString(tool.type) ||
                !isNonEmptyString(tool.name) ||
                !isNonEmptyString(tool.version)
              ) {
                issues.push({
                  path: `$.metadata.tools.components[${index}]`,
                  message: 'must carry type, name and version',
                });
              }
            });
          }
        }
      } else if (!Array.isArray(metadata.tools)) {
        issues.push({ path: '$.metadata.tools', message: 'must be an object or array' });
      }
    }

    if (!isRecord(metadata.component)) {
      issues.push({ path: '$.metadata.component', message: 'must be an object' });
    } else {
      const component = metadata.component;
      if (!isNonEmptyString(component.type)) issues.push({ path: '$.metadata.component.type', message: 'is required' });
      if (!isNonEmptyString(component['bom-ref'])) {
        issues.push({ path: '$.metadata.component.bom-ref', message: 'is required' });
      } else {
        rootRef = component['bom-ref'];
      }
      if (!isNonEmptyString(component.name)) issues.push({ path: '$.metadata.component.name', message: 'is required' });
      if (!isNonEmptyString(component.version)) issues.push({ path: '$.metadata.component.version', message: 'is required' });
      if (component.purl !== undefined && (!isNonEmptyString(component.purl) || !component.purl.startsWith('pkg:'))) {
        issues.push({ path: '$.metadata.component.purl', message: 'must be a package URL' });
      }
      checkProperties(component.properties, '$.metadata.component.properties', issues);
    }
    checkProperties(metadata.properties, '$.metadata.properties', issues);
  }

  const componentRefs = new Set<string>();
  if (!Array.isArray(value.components)) {
    issues.push({ path: '$.components', message: 'must be an array' });
  } else {
    value.components.forEach((component, index) => {
      const base = `$.components[${index}]`;
      if (!isRecord(component)) {
        issues.push({ path: base, message: 'must be an object' });
        return;
      }
      if (!isNonEmptyString(component.type)) issues.push({ path: `${base}.type`, message: 'is required' });
      if (!isNonEmptyString(component['bom-ref'])) {
        issues.push({ path: `${base}.bom-ref`, message: 'is required' });
      } else if (componentRefs.has(component['bom-ref'])) {
        issues.push({ path: `${base}.bom-ref`, message: `duplicate reference '${component['bom-ref']}'` });
      } else {
        componentRefs.add(component['bom-ref']);
      }
      if (!isNonEmptyString(component.name)) issues.push({ path: `${base}.name`, message: 'is required' });
      if (!isNonEmptyString(component.version)) issues.push({ path: `${base}.version`, message: 'is required' });
      if (!isNonEmptyString(component.purl) || !component.purl.startsWith('pkg:')) {
        issues.push({ path: `${base}.purl`, message: 'must be a package URL' });
      }
      if (component.scope !== undefined && !['required', 'optional', 'excluded'].includes(String(component.scope))) {
        issues.push({ path: `${base}.scope`, message: "must be 'required', 'optional' or 'excluded'" });
      }
      if (component.hashes !== undefined) {
        if (!Array.isArray(component.hashes)) {
          issues.push({ path: `${base}.hashes`, message: 'must be an array' });
        } else {
          component.hashes.forEach((hash, hashIndex) => {
            const hashPath = `${base}.hashes[${hashIndex}]`;
            if (!isRecord(hash) || !isNonEmptyString(hash.alg) || typeof hash.content !== 'string') {
              issues.push({ path: hashPath, message: 'must carry alg and content' });
              return;
            }
            if (!HASH_ALGORITHMS.has(hash.alg)) {
              issues.push({ path: `${hashPath}.alg`, message: `unknown hash algorithm '${hash.alg}'` });
            }
            if (!HASH_CONTENT.test(hash.content)) {
              issues.push({ path: `${hashPath}.content`, message: 'must be a hex digest of 32, 40, 64, 96 or 128 characters' });
            }
          });
        }
      }
      if (component.licenses !== undefined) {
        if (!Array.isArray(component.licenses)) {
          issues.push({ path: `${base}.licenses`, message: 'must be an array' });
        } else {
          component.licenses.forEach((license, licenseIndex) => {
            const licensePath = `${base}.licenses[${licenseIndex}]`;
            if (!isRecord(license)) {
              issues.push({ path: licensePath, message: 'must be an object' });
              return;
            }
            const named = isRecord(license.license) && (isNonEmptyString(license.license.name) || isNonEmptyString(license.license.id));
            const expression = isNonEmptyString(license.expression);
            if (!named && !expression) {
              issues.push({ path: licensePath, message: 'must carry license.name, license.id or expression' });
            }
          });
        }
      }
      checkProperties(component.properties, `${base}.properties`, issues);
    });
  }

  const knownRefs = new Set<string>(componentRefs);
  if (rootRef) knownRefs.add(rootRef);

  if (!Array.isArray(value.dependencies)) {
    issues.push({ path: '$.dependencies', message: 'must be an array' });
  } else {
    const seenRefs = new Set<string>();
    value.dependencies.forEach((dependency, index) => {
      const base = `$.dependencies[${index}]`;
      if (!isRecord(dependency) || !isNonEmptyString(dependency.ref)) {
        issues.push({ path: base, message: 'must carry a ref' });
        return;
      }
      if (seenRefs.has(dependency.ref)) {
        issues.push({ path: `${base}.ref`, message: `duplicate dependency entry '${dependency.ref}'` });
      }
      seenRefs.add(dependency.ref);
      if (!knownRefs.has(dependency.ref)) {
        issues.push({ path: `${base}.ref`, message: `unknown reference '${dependency.ref}'` });
      }
      if (!Array.isArray(dependency.dependsOn)) {
        issues.push({ path: `${base}.dependsOn`, message: 'must be an array' });
        return;
      }
      dependency.dependsOn.forEach((target, targetIndex) => {
        if (!isNonEmptyString(target) || !knownRefs.has(target)) {
          issues.push({ path: `${base}.dependsOn[${targetIndex}]`, message: `unknown reference '${String(target)}'` });
        }
      });
    });
  }

  return issues;
}

/** SPDX 2.3 JSON structural validation. Empty list means valid. */
export function validateSpdxDocument(value: unknown): ValidationIssue[] {
  const issues: ValidationIssue[] = [];
  if (!isRecord(value)) return [{ path: '$', message: 'must be a JSON object' }];

  if (value.spdxVersion !== SPDX_SPEC_VERSION) {
    issues.push({ path: '$.spdxVersion', message: `must be '${SPDX_SPEC_VERSION}'` });
  }
  if (value.dataLicense !== 'CC0-1.0') issues.push({ path: '$.dataLicense', message: "must be 'CC0-1.0'" });
  if (value.SPDXID !== 'SPDXRef-DOCUMENT') issues.push({ path: '$.SPDXID', message: "must be 'SPDXRef-DOCUMENT'" });
  if (!isNonEmptyString(value.name)) issues.push({ path: '$.name', message: 'is required' });
  if (!isNonEmptyString(value.documentNamespace)) {
    issues.push({ path: '$.documentNamespace', message: 'is required' });
  }

  if (!isRecord(value.creationInfo)) {
    issues.push({ path: '$.creationInfo', message: 'must be an object' });
  } else {
    if (!isNonEmptyString(value.creationInfo.created) || Number.isNaN(Date.parse(value.creationInfo.created))) {
      issues.push({ path: '$.creationInfo.created', message: 'must be an ISO-8601 timestamp' });
    }
    if (
      !Array.isArray(value.creationInfo.creators) ||
      value.creationInfo.creators.length === 0 ||
      !value.creationInfo.creators.every(isNonEmptyString)
    ) {
      issues.push({ path: '$.creationInfo.creators', message: 'must be a non-empty array of strings' });
    }
  }

  const packageIds = new Set<string>();
  if (!Array.isArray(value.packages) || value.packages.length === 0) {
    issues.push({ path: '$.packages', message: 'must be a non-empty array' });
  } else {
    value.packages.forEach((pkg, index) => {
      const base = `$.packages[${index}]`;
      if (!isRecord(pkg)) {
        issues.push({ path: base, message: 'must be an object' });
        return;
      }
      if (!isNonEmptyString(pkg.SPDXID) || !SPDX_ID.test(pkg.SPDXID)) {
        issues.push({ path: `${base}.SPDXID`, message: 'must match SPDXRef-[A-Za-z0-9.-]+' });
      } else if (packageIds.has(pkg.SPDXID)) {
        issues.push({ path: `${base}.SPDXID`, message: `duplicate SPDXID '${pkg.SPDXID}'` });
      } else {
        packageIds.add(pkg.SPDXID);
      }
      if (!isNonEmptyString(pkg.name)) issues.push({ path: `${base}.name`, message: 'is required' });
      if (!isNonEmptyString(pkg.versionInfo)) issues.push({ path: `${base}.versionInfo`, message: 'is required' });
      if (!isNonEmptyString(pkg.downloadLocation)) issues.push({ path: `${base}.downloadLocation`, message: 'is required' });
      if (typeof pkg.filesAnalyzed !== 'boolean') issues.push({ path: `${base}.filesAnalyzed`, message: 'must be a boolean' });
      if (!isNonEmptyString(pkg.licenseConcluded)) issues.push({ path: `${base}.licenseConcluded`, message: 'is required' });
      if (!isNonEmptyString(pkg.licenseDeclared)) issues.push({ path: `${base}.licenseDeclared`, message: 'is required' });
      if (!isNonEmptyString(pkg.copyrightText)) issues.push({ path: `${base}.copyrightText`, message: 'is required' });
      if (!Array.isArray(pkg.externalRefs) || pkg.externalRefs.length === 0) {
        issues.push({ path: `${base}.externalRefs`, message: 'must be a non-empty array' });
      } else {
        pkg.externalRefs.forEach((ref, refIndex) => {
          const refPath = `${base}.externalRefs[${refIndex}]`;
          if (
            !isRecord(ref) ||
            !isNonEmptyString(ref.referenceCategory) ||
            !isNonEmptyString(ref.referenceType) ||
            !isNonEmptyString(ref.referenceLocator)
          ) {
            issues.push({ path: refPath, message: 'must carry referenceCategory, referenceType and referenceLocator' });
          }
        });
      }
      if (pkg.checksums !== undefined) {
        if (!Array.isArray(pkg.checksums)) {
          issues.push({ path: `${base}.checksums`, message: 'must be an array' });
        } else {
          pkg.checksums.forEach((checksum, checksumIndex) => {
            const checksumPath = `${base}.checksums[${checksumIndex}]`;
            if (!isRecord(checksum) || !isNonEmptyString(checksum.algorithm) || typeof checksum.checksumValue !== 'string') {
              issues.push({ path: checksumPath, message: 'must carry algorithm and checksumValue' });
              return;
            }
            if (!SPDX_CHECKSUM_ALGORITHMS.has(checksum.algorithm)) {
              issues.push({ path: `${checksumPath}.algorithm`, message: `unknown checksum algorithm '${checksum.algorithm}'` });
            }
            if (!HASH_CONTENT.test(checksum.checksumValue)) {
              issues.push({ path: `${checksumPath}.checksumValue`, message: 'must be a hex digest of 32, 40, 64, 96 or 128 characters' });
            }
          });
        }
      }
      if (pkg.annotations !== undefined) {
        if (!Array.isArray(pkg.annotations)) {
          issues.push({ path: `${base}.annotations`, message: 'must be an array' });
        } else {
          pkg.annotations.forEach((annotation, annotationIndex) => {
            const annotationPath = `${base}.annotations[${annotationIndex}]`;
            if (
              !isRecord(annotation) ||
              !isNonEmptyString(annotation.annotationDate) ||
              !isNonEmptyString(annotation.annotationType) ||
              !isNonEmptyString(annotation.annotator) ||
              typeof annotation.comment !== 'string'
            ) {
              issues.push({ path: annotationPath, message: 'must carry annotationDate, annotationType, annotator and comment' });
            }
          });
        }
      }
    });
  }

  const documentId = 'SPDXRef-DOCUMENT';
  let describes = false;
  if (!Array.isArray(value.relationships) || value.relationships.length === 0) {
    issues.push({ path: '$.relationships', message: 'must be a non-empty array' });
  } else {
    value.relationships.forEach((relationship, index) => {
      const base = `$.relationships[${index}]`;
      if (!isRecord(relationship)) {
        issues.push({ path: base, message: 'must be an object' });
        return;
      }
      if (!isNonEmptyString(relationship.relationshipType)) {
        issues.push({ path: `${base}.relationshipType`, message: 'is required' });
      }
      if (!isNonEmptyString(relationship.spdxElementId)) {
        issues.push({ path: `${base}.spdxElementId`, message: 'is required' });
      } else if (relationship.spdxElementId !== documentId && !packageIds.has(relationship.spdxElementId)) {
        issues.push({ path: `${base}.spdxElementId`, message: `unknown SPDXID '${relationship.spdxElementId}'` });
      }
      if (!isNonEmptyString(relationship.relatedSpdxElement)) {
        issues.push({ path: `${base}.relatedSpdxElement`, message: 'is required' });
      } else if (!packageIds.has(relationship.relatedSpdxElement)) {
        issues.push({ path: `${base}.relatedSpdxElement`, message: `unknown SPDXID '${relationship.relatedSpdxElement}'` });
      }
      if (
        relationship.spdxElementId === documentId &&
        relationship.relationshipType === 'DESCRIBES' &&
        typeof relationship.relatedSpdxElement === 'string' &&
        packageIds.has(relationship.relatedSpdxElement)
      ) {
        describes = true;
      }
    });
  }
  if (!describes) {
    issues.push({ path: '$.relationships', message: 'must contain a DESCRIBES edge from SPDXRef-DOCUMENT to a package' });
  }

  if (value.annotations !== undefined) {
    if (!Array.isArray(value.annotations)) {
      issues.push({ path: '$.annotations', message: 'must be an array' });
    } else {
      value.annotations.forEach((annotation, index) => {
        const base = `$.annotations[${index}]`;
        if (
          !isRecord(annotation) ||
          !isNonEmptyString(annotation.annotationDate) ||
          !isNonEmptyString(annotation.annotationType) ||
          !isNonEmptyString(annotation.annotator) ||
          typeof annotation.comment !== 'string'
        ) {
          issues.push({ path: base, message: 'must carry annotationDate, annotationType, annotator and comment' });
        }
      });
    }
  }

  return issues;
}

/** Human-readable summary for an error message. */
export function formatIssues(format: string, issues: readonly ValidationIssue[]): string {
  const shown = issues.slice(0, 5).map((issue) => `${issue.path} ${issue.message}`);
  const more = issues.length > 5 ? `; and ${issues.length - 5} more` : '';
  return `invalid ${format} document: ${shown.join('; ')}${more}`;
}
