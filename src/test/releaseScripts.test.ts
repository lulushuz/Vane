import { afterEach, describe, expect, it } from 'vitest';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const REPO_ROOT = path.resolve(__dirname, '../..');

const recordGate = require(path.join(REPO_ROOT, 'scripts/release/record-gate-evidence.cjs'));
const releaseMeta = require(path.join(REPO_ROOT, 'scripts/release/create-release-metadata.cjs'));
const verifyResources = require(path.join(REPO_ROOT, 'scripts/release/verify-packaged-resources.cjs'));
const checksums = require(path.join(REPO_ROOT, 'scripts/release/generate-checksums.cjs'));
const sbom = require(path.join(REPO_ROOT, 'scripts/release/generate-sbom.cjs'));

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
  delete process.env.COMPLETED_GATES;
});

describe('M0.4 — Supply-Chain & Release Evidence Scripts', () => {
  it('record-gate-evidence rejects path traversal and invalid gate names', () => {
    expect(() => recordGate.validateGateName('../evil')).toThrow(/Invalid --gate/);
    expect(() => recordGate.validateGateName('a/b')).toThrow(/Invalid --gate/);
    expect(() => recordGate.validateGateName('UPPER')).toThrow(/Invalid --gate/);
    expect(() => recordGate.validateGateName('bad name')).toThrow(/Invalid --gate/);
    expect(recordGate.validateGateName('rust-all-targets')).toBe('rust-all-targets');
  });

  it('record-gate-evidence executes inline JS with spaces, parens, and bangs using shell: false', () => {
    const tmp = makeTempDir('vane-gate-');
    const targetFile = path.join(tmp, 'marker.txt');
    fs.writeFileSync(targetFile, 'ok');
    const outputFile = path.join(tmp, 'gate.json');

    const { evidence, exitCode } = recordGate.runGate({
      gate: 'inline-node-check',
      cwd: REPO_ROOT,
      artifact: targetFile,
      output: outputFile,
      cmd: [
        process.execPath,
        '-e',
        'if (!require("fs").existsSync(process.argv[1])) process.exit(1)',
        targetFile,
      ],
    });

    expect(exitCode).toBe(0);
    expect(evidence.status).toBe('passed');
    expect(evidence.schemaVersion).toBe(1);
    expect(evidence.gate).toBe('inline-node-check');
    expect(evidence.artifactSha256).toMatch(/^[a-f0-9]{64}$/);
    expect(fs.existsSync(outputFile)).toBe(true);
  });

  it('record-gate-evidence refuses .cmd/.bat shell wrappers on win32', () => {
    expect(() => recordGate.resolveCommand(['npm.cmd', 'test'], 'win32', {})).toThrow(
      /Refusing to invoke shell wrapper/,
    );
  });

  it('create-release-metadata ignores COMPLETED_GATES and enforces schema, commit, and exitCode', () => {
    const tmp = makeTempDir('vane-meta-');
    const commit = 'abc123def456';
    process.env.COMPLETED_GATES = releaseMeta.requiredGates.join(',');

    // Missing file must remain not-executed despite COMPLETED_GATES
    expect(releaseMeta.readGate('frontend-tests', commit, tmp)).toEqual({
      gate: 'frontend-tests',
      status: 'not-executed',
    });

    // Malformed / incomplete schema must be invalid despite COMPLETED_GATES
    fs.writeFileSync(
      path.join(tmp, 'frontend-tests.json'),
      JSON.stringify({ schemaVersion: 1, gate: 'frontend-tests' }),
    );
    expect(releaseMeta.readGate('frontend-tests', commit, tmp)).toEqual({
      gate: 'frontend-tests',
      status: 'invalid',
    });

    // Stale commit must be stale
    fs.writeFileSync(
      path.join(tmp, 'frontend-tests.json'),
      JSON.stringify({
        schemaVersion: 1,
        gate: 'frontend-tests',
        status: 'passed',
        command: 'npm test',
        exitCode: 0,
        completedAt: new Date().toISOString(),
        commit: 'different-commit',
      }),
    );
    expect(releaseMeta.readGate('frontend-tests', commit, tmp)).toEqual({
      gate: 'frontend-tests',
      status: 'stale',
    });

    // Valid matching evidence passes
    fs.writeFileSync(
      path.join(tmp, 'frontend-tests.json'),
      JSON.stringify({
        schemaVersion: 1,
        gate: 'frontend-tests',
        status: 'passed',
        command: 'npm test',
        exitCode: 0,
        completedAt: new Date().toISOString(),
        commit,
      }),
    );
    expect(releaseMeta.readGate('frontend-tests', commit, tmp).status).toBe('passed');
    expect(releaseMeta.evaluateReleaseReadiness({ commit, evidenceDir: tmp }).unsignedReady).toBe(false);
  });

  it('verify-packaged-resources refuses unverified extractors without executing them', () => {
    const tmp = makeTempDir('vane-7z-');
    const markerPath = path.join(tmp, 'EXECUTED');
    const dummyExtractor = path.join(tmp, '7z-fake.sh');
    fs.writeFileSync(dummyExtractor, `#!/bin/sh\ntouch "${markerPath}"\necho "7-Zip 24.09"\n`, {
      mode: 0o755,
    });
    const fakeInstaller = path.join(tmp, '7z-installer.exe');
    fs.writeFileSync(fakeInstaller, 'tampered-installer-bytes');
    const fakeAppInstaller = path.join(tmp, 'vane-setup.exe');
    fs.writeFileSync(fakeAppInstaller, 'dummy-exe');

    const toolPin = {
      version: '24.09',
      sha256: 'a'.repeat(64),
    };

    // Missing --extractor-installer when extractorSha256 is absent must throw
    expect(() =>
      verifyResources.verifyExtractorBeforeExec({
        extractorPath: dummyExtractor,
        extractorInstallerPath: undefined,
        toolPin,
      }),
    ).toThrow(/Cannot verify 7-Zip extractor integrity before execution/);

    // Mismatched installer SHA-256 must throw before execution
    expect(() =>
      verifyResources.verifyExtractorBeforeExec({
        extractorPath: dummyExtractor,
        extractorInstallerPath: fakeInstaller,
        toolPin,
      }),
    ).toThrow(/SHA-256 mismatch/);

    // CLI invocation must also reject before executing dummy extractor
    let cliFailed = false;
    try {
      execFileSync(
        process.execPath,
        [
          path.join(REPO_ROOT, 'scripts/release/verify-packaged-resources.cjs'),
          '--installer',
          fakeAppInstaller,
          '--extractor',
          dummyExtractor,
          '--extractor-installer',
          fakeInstaller,
        ],
        { stdio: 'pipe' },
      );
    } catch {
      cliFailed = true;
    }
    expect(cliFailed).toBe(true);
    expect(fs.existsSync(markerPath)).toBe(false);

    // Matching extractorSha256 succeeds without requiring installer
    const extractorHash = crypto
      .createHash('sha256')
      .update(fs.readFileSync(dummyExtractor))
      .digest('hex');
    const verified = verifyResources.verifyExtractorBeforeExec({
      extractorPath: dummyExtractor,
      extractorInstallerPath: undefined,
      toolPin: { ...toolPin, extractorSha256: extractorHash },
    });
    expect(verified.extractorSha256).toBe(extractorHash);
  });

  it('generate-checksums separates --evidence-only and --sums-only with path.sep boundary safety', () => {
    const tmp = makeTempDir('vane-sums-');
    const artifactsDir = path.join(tmp, 'artifacts');
    const siblingDir = path.join(tmp, 'artifacts-extra');
    fs.mkdirSync(artifactsDir, { recursive: true });
    fs.mkdirSync(siblingDir, { recursive: true });

    const siblingFile = path.join(siblingDir, 'setup.exe');
    fs.writeFileSync(siblingFile, 'binary-content');
    expect(checksums.relativeChecksumName(siblingFile, artifactsDir)).toBe('installer/setup.exe');

    const sbomPath = path.join(artifactsDir, 'sbom-0.2.0.spdx.json');
    fs.writeFileSync(sbomPath, '{"spdxVersion":"SPDX-2.3"}');

    checksums.generateChecksums({
      installer: siblingFile,
      artifactsDir,
      version: '0.2.0',
      commit: 'deadbeef',
      evidenceOnly: true,
    });
    const evidencePath = path.join(artifactsDir, 'evidence', 'installer-checksum.json');
    expect(fs.existsSync(evidencePath)).toBe(true);
    expect(fs.existsSync(path.join(artifactsDir, 'SHA256SUMS'))).toBe(false);
    const evidenceBefore = fs.readFileSync(evidencePath, 'utf8');

    const readinessPath = path.join(artifactsDir, 'release-readiness.json');
    fs.writeFileSync(readinessPath, '{"schemaVersion":2}');

    checksums.generateChecksums({
      installer: siblingFile,
      artifactsDir,
      version: '0.2.0',
      commit: 'deadbeef',
      sumsOnly: true,
    });
    const sums = fs.readFileSync(path.join(artifactsDir, 'SHA256SUMS'), 'utf8');
    expect(sums).toContain('installer/setup.exe');
    expect(sums).toContain('release-readiness.json');
    expect(sums).toContain('sbom-0.2.0.spdx.json');
    // --sums-only must NOT mutate installer-checksum.json
    expect(fs.readFileSync(evidencePath, 'utf8')).toBe(evidenceBefore);
  });

  it('generate-sbom formats scoped npm PURLs correctly and resolves Cargo crate licenses', () => {
    expect(sbom.formatNpmPurl('@tauri-apps/api', '2.12.4')).toBe('pkg:npm/%40tauri-apps/api@2.12.4');
    expect(sbom.formatNpmPurl('react', '18.3.1')).toBe('pkg:npm/react@18.3.1');

    const generated = sbom.generateSbom({ writeFile: false });
    const rootPkg = generated.packages.find((p: any) => p.SPDXID === 'SPDXRef-Root');
    expect(rootPkg.licenseConcluded).toBe('GPL-3.0-only');

    const serdePkg = generated.packages.find(
      (p: any) => p.SPDXID.startsWith('SPDXRef-Cargo-serde-') && p.name === 'serde',
    );
    expect(serdePkg).toBeDefined();
    expect(serdePkg.licenseConcluded).not.toBe('NOASSERTION');

    const scopedNpm = generated.packages.find((p: any) => p.name === '@tauri-apps/api');
    expect(scopedNpm).toBeDefined();
    expect(scopedNpm.externalRefs[0].referenceLocator).toMatch(/^pkg:npm\/%40tauri-apps\/api@/);
  });
});
