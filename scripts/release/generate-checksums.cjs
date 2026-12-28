const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');

const repoRoot = path.resolve(__dirname, '../..');

function optionFrom(argv, name) {
  const index = argv.indexOf(name);
  return index >= 0 && index + 1 < argv.length ? argv[index + 1] : undefined;
}

function hash(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

function relativeChecksumName(file, artifactsDir) {
  const resolvedFile = path.resolve(file);
  const resolvedArtifacts = path.resolve(artifactsDir);
  if (resolvedFile === resolvedArtifacts || resolvedFile.startsWith(resolvedArtifacts + path.sep)) {
    return path.relative(resolvedArtifacts, resolvedFile).replace(/\\/g, '/');
  }
  return `installer/${path.basename(resolvedFile)}`;
}

function resolveCommit(cwd = repoRoot) {
  return (
    process.env.GITHUB_SHA ||
    execFileSync('git', ['rev-parse', 'HEAD'], { cwd, encoding: 'utf8' }).trim()
  );
}

function generateChecksums({
  installer,
  artifactsDir = path.join(repoRoot, 'artifacts'),
  version = require(path.join(repoRoot, 'package.json')).version,
  evidenceOnly = false,
  sumsOnly = false,
  commit = resolveCommit(),
}) {
  if (evidenceOnly && sumsOnly) {
    throw new Error('--evidence-only and --sums-only are mutually exclusive');
  }
  if (!installer || !fs.existsSync(installer)) {
    throw new Error('Existing --installer is required');
  }
  const resolvedInstaller = path.resolve(installer);
  const resolvedArtifacts = path.resolve(artifactsDir);
  const candidates = [
    resolvedInstaller,
    path.join(resolvedArtifacts, `sbom-${version}.spdx.json`),
  ];
  if (!evidenceOnly) {
    candidates.push(
      path.join(resolvedArtifacts, 'release-readiness.json'),
      path.join(resolvedArtifacts, 'evidence-manifest.json'),
    );
  }
  const updaterDir = path.dirname(resolvedInstaller);
  for (const entry of fs.readdirSync(updaterDir)) {
    if (/\.(?:zip|tar\.gz|sig)$/i.test(entry)) {
      candidates.push(path.join(updaterDir, entry));
    }
  }
  const existing = [...new Set(candidates.filter((file) => fs.existsSync(file)).map((file) => path.resolve(file)))];
  if (!existing.includes(resolvedInstaller)) {
    throw new Error('Installer omitted from checksum input');
  }
  const names = new Set();
  const records = existing
    .map((file) => {
      const name = relativeChecksumName(file, resolvedArtifacts);
      if (names.has(name)) throw new Error(`Duplicate checksum name: ${name}`);
      names.add(name);
      return { name, file };
    })
    .sort((a, b) => a.name.localeCompare(b.name));

  fs.mkdirSync(resolvedArtifacts, { recursive: true });
  if (!evidenceOnly) {
    fs.writeFileSync(
      path.join(resolvedArtifacts, 'SHA256SUMS'),
      `${records.map(({ name, file }) => `${hash(file)}  ${name}`).join('\n')}\n`,
    );
  }
  if (!sumsOnly) {
    const evidenceDir = path.join(resolvedArtifacts, 'evidence');
    fs.mkdirSync(evidenceDir, { recursive: true });
    fs.writeFileSync(
      path.join(evidenceDir, 'installer-checksum.json'),
      `${JSON.stringify(
        {
          schemaVersion: 1,
          gate: 'installer-checksum',
          status: 'passed',
          command: 'generate-checksums --installer',
          exitCode: 0,
          completedAt: new Date().toISOString(),
          commit,
          artifactSha256: hash(resolvedInstaller),
          files: records.map((item) => item.name),
        },
        null,
        2,
      )}\n`,
    );
  }
  return records;
}

function main(argv = process.argv.slice(2)) {
  generateChecksums({
    installer: optionFrom(argv, '--installer'),
    evidenceOnly: argv.includes('--evidence-only'),
    sumsOnly: argv.includes('--sums-only'),
  });
}

module.exports = {
  relativeChecksumName,
  generateChecksums,
};

if (require.main === module) {
  try {
    main();
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }
}
