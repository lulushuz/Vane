const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');

const repoRoot = path.resolve(__dirname, '../..');
const SHA256_PATTERN = /^[a-f0-9]{64}$/i;

function optionFrom(argv, name) {
  const index = argv.indexOf(name);
  return index >= 0 && index + 1 < argv.length ? argv[index + 1] : undefined;
}

function sha256(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex').toLowerCase();
}

function walk(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isSymbolicLink()) throw new Error(`Package contains symbolic link: ${entry.name}`);
    if (entry.isDirectory()) walk(full, out);
    else if (entry.isFile()) out.push(full);
  }
  return out;
}

function loadExtractorPin(pinPath = path.join(__dirname, 'tools', '7zip.json')) {
  const pin = JSON.parse(fs.readFileSync(pinPath, 'utf8'));
  if (!pin.version || !SHA256_PATTERN.test(pin.sha256 || '')) {
    throw new Error('Invalid pinned 7-Zip metadata in scripts/release/tools/7zip.json');
  }
  if (pin.extractorSha256 !== undefined && !SHA256_PATTERN.test(pin.extractorSha256)) {
    throw new Error('Invalid pinned 7-Zip extractorSha256 in scripts/release/tools/7zip.json');
  }
  return pin;
}

// Never execute the extractor here; only locate an existing regular file path.
function findExtractor(requested = process.env.SEVEN_ZIP) {
  const candidates = [
    requested,
    'C:\\Program Files\\7-Zip\\7z.exe',
    'C:\\Program Files (x86)\\7-Zip\\7z.exe',
  ];
  for (const candidate of candidates.filter(Boolean)) {
    const resolved = path.resolve(candidate);
    if (!fs.existsSync(resolved)) continue;
    const stat = fs.lstatSync(resolved);
    if (stat.isFile() && !stat.isSymbolicLink()) {
      return resolved;
    }
  }
  throw new Error('Pinned 7-Zip executable file is required; pass --extractor or SEVEN_ZIP with an explicit path');
}

function verifyExtractorBeforeExec({ extractorPath, extractorInstallerPath, toolPin }) {
  if (!extractorInstallerPath && !toolPin.extractorSha256) {
    throw new Error(
      'Cannot verify 7-Zip extractor integrity before execution: provide --extractor-installer or pin extractorSha256 in scripts/release/tools/7zip.json',
    );
  }

  let verifiedInstallerSha = null;
  if (extractorInstallerPath) {
    const resolvedInstaller = path.resolve(extractorInstallerPath);
    if (!fs.existsSync(resolvedInstaller) || !fs.lstatSync(resolvedInstaller).isFile()) {
      throw new Error(`--extractor-installer path does not exist or is not a regular file: ${extractorInstallerPath}`);
    }
    verifiedInstallerSha = sha256(resolvedInstaller);
    if (verifiedInstallerSha !== toolPin.sha256.toLowerCase()) {
      throw new Error(`7-Zip installer SHA-256 mismatch: expected ${toolPin.sha256}, got ${verifiedInstallerSha}`);
    }
  }

  const extractorSha = sha256(extractorPath);
  if (toolPin.extractorSha256 && extractorSha !== toolPin.extractorSha256.toLowerCase()) {
    throw new Error(`7-Zip executable SHA-256 mismatch: expected ${toolPin.extractorSha256}, got ${extractorSha}`);
  }

  return { installerSha256: verifiedInstallerSha, extractorSha256: extractorSha };
}

function getAuthenticodeStatus(installerPath) {
  if (process.platform !== 'win32') return 'Unknown';
  try {
    const output = execFileSync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', '(Get-AuthenticodeSignature -LiteralPath $env:VANE_INSTALLER).Status.ToString()'],
      { env: { ...process.env, VANE_INSTALLER: path.resolve(installerPath) }, encoding: 'utf8' },
    ).trim();
    return output || 'Unknown';
  } catch {
    return 'Unknown';
  }
}

function verifyManifest(manifest, files, platform, extractDir) {
  const verified = [];
  for (const artifact of manifest.artifacts.filter((item) => item.required && (!item.platform || item.platform === platform))) {
    const normalized = artifact.relativePath.replace(/\\/g, '/').toLowerCase();
    const matches = files.filter((file) => {
      const relative = path.relative(extractDir, file).replace(/\\/g, '/').toLowerCase();
      return relative === normalized || relative.endsWith(`/${normalized}`);
    });
    if (matches.length !== 1) throw new Error(`${artifact.id}: expected one packaged occurrence, found ${matches.length}`);
    const stat = fs.lstatSync(matches[0]);
    if (!stat.isFile() || stat.size !== artifact.size) throw new Error(`${artifact.id}: size/type mismatch`);
    if (sha256(matches[0]) !== artifact.sha256.toLowerCase()) throw new Error(`${artifact.id}: SHA-256 mismatch`);
    verified.push({ id: artifact.id, relativePath: artifact.relativePath, status: 'verified', size: stat.size, sha256: artifact.sha256 });
  }
  return verified;
}

function main(argv = process.argv.slice(2)) {
  const option = (name) => optionFrom(argv, name);
  const installer = option('--installer');
  if (!installer || !fs.existsSync(installer) || path.extname(installer).toLowerCase() !== '.exe') {
    throw new Error('--installer must identify an existing NSIS .exe');
  }
  const toolPin = loadExtractorPin();
  const extractor = findExtractor(option('--extractor') || process.env.SEVEN_ZIP);
  const extractorInstaller = option('--extractor-installer');
  // Strictly verify SHA-256 hashes BEFORE executing the extractor binary for any command.
  const { installerSha256, extractorSha256 } = verifyExtractorBeforeExec({
    extractorPath: extractor,
    extractorInstallerPath: extractorInstaller,
    toolPin,
  });

  const extractorVersion = execFileSync(extractor, ['i'], { encoding: 'utf8' }).match(/7-Zip\s+([\d.]+)/i)?.[1] || 'unknown';
  if (extractorVersion !== toolPin.version) {
    throw new Error(`Pinned 7-Zip version mismatch: expected ${toolPin.version}, got ${extractorVersion}`);
  }
  const outputPath = path.resolve(option('--output') || path.join(repoRoot, 'artifacts/evidence/nsis-package-verification.json'));
  const startedAt = new Date().toISOString();
  const extractDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vane-nsis-'));
  try {
    execFileSync(extractor, ['x', '-y', `-o${extractDir}`, path.resolve(installer)], { stdio: 'pipe' });
    const files = walk(extractDir);
    if (!files.some((file) => /^(?:vane|vane-dpi)\.exe$/i.test(path.basename(file)))) throw new Error('Vane application executable missing');
    const forbidden = /\.(?:pdb|map|pem|key|pfx|env|log|rs|ts|tsx)$/i;
    const bad = files.filter((file) => forbidden.test(file) || file.replace(/\\/g, '/').includes('/node_modules/'));
    if (bad.length) throw new Error(`Unexpected package files: ${bad.map(path.basename).join(', ')}`);
    const nativeManifest = JSON.parse(fs.readFileSync(path.join(repoRoot, 'src-tauri/security/native-artifacts.json'), 'utf8'));
    const contentManifest = JSON.parse(fs.readFileSync(path.join(repoRoot, 'src-tauri/security/content-artifacts.json'), 'utf8'));
    const nativeArtifacts = verifyManifest(nativeManifest, files, 'windows-x86_64', extractDir);
    const contentArtifacts = verifyManifest(contentManifest, files, 'windows-x86_64', extractDir);
    for (const required of ['LICENSE', 'THIRD_PARTY_NOTICES.md']) {
      if (!files.some((file) => path.basename(file).toLowerCase() === required.toLowerCase())) throw new Error(`${required} missing`);
    }
    const sourceCommit =
      process.env.GITHUB_SHA ||
      execFileSync('git', ['rev-parse', 'HEAD'], { cwd: repoRoot, encoding: 'utf8' }).trim();
    const authenticodeStatus = getAuthenticodeStatus(installer);
    const evidence = {
      schemaVersion: 1,
      gate: 'nsis-package-verification',
      status: 'passed',
      commit: sourceCommit,
      sourceCommit,
      command: 'node scripts/release/verify-packaged-resources.cjs',
      workflowRunId: process.env.GITHUB_RUN_ID || null,
      exitCode: 0,
      startedAt,
      completedAt: new Date().toISOString(),
      installer: { name: path.basename(installer), size: fs.statSync(installer).size, sha256: sha256(installer), authenticodeStatus },
      extractor: { name: '7-Zip', version: extractorVersion, sha256: extractorSha256, installerSha256 },
      nativeArtifacts,
      contentArtifacts,
      unexpectedFiles: [],
      extractedFileCount: files.length,
    };
    fs.mkdirSync(path.dirname(outputPath), { recursive: true });
    fs.writeFileSync(outputPath, `${JSON.stringify(evidence, null, 2)}\n`);
  } finally {
    fs.rmSync(extractDir, { recursive: true, force: true });
  }
}

module.exports = {
  loadExtractorPin,
  findExtractor,
  verifyExtractorBeforeExec,
  verifyManifest,
};

if (require.main === module) {
  try {
    main();
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }
}
