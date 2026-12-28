const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFileSync, spawnSync } = require('child_process');

const repoRoot = path.resolve(__dirname, '../..');
const FORBIDDEN_FILE_RE = /\.(?:pdb|map|pem|key|pfx|env|log|rs|ts|tsx)$/i;

function optionFrom(argv, name) {
  const index = argv.indexOf(name);
  return index >= 0 && index + 1 < argv.length ? argv[index + 1] : undefined;
}

function sha256(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex').toLowerCase();
}

function isForbiddenFile(filePath) {
  const normalized = filePath.replace(/\\/g, '/');
  return FORBIDDEN_FILE_RE.test(normalized) || normalized.includes('/node_modules/');
}

function assertSafeSymlinkTarget(linkPath, extractDir) {
  const resolvedRoot = path.resolve(extractDir);
  const rawTarget = fs.readlinkSync(linkPath);
  if (path.isAbsolute(rawTarget)) {
    throw new Error(`Package contains absolute symbolic link: ${path.relative(extractDir, linkPath)} -> ${rawTarget}`);
  }
  const resolvedTarget = path.resolve(path.dirname(linkPath), rawTarget);
  const relative = path.relative(resolvedRoot, resolvedTarget);
  if (relative.startsWith('..') || path.isAbsolute(relative)) {
    throw new Error(`Package contains escaping symbolic link: ${path.relative(extractDir, linkPath)} -> ${rawTarget}`);
  }
}

function walkTree(dir, extractDir = dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isSymbolicLink()) {
      assertSafeSymlinkTarget(full, extractDir);
      continue;
    }
    if (entry.isDirectory()) {
      walkTree(full, extractDir, out);
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

function verifyManifest(manifest, files, platform, extractDir, requireExecutable = false) {
  const verified = [];
  const requiredItems = manifest.artifacts.filter(
    (item) => item.required && (!item.platform || item.platform === platform),
  );
  for (const artifact of requiredItems) {
    const normalized = artifact.relativePath.replace(/\\/g, '/').toLowerCase();
    const matches = files.filter((file) => {
      const relative = path.relative(extractDir, file).replace(/\\/g, '/').toLowerCase();
      return relative === normalized || relative.endsWith(`/${normalized}`);
    });
    if (matches.length !== 1) {
      throw new Error(`${artifact.id}: expected one packaged occurrence, found ${matches.length}`);
    }
    const stat = fs.lstatSync(matches[0]);
    if (!stat.isFile() || stat.isSymbolicLink()) {
      throw new Error(`${artifact.id}: must be a regular file (not a symlink)`);
    }
    if (stat.size !== artifact.size) {
      throw new Error(`${artifact.id}: size mismatch (expected ${artifact.size}, got ${stat.size})`);
    }
    if (requireExecutable && (stat.mode & 0o111) === 0) {
      throw new Error(`${artifact.id}: missing executable permission bit`);
    }
    const actualSha = sha256(matches[0]);
    if (actualSha !== artifact.sha256.toLowerCase()) {
      throw new Error(`${artifact.id}: SHA-256 mismatch (expected ${artifact.sha256}, got ${actualSha})`);
    }
    verified.push({
      id: artifact.id,
      relativePath: artifact.relativePath,
      status: 'verified',
      size: stat.size,
      sha256: actualSha,
    });
  }
  return verified;
}

function verifyExtractedTree(extractDir, { nativeManifest, contentManifest }) {
  const files = walkTree(extractDir, extractDir);

  const mainExecutables = files.filter((file) => {
    const base = path.basename(file).toLowerCase();
    if (base !== 'vane' && base !== 'vane-dpi') return false;
    const stat = fs.lstatSync(file);
    return stat.isFile() && !stat.isSymbolicLink() && (stat.mode & 0o111) !== 0;
  });
  if (mainExecutables.length < 1) {
    throw new Error('Vane executable (vane / vane-dpi) missing or not executable');
  }

  const badFiles = files.filter((file) => isForbiddenFile(path.relative(extractDir, file)));
  if (badFiles.length > 0) {
    throw new Error(`Unexpected package files: ${badFiles.map((f) => path.basename(f)).join(', ')}`);
  }

  const nativeArtifacts = verifyManifest(nativeManifest, files, 'linux-x86_64', extractDir, true);
  const contentArtifacts = verifyManifest(contentManifest, files, 'linux-x86_64', extractDir, false);

  for (const required of ['LICENSE', 'THIRD_PARTY_NOTICES.md']) {
    const found = files.some((file) => {
      if (path.basename(file).toLowerCase() !== required.toLowerCase()) return false;
      const stat = fs.lstatSync(file);
      return stat.isFile() && !stat.isSymbolicLink();
    });
    if (!found) {
      throw new Error(`${required} missing`);
    }
  }

  return {
    nativeArtifacts,
    contentArtifacts,
    unexpectedFiles: [],
    extractedFileCount: files.length,
  };
}

function extractDeb(packagePath, extractDir) {
  execFileSync('dpkg-deb', ['-x', path.resolve(packagePath), extractDir], { stdio: 'pipe' });
}

function extractRpm(packagePath, extractDir) {
  const rpmData = spawnSync('rpm2cpio', [path.resolve(packagePath)], {
    maxBuffer: 512 * 1024 * 1024,
  });
  if (rpmData.error) throw rpmData.error;
  if (rpmData.status !== 0) {
    throw new Error(`rpm2cpio failed (${rpmData.status}): ${(rpmData.stderr || '').toString()}`);
  }
  const cpio = spawnSync('cpio', ['-id', '--no-absolute-filenames'], {
    cwd: extractDir,
    input: rpmData.stdout,
    maxBuffer: 512 * 1024 * 1024,
  });
  if (cpio.error) throw cpio.error;
  if (cpio.status !== 0) {
    throw new Error(`cpio failed (${cpio.status}): ${(cpio.stderr || '').toString()}`);
  }
}

function extractAppImage(packagePath, extractDir) {
  const copyPath = path.join(extractDir, path.basename(packagePath));
  fs.copyFileSync(path.resolve(packagePath), copyPath);
  fs.chmodSync(copyPath, 0o755);
  try {
    execFileSync(copyPath, ['--appimage-extract'], {
      cwd: extractDir,
      env: { ...process.env, APPIMAGE_EXTRACT_AND_RUN: '1' },
      stdio: 'pipe',
    });
  } finally {
    fs.rmSync(copyPath, { force: true });
  }
  const squashfsRoot = path.join(extractDir, 'squashfs-root');
  if (!fs.existsSync(squashfsRoot)) {
    throw new Error('AppImage extraction did not produce squashfs-root');
  }
  return squashfsRoot;
}

function verifyPackage(format, packagePath, manifests) {
  if (!fs.existsSync(packagePath) || !fs.lstatSync(packagePath).isFile()) {
    throw new Error(`Linux package not found: ${packagePath}`);
  }
  const extractDir = fs.mkdtempSync(path.join(os.tmpdir(), `vane-linux-${format}-`));
  try {
    let targetDir = extractDir;
    if (format === 'deb') {
      extractDeb(packagePath, extractDir);
    } else if (format === 'rpm') {
      extractRpm(packagePath, extractDir);
    } else if (format === 'appimage') {
      targetDir = extractAppImage(packagePath, extractDir);
    } else {
      throw new Error(`Unsupported Linux package format: ${format}`);
    }
    const result = verifyExtractedTree(targetDir, manifests);
    return {
      format,
      name: path.basename(packagePath),
      size: fs.statSync(packagePath).size,
      sha256: sha256(packagePath),
      status: 'verified',
      ...result,
    };
  } finally {
    fs.rmSync(extractDir, { recursive: true, force: true });
  }
}

function loadDefaultManifests() {
  return {
    nativeManifest: JSON.parse(
      fs.readFileSync(path.join(repoRoot, 'src-tauri/security/native-artifacts.json'), 'utf8'),
    ),
    contentManifest: JSON.parse(
      fs.readFileSync(path.join(repoRoot, 'src-tauri/security/content-artifacts.json'), 'utf8'),
    ),
  };
}

function verifyLinuxPackages({ deb, rpm, appimage, dir, outputPath }) {
  const startedAt = new Date().toISOString();
  const manifests = loadDefaultManifests();
  const packages = [];

  if (dir) {
    const resolved = path.resolve(dir);
    packages.push({
      format: 'dir',
      name: path.basename(resolved),
      status: 'verified',
      ...verifyExtractedTree(resolved, manifests),
    });
  } else {
    if (deb) packages.push(verifyPackage('deb', deb, manifests));
    if (rpm) packages.push(verifyPackage('rpm', rpm, manifests));
    if (appimage) packages.push(verifyPackage('appimage', appimage, manifests));
    if (packages.length === 0) {
      throw new Error('Provide at least one of --deb, --rpm, --appimage, or --dir');
    }
  }

  const sourceCommit =
    process.env.GITHUB_SHA ||
    execFileSync('git', ['rev-parse', 'HEAD'], { cwd: repoRoot, encoding: 'utf8' }).trim();

  const evidence = {
    schemaVersion: 1,
    gate: 'linux-package-verification',
    status: 'passed',
    commit: sourceCommit,
    sourceCommit,
    command: 'node scripts/release/verify-linux-packages.cjs',
    workflowRunId: process.env.GITHUB_RUN_ID || null,
    exitCode: 0,
    startedAt,
    completedAt: new Date().toISOString(),
    packages,
  };

  if (outputPath) {
    const resolvedOut = path.resolve(outputPath);
    fs.mkdirSync(path.dirname(resolvedOut), { recursive: true });
    fs.writeFileSync(resolvedOut, `${JSON.stringify(evidence, null, 2)}\n`);
  }
  return evidence;
}

function main(argv = process.argv.slice(2)) {
  const outputPath =
    optionFrom(argv, '--output') ||
    path.join(repoRoot, 'artifacts/evidence/linux-package-verification.json');
  verifyLinuxPackages({
    deb: optionFrom(argv, '--deb'),
    rpm: optionFrom(argv, '--rpm'),
    appimage: optionFrom(argv, '--appimage'),
    dir: optionFrom(argv, '--dir'),
    outputPath,
  });
}

module.exports = {
  isForbiddenFile,
  verifyManifest,
  verifyExtractedTree,
  verifyLinuxPackages,
};

if (require.main === module) {
  try {
    main();
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }
}
