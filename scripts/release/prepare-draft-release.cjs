const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

function optionFrom(argv, name) {
  const index = argv.indexOf(name);
  return index >= 0 && index + 1 < argv.length ? argv[index + 1] : undefined;
}

function sha256(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex').toLowerCase();
}

function walkFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, out);
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

function findSingleMatch(files, predicate, label) {
  const matches = files.filter(predicate);
  if (matches.length !== 1) {
    throw new Error(`Expected exactly one ${label}, found ${matches.length}`);
  }
  return matches[0];
}

function verifyEvidenceFile(filePath, expectedGate, expectedCommit) {
  if (!fs.existsSync(filePath)) {
    throw new Error(`Missing verification evidence file: ${expectedGate}`);
  }
  const value = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  if (
    value.schemaVersion !== 1 ||
    value.gate !== expectedGate ||
    value.status !== 'passed' ||
    value.exitCode !== 0
  ) {
    throw new Error(`Verification evidence failed or invalid for gate: ${expectedGate}`);
  }
  if (expectedCommit && value.commit !== expectedCommit) {
    throw new Error(
      `Verification evidence commit mismatch for ${expectedGate}: expected ${expectedCommit}, got ${value.commit}`,
    );
  }
  return value;
}

function buildUpdaterManifest({ version, repo, tag, windowsAsset, windowsSig, linuxAsset, linuxSig, notes }) {
  const encodedBase = `https://github.com/${repo}/releases/download/${encodeURIComponent(tag)}`;
  return {
    version,
    notes: notes || `Vane ${tag} verified draft release.`,
    pub_date: new Date().toISOString(),
    platforms: {
      'windows-x86_64': {
        signature: windowsSig.trim(),
        url: `${encodedBase}/${encodeURIComponent(windowsAsset)}`,
      },
      'linux-x86_64': {
        signature: linuxSig.trim(),
        url: `${encodedBase}/${encodeURIComponent(linuxAsset)}`,
      },
    },
  };
}

function prepareDraftRelease({ tag, repo, commit, inputDir, outputDir }) {
  if (!tag || !repo || !inputDir || !outputDir) {
    throw new Error('--tag, --repo, --input-dir, and --output-dir are required');
  }
  const version = tag.replace(/^v/, '');
  const resolvedInput = path.resolve(inputDir);
  const resolvedOutput = path.resolve(outputDir);
  const files = walkFiles(resolvedInput);

  const winEvidence = findSingleMatch(
    files,
    (f) => path.basename(f) === 'nsis-package-verification.json',
    'nsis-package-verification.json',
  );
  const linuxEvidence = findSingleMatch(
    files,
    (f) => path.basename(f) === 'linux-package-verification.json',
    'linux-package-verification.json',
  );
  verifyEvidenceFile(winEvidence, 'nsis-package-verification', commit);
  verifyEvidenceFile(linuxEvidence, 'linux-package-verification', commit);

  const winExe = findSingleMatch(files, (f) => /setup\.exe$/i.test(path.basename(f)), 'Windows NSIS setup.exe');
  const winSig = findSingleMatch(
    files,
    (f) => /setup\.exe\.sig$/i.test(path.basename(f)),
    'Windows NSIS setup.exe.sig',
  );
  const deb = findSingleMatch(files, (f) => /\.deb$/i.test(path.basename(f)), 'Linux .deb package');
  const rpm = findSingleMatch(files, (f) => /\.rpm$/i.test(path.basename(f)), 'Linux .rpm package');
  const appImage = findSingleMatch(files, (f) => /\.AppImage$/i.test(path.basename(f)), 'Linux .AppImage package');
  const appImageSig = findSingleMatch(
    files,
    (f) => /\.AppImage\.sig$/i.test(path.basename(f)),
    'Linux .AppImage.sig',
  );
  const sbom = findSingleMatch(
    files,
    (f) => /^sbom-.*\.spdx\.json$/i.test(path.basename(f)),
    'SPDX SBOM JSON',
  );

  fs.rmSync(resolvedOutput, { recursive: true, force: true });
  fs.mkdirSync(resolvedOutput, { recursive: true });

  const toStage = [winExe, winSig, deb, rpm, appImage, appImageSig, sbom, winEvidence, linuxEvidence];
  const seenNames = new Set();
  for (const src of toStage) {
    const base = path.basename(src);
    if (seenNames.has(base)) {
      throw new Error(`Duplicate staged release asset filename: ${base}`);
    }
    seenNames.add(base);
    fs.copyFileSync(src, path.join(resolvedOutput, base));
  }

  const latestJson = buildUpdaterManifest({
    version,
    repo,
    tag,
    windowsAsset: path.basename(winExe),
    windowsSig: fs.readFileSync(winSig, 'utf8'),
    linuxAsset: path.basename(appImage),
    linuxSig: fs.readFileSync(appImageSig, 'utf8'),
  });
  fs.writeFileSync(path.join(resolvedOutput, 'latest.json'), `${JSON.stringify(latestJson, null, 2)}\n`);

  const stagedFiles = fs
    .readdirSync(resolvedOutput, { withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name !== 'SHA256SUMS')
    .map((entry) => entry.name)
    .sort((a, b) => a.localeCompare(b));

  const sumsLines = stagedFiles.map((name) => `${sha256(path.join(resolvedOutput, name))}  ${name}`);
  fs.writeFileSync(path.join(resolvedOutput, 'SHA256SUMS'), `${sumsLines.join('\n')}\n`);

  return { stagedFiles: [...stagedFiles, 'SHA256SUMS'], latestJson };
}

function main(argv = process.argv.slice(2)) {
  prepareDraftRelease({
    tag: optionFrom(argv, '--tag'),
    repo: optionFrom(argv, '--repo'),
    commit: optionFrom(argv, '--commit'),
    inputDir: optionFrom(argv, '--input-dir'),
    outputDir: optionFrom(argv, '--output-dir'),
  });
}

module.exports = {
  verifyEvidenceFile,
  buildUpdaterManifest,
  prepareDraftRelease,
};

if (require.main === module) {
  try {
    main();
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }
}
