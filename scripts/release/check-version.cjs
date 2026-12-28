const fs = require('fs');
const path = require('path');

const repoRoot = path.resolve(__dirname, '../..');

function readJson(relPath) {
  const fullPath = path.join(repoRoot, relPath);
  if (!fs.existsSync(fullPath)) {
    throw new Error(`File not found: ${relPath}`);
  }
  return JSON.parse(fs.readFileSync(fullPath, 'utf8'));
}

function getCargoVersion() {
  const cargoPath = path.join(repoRoot, 'src-tauri/Cargo.toml');
  const content = fs.readFileSync(cargoPath, 'utf8');
  const match = content.match(/^version\s*=\s*"([^"]+)"/m);
  if (!match) {
    throw new Error('Failed to parse version from src-tauri/Cargo.toml');
  }
  return match[1];
}

function getCargoLockVersion() {
  const lockPath = path.join(repoRoot, 'src-tauri/Cargo.lock');
  const content = fs.readFileSync(lockPath, 'utf8');
  const match = content.match(/name\s*=\s*"vane-dpi"\s*\r?\nversion\s*=\s*"([^"]+)"/);
  if (!match) {
    throw new Error('Failed to parse vane-dpi version from src-tauri/Cargo.lock');
  }
  return match[1];
}

function checkVersionConsistency() {
  console.log('=== Checking Package & Engine Version Consistency ===');
  
  const pkgVersion = readJson('package.json').version;
  const tauriVersion = readJson('src-tauri/tauri.conf.json').version;
  const cargoVersion = getCargoVersion();
  const cargoLockVersion = getCargoLockVersion();

  console.log(`package.json version:          ${pkgVersion}`);
  console.log(`src-tauri/tauri.conf.json:    ${tauriVersion}`);
  console.log(`src-tauri/Cargo.toml:          ${cargoVersion}`);
  console.log(`src-tauri/Cargo.lock:          ${cargoLockVersion}`);

  if (pkgVersion !== tauriVersion || pkgVersion !== cargoVersion || pkgVersion !== cargoLockVersion) {
    console.error(`❌ VERSION DRIFT DETECTED! package=${pkgVersion}, tauri=${tauriVersion}, cargo=${cargoVersion}, cargoLock=${cargoLockVersion}`);
    process.exit(1);
  }

  // Verify Native & Content Artifacts Manifest Application Versions
  const nativeManifest = readJson('src-tauri/security/native-artifacts.json');
  console.log(`native-artifacts.json appVersion:  ${nativeManifest.applicationVersion}`);

  if (nativeManifest.applicationVersion !== pkgVersion) {
    console.error(`❌ NATIVE ARTIFACT MANIFEST VERSION MISMATCH! Expected ${pkgVersion}, got ${nativeManifest.applicationVersion}`);
    process.exit(1);
  }

  const contentManifest = readJson('src-tauri/security/content-artifacts.json');
  console.log(`content-artifacts.json appVersion: ${contentManifest.applicationVersion}`);

  if (contentManifest.applicationVersion !== pkgVersion) {
    console.error(`❌ CONTENT ARTIFACT MANIFEST VERSION MISMATCH! Expected ${pkgVersion}, got ${contentManifest.applicationVersion}`);
    process.exit(1);
  }

  const packageLock = readJson('package-lock.json');
  const lockRootVersion = packageLock.version;
  const lockPkgVersion = packageLock.packages && packageLock.packages[''] ? packageLock.packages[''].version : undefined;
  console.log(`package-lock.json version:         ${lockRootVersion} (root package: ${lockPkgVersion})`);

  if (lockRootVersion !== pkgVersion || lockPkgVersion !== pkgVersion) {
    console.error(`❌ PACKAGE-LOCK VERSION MISMATCH! Expected ${pkgVersion}, got version=${lockRootVersion}, packages[''].version=${lockPkgVersion}`);
    process.exit(1);
  }

  console.log(`✅ Version consistency verified: ${pkgVersion}`);
}

checkVersionConsistency();
