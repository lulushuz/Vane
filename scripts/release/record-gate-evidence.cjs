const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync, spawnSync } = require('child_process');

const repoRoot = path.resolve(__dirname, '../..');
const GATE_NAME_PATTERN = /^[a-z0-9-]+$/;

function sha256(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

function validateGateName(gate) {
  if (!gate || !GATE_NAME_PATTERN.test(gate)) {
    throw new Error(`Invalid --gate name "${gate}": must match /^[a-z0-9-]+$/`);
  }
  return gate;
}

function parseArgs(argv) {
  const sep = argv.indexOf('--');
  if (sep < 0 || sep === argv.length - 1) {
    throw new Error('Usage: record-gate-evidence.cjs --gate <name> [--cwd <dir>] [--artifact <path>] [--output <path>] -- <cmd...>');
  }
  const flags = argv.slice(0, sep);
  const cmd = argv.slice(sep + 1);
  const getFlag = (name) => {
    const idx = flags.indexOf(name);
    return idx >= 0 && idx + 1 < flags.length ? flags[idx + 1] : undefined;
  };
  const gate = validateGateName(getFlag('--gate'));
  const outputFlag = getFlag('--output');
  const defaultOutput = path.join(repoRoot, 'artifacts', 'evidence', `${gate}.json`);
  const output = outputFlag ? path.resolve(repoRoot, outputFlag) : defaultOutput;
  const cwdFlag = getFlag('--cwd');
  return {
    gate,
    cwd: cwdFlag ? path.resolve(repoRoot, cwdFlag) : repoRoot,
    artifact: getFlag('--artifact'),
    output,
    cmd,
  };
}

function resolveCommand(cmd, platform = process.platform, env = process.env) {
  if (!Array.isArray(cmd) || cmd.length === 0 || !cmd[0]) {
    throw new Error('Command array must be non-empty');
  }
  const executable = cmd[0];
  const args = cmd.slice(1);

  if (platform === 'win32') {
    if (/\.(?:cmd|bat)$/i.test(executable)) {
      throw new Error(`Refusing to invoke shell wrapper "${executable}" without a shell on Windows`);
    }
    const lower = path.basename(executable).toLowerCase();
    if (lower === 'npm' || lower === 'npx') {
      const cliName = `${lower}-cli.js`;
      let cliPath;
      if (lower === 'npm' && env.npm_execpath && fs.existsSync(env.npm_execpath) && /\.js$/i.test(env.npm_execpath)) {
        cliPath = env.npm_execpath;
      } else {
        cliPath = path.join(path.dirname(process.execPath), 'node_modules', 'npm', 'bin', cliName);
      }
      if (!fs.existsSync(cliPath)) {
        throw new Error(`Could not locate bundled ${cliName} for shell-free execution at ${cliPath}`);
      }
      return { bin: process.execPath, args: [cliPath, ...args] };
    }
  }

  return { bin: executable, args };
}

function resolveCommit(cwd = repoRoot) {
  return (
    process.env.GITHUB_SHA ||
    execFileSync('git', ['rev-parse', 'HEAD'], { cwd, encoding: 'utf8' }).trim()
  );
}

function runGate(options) {
  const { gate, cwd, artifact, output, cmd } = options;
  validateGateName(gate);
  const commit = resolveCommit(repoRoot);
  const resolved = resolveCommand(cmd);
  const startedAt = new Date().toISOString();
  const result = spawnSync(resolved.bin, resolved.args, {
    cwd,
    stdio: 'inherit',
    shell: false,
  });
  if (result.error) {
    console.error(`Failed to spawn "${resolved.bin}": ${result.error.message}`);
  }
  const exitCode = typeof result.status === 'number' ? result.status : 1;
  const completedAt = new Date().toISOString();
  const evidence = {
    schemaVersion: 1,
    gate,
    status: exitCode === 0 && !result.error ? 'passed' : 'failed',
    command: cmd.join(' '),
    cwd: path.relative(repoRoot, cwd).replace(/\\/g, '/') || '.',
    exitCode,
    startedAt,
    completedAt,
    commit,
  };
  if (result.error) {
    evidence.error = result.error.message;
  }
  if (artifact) {
    const resolvedArtifact = path.resolve(repoRoot, artifact);
    if (fs.existsSync(resolvedArtifact) && fs.statSync(resolvedArtifact).isFile()) {
      evidence.artifactSha256 = sha256(resolvedArtifact);
    }
  }
  fs.mkdirSync(path.dirname(output), { recursive: true });
  fs.writeFileSync(output, `${JSON.stringify(evidence, null, 2)}\n`);
  return { evidence, exitCode };
}

function main() {
  const options = parseArgs(process.argv.slice(2));
  const { exitCode } = runGate(options);
  if (exitCode !== 0) {
    process.exitCode = exitCode;
  }
}

module.exports = {
  GATE_NAME_PATTERN,
  validateGateName,
  parseArgs,
  resolveCommand,
  runGate,
};

if (require.main === module) {
  try {
    main();
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }
}
