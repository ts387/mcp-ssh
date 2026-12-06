/**
 * All SSH operations. Uses the system's native `ssh`/`scp` binaries rather than
 * a JavaScript SSH library, so every option in the user's ~/.ssh/config applies.
 *
 * Security invariants (see CLAUDE.md → Threat Model):
 * - No shell, ever. spawn/execFile run with shell:false and an argv array, so
 *   nothing in a tool argument can reach a local shell.
 * - Every hostAlias passes _assertSafeHostAlias() (strict whitelist) and
 *   _assertKnownHostAlias() (must exist in the user's config or known_hosts).
 * - Every invocation carries `--` to terminate option parsing.
 */
import { spawn as nodeSpawn, execFile } from 'node:child_process';
import type { ChildProcess, SpawnOptions } from 'node:child_process';
import { promisify } from 'node:util';
import { realpathSync, readlinkSync, mkdtempSync, rmSync } from 'node:fs';
import { writeFile, chmod } from 'node:fs/promises';
import { homedir, tmpdir, constants as osConstants } from 'node:os';
import { join, resolve, sep, dirname, posix, win32 } from 'node:path';
import { StringDecoder } from 'node:string_decoder';

import { SSHConfigParser } from './ssh-config-parser.js';
import { hostMatchesAlias } from './config-values.js';
import { debugLog, isWindows, isCaseSensitiveFs, SSH_BIN, SCP_BIN } from './platform.js';
import type {
  BatchResult,
  CommandResult,
  ConnectivityResult,
  HostInfo,
  SafeHostInfo,
  SpawnEnv,
  TransferResult,
} from './types.js';

const execFileAsync = promisify(execFile);

const MAX_OUTPUT_SIZE = 10 * 1024 * 1024; // 10MB limit
const DEFAULT_TIMEOUT = 30000;
/** scp gets longer than a command by default: large files legitimately take minutes. */
const DEFAULT_TRANSFER_TIMEOUT = 300000;
/** Upper bound when following a symlink chain, so a link loop cannot hang the check. */
const MAX_SYMLINK_HOPS = 16;
const STRICT_HOST_KEY_CHECKING = ['-o', 'StrictHostKeyChecking=accept-new'];

type SpawnFn = (command: string, args: readonly string[], options: SpawnOptions) => ChildProcess;
type ExecFileAsyncFn = (
  file: string,
  args: readonly string[],
  options: Record<string, unknown>,
) => Promise<{ stdout: string; stderr: string }>;

export class SSHClient {
  configParser: SSHConfigParser;
  /** Injection points for tests — production always uses the real ones. */
  _spawn: SpawnFn;
  _execFileAsync: ExecFileAsyncFn;
  private _askpassScript: string | null = null;

  constructor() {
    this.configParser = new SSHConfigParser();
    this._spawn = nodeSpawn;
    this._execFileAsync = execFileAsync;
  }

  async listKnownHosts(): Promise<HostInfo[]> {
    return this.configParser.getAllKnownHosts();
  }

  /**
   * Strict whitelist. Two threats this defends against:
   *   1. ssh/scp option injection via leading '-' (e.g. -oProxyCommand=…),
   *      which would execute arbitrary commands LOCALLY on this machine.
   *   2. Shell-metacharacter injection, as defence in depth behind shell:false.
   * Allowed: alphanumerics, '.', '_', '-', ':', '@'. Must not start with '-'.
   *
   * Do not weaken this without understanding the implications — see the
   * CHANGELOG entry for 1.3.5.
   */
  _assertSafeHostAlias(hostAlias: unknown): asserts hostAlias is string {
    if (typeof hostAlias !== 'string' || hostAlias.length === 0) {
      throw new Error('hostAlias must be a non-empty string');
    }
    if (!/^[A-Za-z0-9_.@:][A-Za-z0-9._@:-]*$/.test(hostAlias)) {
      throw new Error(
        `Invalid hostAlias: must match [A-Za-z0-9._@:-] and not start with '-'`
      );
    }
  }

  /**
   * Reject a `localPath` that scp would treat as a *second remote endpoint*.
   *
   * scp decides "remote or local" by looking for a colon that is not preceded by
   * a path separator: `host:/path` and `scp://user@host:port//path` are remote,
   * `/tmp/a:b` is local. A `localPath` of `scp://attacker/…` therefore makes scp
   * open a second SSH connection and copy the file to a host that was never in
   * the user's config — bypassing _assertKnownHostAlias entirely, which is the
   * product's primary trust boundary. `--` does not help: it stops option
   * parsing, not remote-spec interpretation.
   *
   * Reported as GHSA-gpr2-2wqr-7rgp.
   */
  _assertLocalPath(localPath: unknown): asserts localPath is string {
    if (typeof localPath !== 'string' || localPath.length === 0) {
      throw new Error('localPath must be a non-empty string');
    }

    const colon = localPath.indexOf(':');
    if (colon === -1) return;

    // On Windows a leading drive letter is a local path, and scp there treats it
    // as one. Everywhere else `C:\…` really would be parsed as host `C`.
    if (isWindows && /^[A-Za-z]:[\\/]/.test(localPath)) return;

    // A separator before the colon makes it a path, exactly as scp decides it.
    // Backslash only counts as a separator on Windows.
    const separator = localPath.search(isWindows ? /[/\\]/ : /\//);
    if (separator !== -1 && separator < colon) return;

    throw new Error(
      'Invalid localPath: must be a local filesystem path, not an scp remote spec ' +
      '(a colon before the first path separator makes scp copy to another host)'
    );
  }

  /**
   * Turn `localPath` into the exact absolute path scp will be given.
   *
   * scp runs without a shell, so it never expands `~`: `~/Downloads/x` used to
   * create a directory literally named `~`. And a relative path resolved
   * against the MCP server's working directory, which the user does not choose
   * and usually cannot see (Claude Desktop starts servers in `/`). So expand a
   * leading `~` here and refuse anything that is still relative, rather than
   * guess what it was meant to be relative to.
   */
  _resolveLocalPath(localPath: unknown): string {
    this._assertLocalPath(localPath);
    const expanded = /^~(?=$|[\\/])/.test(localPath)
      ? join(homedir(), localPath.slice(1))
      : localPath;
    const absolute = isWindows ? win32.isAbsolute(expanded) : posix.isAbsolute(expanded);
    if (!absolute) {
      throw new Error(
        `Invalid localPath: ${localPath} is relative. Give an absolute path or one starting with ~/ ` +
        `(a relative path would resolve against the MCP server's working directory).`
      );
    }
    return expanded;
  }

  /**
   * Reject a download destination inside the user's SSH directory.
   *
   * `~/.ssh/config` is the trust base of this whole product: it *is* the host
   * allowlist `_assertKnownHostAlias()` checks against, and ssh executes any
   * `ProxyCommand` it finds there **locally, through /bin/sh**. So a write into
   * that directory turns the by-design remote RCE of `runRemoteCommand` into
   * local RCE:
   *
   *   1. runRemoteCommand(anyConfiguredHost, 'cat > /tmp/x …ProxyCommand…')
   *   2. downloadFile(thatHost, '/tmp/x', '~/.ssh/config')
   *   3. runRemoteCommand('evil', 'true')   → ProxyCommand runs on this machine
   *
   * Step 3 is not theoretical — it was verified against the real ssh binary.
   * That contradicts the "local RCE must stay impossible" invariant, so the
   * write is refused even though path arguments are otherwise unsandboxed.
   *
   * This guards **integrity, not confidentiality**: `uploadFile` merely *reads*
   * localPath and is deliberately not covered. Blocking reads would be theatre
   * (every other secret on the disk stays readable by design) and would break
   * backing up one's own config to a configured host.
   */
  _assertNotSshDirectory(localPath: string): void {
    const sshDir = join(homedir(), '.ssh');
    // resolve() makes it absolute and collapses '..'; realpath resolves symlinks
    // on whatever part of the path already exists, so a link into ~/.ssh cannot
    // launder the destination. A leading '~' has already been expanded by
    // _resolveLocalPath(), so the path checked here is the one scp receives.
    const target = realpathish(resolve(localPath));
    const dir = realpathish(sshDir);

    // macOS and Windows are case-insensitive and realpath does not canonicalise
    // case there, so compare case-insensitively on those platforms.
    const norm = (p: string): string => (isCaseSensitiveFs ? p : p.toLowerCase());
    const t = norm(target);
    const d = norm(dir);

    if (t === d || t.startsWith(d + sep)) {
      throw new Error(
        `Invalid localPath: refusing to write inside ${sshDir}. That directory defines ` +
        `which hosts may be reached and can make ssh execute commands locally.`
      );
    }
  }

  /** The LLM may only reach hosts the user has actually configured. */
  async _assertKnownHostAlias(hostAlias: string): Promise<void> {
    const cleanAlias = stripUserPrefix(hostAlias);
    const knownHosts = await this.configParser.getAllKnownHosts();
    const isKnown = knownHosts.some(
      host => hostMatchesAlias(host, hostAlias) || hostMatchesAlias(host, cleanAlias)
    );
    if (!isKnown) {
      throw new Error(
        `Unknown hostAlias: ${hostAlias} is not defined in ~/.ssh/config or ~/.ssh/known_hosts`
      );
    }
  }

  async getPasswordForHost(hostAlias: string): Promise<string | null> {
    const cleanAlias = stripUserPrefix(hostAlias);
    const hosts = await this.configParser.processIncludeDirectives(this.configParser.configPath);
    const host = hosts.find(h => hostMatchesAlias(h, cleanAlias));
    return host?._password ?? null;
  }

  /**
   * Write the SSH_ASKPASS helper that echoes the password from the environment.
   * A batch file on Windows, a mode-700 shell script on POSIX.
   */
  async getAskpassScript(): Promise<string> {
    if (this._askpassScript) return this._askpassScript;

    // A predictable path in a shared temp dir is a hijack target: ssh executes
    // this helper with MCP_SSH_PASS in its environment, so whoever controls the
    // file controls what runs and can capture the password. mkdtemp gives an
    // unpredictable, 0700 directory; `flag: 'wx'` makes the create exclusive so
    // an existing file or symlink is never followed.
    const dir = mkdtempSync(join(tmpdir(), 'mcp-ssh-'));
    let scriptPath: string;
    if (isWindows) {
      scriptPath = join(dir, `mcp-ssh-askpass-${process.pid}.cmd`);
      await writeFile(scriptPath, '@echo off\r\necho %MCP_SSH_PASS%\r\n', { flag: 'wx' });
    } else {
      scriptPath = join(dir, `mcp-ssh-askpass-${process.pid}.sh`);
      await writeFile(scriptPath, '#!/bin/sh\necho "$MCP_SSH_PASS"\n', { flag: 'wx', mode: 0o700 });
      await chmod(scriptPath, 0o700);
    }
    this._askpassScript = scriptPath;

    const cleanup = (): void => {
      try {
        rmSync(dir, { recursive: true, force: true });
      } catch {
        // Already gone, or never written — nothing to clean up.
      }
    };
    process.on('exit', cleanup);
    process.on('SIGINT', () => {
      cleanup();
      process.exit(130);
    });
    process.on('SIGTERM', () => {
      cleanup();
      process.exit(143);
    });

    return scriptPath;
  }

  /** Environment carrying the password, or null when the host uses key auth. */
  async buildSpawnEnv(hostAlias: string): Promise<SpawnEnv | null> {
    const password = await this.getPasswordForHost(hostAlias);
    if (!password) return null;

    // Refuse to use a password out of a world-readable config
    if (this.configParser._configsWithPasswords) {
      for (const configPath of this.configParser._configsWithPasswords) {
        await this.configParser.checkFilePermissions(configPath);
      }
    }

    const askpassScript = await this.getAskpassScript();
    return {
      ...process.env,
      MCP_SSH_PASS: password,
      SSH_ASKPASS: askpassScript,
      // `force` tells OpenSSH to use the askpass helper even without a GUI/TTY.
      // Avoid injecting a fake DISPLAY value here; that's a POSIX/X11 assumption
      // and can break platform-specific behavior, especially on Windows.
      SSH_ASKPASS_REQUIRE: 'force',
    };
  }

  async runRemoteCommand(
    hostAlias: string,
    command: string,
    options: { timeout?: number } = {},
  ): Promise<CommandResult> {
    this._assertSafeHostAlias(hostAlias);
    await this._assertKnownHostAlias(hostAlias);
    // `||`, not `??`: a zero timeout means "not specified" here, as it does in
    // the tool dispatcher. With `??` a caller passing 0 would get an immediate
    // SIGTERM instead of the default.
    const timeout = options.timeout || DEFAULT_TIMEOUT;

    debugLog(`Executing: ssh ${hostAlias} ${command}\n`);

    const passwordEnv = await this.buildSpawnEnv(hostAlias);

    return new Promise<CommandResult>((resolve) => {
      const spawnOptions: SpawnOptions = {
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
        // shell:false is critical: with a shell the args would be re-parsed and
        // metacharacters in `command` could lead to local command injection. We
        // rely on resolveExecutable() to find ssh.exe on Windows, so PATH lookup
        // is not needed here.
        shell: false,
      };
      if (passwordEnv) {
        spawnOptions.env = passwordEnv;
        if (!isWindows) {
          // setsid needed on some systems so SSH uses SSH_ASKPASS instead of tty
          spawnOptions.detached = true;
        }
      }

      const child = this._spawn(
        SSH_BIN,
        [...STRICT_HOST_KEY_CHECKING, '--', hostAlias, command],
        spawnOptions,
      );

      const stdout = new OutputCollector('\n[Output truncated - exceeded 10MB limit]');
      const stderr = new OutputCollector('\n[Stderr truncated - exceeded 10MB limit]');
      let killed = false;

      const timer = setTimeout(() => {
        killed = true;
        child.kill('SIGTERM');
      }, timeout);

      child.stdout?.on('data', (data: Buffer) => { stdout.write(data); });
      child.stderr?.on('data', (data: Buffer) => { stderr.write(data); });

      child.on('close', (code: number | null, signal: NodeJS.Signals | null) => {
        clearTimeout(timer);
        const err = stderr.text();
        if (killed) {
          // Killing the local client is not guaranteed to stop the remote
          // command: that depends on the server and the connection. Say so,
          // rather than let "timed out" read as "stopped".
          resolve({
            stdout: stdout.text(),
            stderr: `${err}\n[Command timed out after ${String(timeout / 1000)} s. The local ssh ` +
              'client was stopped, but the command may still be running on the remote host.]',
            code: 124,
          });
        } else if (code === null) {
          // ssh itself was killed by a signal. That is not success: report it the
          // way a shell would (128 + signal number).
          const signum = signal ? osConstants.signals[signal] : 0;
          resolve({
            stdout: stdout.text(),
            stderr: `${err}\n[ssh was terminated by ${signal ?? 'a signal'}]`,
            code: 128 + signum,
          });
        } else {
          resolve({ stdout: stdout.text(), stderr: err, code });
        }
      });

      child.on('error', (error: Error) => {
        clearTimeout(timer);
        debugLog(`Error executing command on ${hostAlias}: ${error.message}\n`);
        resolve({ stdout: stdout.text(), stderr: error.message, code: 1 });
      });
    });
  }

  async getHostInfo(hostAlias: string): Promise<SafeHostInfo | null> {
    const hosts = await this.configParser.processIncludeDirectives(this.configParser.configPath);
    const host = hosts.find(h => hostMatchesAlias(h, hostAlias));
    if (!host) return null;

    // Never expose the password to the LLM
    const { _password, ...safeHost } = host;
    return _password ? { ...safeHost, passwordAuth: true } : safeHost;
  }

  async checkConnectivity(hostAlias: string): Promise<ConnectivityResult> {
    try {
      const result = await this.runRemoteCommand(hostAlias, 'echo connected');
      const connected = result.code === 0 && result.stdout.trim() === 'connected';

      return {
        connected,
        message: connected ? 'Connection successful' : 'Connection failed',
      };
    } catch (error) {
      const message = errorMessage(error);
      debugLog(`Connectivity error with ${hostAlias}: ${message}\n`);
      return { connected: false, message };
    }
  }

  async uploadFile(
    hostAlias: string,
    localPath: string,
    remotePath: string,
    options: { timeout?: number } = {},
  ): Promise<TransferResult> {
    return this._scp(
      hostAlias,
      localPath,
      local => [local, `${scpHost(hostAlias)}:${remotePath}`],
      `Error uploading file to ${hostAlias}`,
      options,
    );
  }

  async downloadFile(
    hostAlias: string,
    remotePath: string,
    localPath: string,
    options: { timeout?: number } = {},
  ): Promise<TransferResult> {
    return this._scp(
      hostAlias,
      localPath,
      local => [`${scpHost(hostAlias)}:${remotePath}`, local],
      `Error downloading file from ${hostAlias}`,
      options,
      // localPath is the destination here: guard the SSH directory against writes.
      true,
    );
  }

  /**
   * Shared body of uploadFile/downloadFile — they differ only in argument order.
   * The error text goes back to the caller: a bare `success: false` left the
   * model (and the user) guessing between a timeout, a missing file and a
   * refused path.
   */
  private async _scp(
    hostAlias: string,
    localPath: string,
    buildPaths: (local: string) => [string, string],
    errorPrefix: string,
    options: { timeout?: number },
    localPathIsDestination = false,
  ): Promise<TransferResult> {
    // `||` for the same reason as in runRemoteCommand: 0 means "not specified".
    const timeout = options.timeout || DEFAULT_TRANSFER_TIMEOUT;
    try {
      this._assertSafeHostAlias(hostAlias);
      // Validate before the known-host lookup: a remote spec in localPath must
      // be rejected outright, not merely because the alias happens to be unknown.
      const local = this._resolveLocalPath(localPath);
      if (localPathIsDestination) this._assertNotSshDirectory(local);
      await this._assertKnownHostAlias(hostAlias);
      const paths = buildPaths(local);
      debugLog(`Executing: scp ${paths.join(' ')}\n`);

      const passwordEnv = await this.buildSpawnEnv(hostAlias);
      const execOptions: Record<string, unknown> = { timeout, windowsHide: true, shell: false };
      if (passwordEnv) execOptions['env'] = passwordEnv;

      await this._execFileAsync(SCP_BIN, [...STRICT_HOST_KEY_CHECKING, '--', ...paths], execOptions);
      return { success: true };
    } catch (error) {
      const message = transferErrorMessage(error, timeout);
      debugLog(`${errorPrefix}: ${message}\n`);
      return { success: false, error: message };
    }
  }

  async runCommandBatch(
    hostAlias: string,
    commands: string[],
    options: { timeout?: number } = {},
  ): Promise<BatchResult> {
    try {
      const results: CommandResult[] = [];
      let success = true;

      for (const command of commands) {
        // Each command gets the same per-command timeout runRemoteCommand would.
        const result = await this.runRemoteCommand(hostAlias, command, options);
        results.push(result);

        // Keep going on failure — the caller sees every result
        if (result.code !== 0) success = false;
      }

      return { results, success };
    } catch (error) {
      const message = errorMessage(error);
      debugLog(`Error during batch execution on ${hostAlias}: ${message}\n`);
      return {
        results: [{ stdout: '', stderr: message, code: 1 }],
        success: false,
      };
    }
  }
}

/**
 * Resolve a path as far as it exists, so a symlink cannot hide the real target.
 * The final component of a download destination usually does not exist yet, so
 * walk up to the nearest existing ancestor and resolve that.
 */
function realpathish(p: string): string {
  let abs = resolve(p);

  // realpath refuses a symlink whose target does not exist yet, which is exactly
  // the shape that matters here: a link planted at ~/.ssh/<not-yet-created>.
  // Follow the chain by hand first. The hop cap breaks symlink loops.
  for (let hops = 0; hops < MAX_SYMLINK_HOPS; hops++) {
    let target: string;
    try {
      target = readlinkSync(abs);
    } catch {
      break;   // not a symlink (or unreadable) — nothing more to follow
    }
    abs = resolve(dirname(abs), target);
  }

  const segments = abs.split(sep);
  // Longest prefix first. i stops at 2 because the one-segment prefix is the
  // filesystem root, which always resolves and would make the loop pointless.
  for (let i = segments.length; i > 1; i--) {
    try {
      return join(realpathSync(segments.slice(0, i).join(sep)), ...segments.slice(i));
    } catch {
      // This prefix does not exist yet — try a shorter one.
    }
  }
  return abs;   // not even the top-level entry exists
}

/**
 * Render the host part of an scp remote spec.
 *
 * scp splits `host:path` on the FIRST colon, while ssh never splits its
 * destination argument. So an alias the allowlist approved — `a:b`, or a bare
 * IPv6 address — would send scp to a *different* host than the one that was
 * validated. Verified against the real binary: `2001:db8::1:/p` connects to
 * 0.0.7.209, and `a:b:/p` connects to `a`.
 *
 * Brackets pin the host explicitly. They are valid for ordinary names too, so
 * this needs no special case — but `user@` belongs OUTSIDE the bracket:
 * scp reads `[user@host]:/p` as host `host]`.
 */
function scpHost(hostAlias: string): string {
  const at = hostAlias.lastIndexOf('@');
  return at === -1
    ? `[${hostAlias}]`
    : `${hostAlias.slice(0, at + 1)}[${hostAlias.slice(at + 1)}]`;
}

/** "test@ssh-test" -> "ssh-test" */
function stripUserPrefix(hostAlias: string): string {
  const at = hostAlias.lastIndexOf('@');
  return at === -1 ? hostAlias : hostAlias.slice(at + 1);
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Accumulates one output stream up to MAX_OUTPUT_SIZE. Decoding goes through a
 * StringDecoder because pipe chunks split anywhere: a per-chunk toString() turns
 * a multi-byte character that straddles two chunks into two U+FFFD.
 */
class OutputCollector {
  private readonly decoder = new StringDecoder('utf8');
  private value = '';
  private truncated = false;

  constructor(private readonly marker: string) {}

  write(chunk: Buffer): void {
    if (this.value.length < MAX_OUTPUT_SIZE) {
      this.value += this.decoder.write(chunk);
    } else if (!this.truncated) {
      this.truncated = true;
      this.value += this.marker;
    }
  }

  /** The collected text, including any bytes the decoder was still holding. */
  text(): string {
    return this.truncated ? this.value : this.value + this.decoder.end();
  }
}

/**
 * What went wrong in an scp call, in words a user can act on. execFile's own
 * message starts with the full command line; scp's stderr is the useful part.
 */
function transferErrorMessage(error: unknown, timeout: number): string {
  if (error instanceof Error) {
    const exec = error as Error & { killed?: boolean; stderr?: unknown };
    if (exec.killed) {
      return `scp timed out after ${String(timeout / 1000)} s and was stopped. ` +
        'A partial file may be left at the destination. Pass a larger timeout for big files.';
    }
    if (typeof exec.stderr === 'string' && exec.stderr.trim() !== '') {
      return exec.stderr.trim();
    }
  }
  return errorMessage(error);
}
