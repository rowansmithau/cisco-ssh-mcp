import { Client, ConnectConfig } from 'ssh2';
import { EventEmitter } from 'events';
import { createHash } from 'crypto';

interface SSHConnection {
  client: Client;
  stream: any;
  config: ConnectConfig & { host: string };
  connected: boolean;
  lastActivity: Date;
  // Buffer of received data not yet consumed by a pending operation.
  buffer: string;
  // Queue of pending data-consumers. Each returns true once it has consumed
  // enough data to resolve; false means "keep feeding me".
  consumers: Array<(chunk: string) => boolean>;
  // Captured device hostname stem (e.g. "Switch", "RTR-01"). Stored without
  // the trailing #/> or any (config…) submode suffix so the matcher can
  // recognise both base-mode and config-submode prompts on the same device.
  prompt: string | null;
  // Expected host key SHA256 fingerprint ("SHA256:base64..." or hex). If set,
  // the connection is rejected when the server key doesn't match.
  hostFingerprint?: string;
  // Auto-confirm IOS [confirm] / [yes/no] prompts.
  autoConfirm: boolean;
  // Wall-clock connect time (for diagnostics).
  connectedAt: Date;
}

interface ConnectionInfo {
  connectionId: string;
  host: string;
  port: number;
  username: string;
  connected: boolean;
  lastActivity: string;
  connectedAt: string;
  isDefault: boolean;
}

export interface ConnectOptions extends ConnectConfig {
  host: string;
  /**
   * If provided, pin the expected host public key fingerprint. Accepts
   * either "SHA256:<base64>" (OpenSSH style) or a hex SHA256 string.
   * When set, the connection fails if the server's key doesn't match.
   */
  hostFingerprint?: string;
  /**
   * Optional enable secret. After the shell is ready, if the prompt ends
   * in `>` (user EXEC), the manager will send `enable`, respond to the
   * `Password:` challenge with this secret, and re-capture the prompt.
   */
  enableSecret?: string;
  /**
   * Auto-answer y/yes for IOS confirmation prompts (`[confirm]`,
   * `[yes/no]:`, etc.). Defaults to false; when false such prompts are
   * surfaced as a thrown error so the caller can decide.
   */
  autoConfirm?: boolean;
}

// Typed error so callers (and getConnection) can distinguish a dropped
// SSH session from "you never connected".
export class ConnectionLostError extends Error {
  constructor(public connectionId: string, public host?: string) {
    super(`Connection ${connectionId}${host ? ` (${host})` : ''} is no longer connected`);
    this.name = 'ConnectionLostError';
  }
}

export class ConfirmationRequiredError extends Error {
  constructor(public connectionId: string, public prompt: string, public partialOutput: string) {
    super(`Device is waiting on a confirmation prompt: ${prompt.trim()}`);
    this.name = 'ConfirmationRequiredError';
  }
}

// Strip ANSI escape sequences that some devices emit.
const ANSI_RE = /\x1b\[[0-9;?]*[A-Za-z]/g;

// Cisco "--More--" pager prompt. Though we send `terminal length 0` on
// connect, some commands (interactive diagnostics) can still emit it.
const MORE_RE = /--More--/;

// IOS confirmation prompts that don't end in `#`/`>` and would otherwise
// hang waiting for the regular prompt regex to match.
const CONFIRM_RE = /(?:\[confirm\]|\[yes\/no\]:|\[y\/n\]:|\? \[yes\]:|\? \[no\]:|Are you sure\? \[Y\/N\]:|Continue\? \[yes\/no\]:|Destination filename \[[^\]]+\]\?)\s*$/i;

// `write memory` async completion markers.
const SAVE_DONE_RE = /\[OK\]|\[FAIL\]/i;

// Regex escaping helper.
function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// Derive the hostname stem from a captured prompt. e.g. "sw-2960#" -> "sw-2960",
// "sw-2960(config-if)#" -> "sw-2960", "Switch>" -> "Switch".
function hostnameFromPrompt(prompt: string): string {
  return prompt.replace(/\([^)]*\)?[#>]?\s*$/, '').replace(/[#>]\s*$/, '');
}

/**
 * Build a regex that matches the device prompt at the end of the buffer's
 * *last line*. Accepts the base prompt plus any IOS configuration submode
 * suffix: `host#`, `host>`, `host(config)#`, `host(config-if)#`,
 * `host(config-line)#`, `host(config-vlan)#`, `host(config-router)#`, etc.
 *
 * The matcher is anchored to a newline boundary on one side and end-of-string
 * on the other so it only fires when the device is genuinely idle at a prompt,
 * not when output happens to contain a `#` mid-stream.
 *
 * `hostname` is null when we haven't captured the prompt yet (initial login);
 * in that case we use a generic shape that still requires the submode-or-bare
 * structure.
 */
function buildPromptMatcher(hostname: string | null): RegExp {
  if (hostname) {
    const h = escapeRegex(hostname);
    // host(config…)# | host# | host>
    return new RegExp(`(?:^|\\n)${h}(?:\\([\\w\\-]+\\))?[#>]\\s*$`);
  }
  // Fallback during initial login: any non-whitespace stem optionally
  // followed by (config…) and ending in # or >.
  return /(?:^|\n)[\w\-.]{1,64}(?:\([\w\-]+\))?[#>]\s*$/;
}

// IOS error markers (`% Invalid input detected`, `% Incomplete command`,
// `% Ambiguous command`, etc.). Anchored to start-of-line.
const IOS_ERROR_RE = /^\s*%\s/m;

// Fold ASCII control characters that IOS's command-line editor emits when
// it redraws long lines: destructive backspace (\b / \x08) and bare CRs.
// This is run on output before prompt matching so the captured prompt
// isn't surrounded by editor noise.
export function foldControlChars(s: string): string {
  // Strip ANSI escapes first.
  let out = s.replace(ANSI_RE, '');
  // Normalise CRLF.
  out = out.replace(/\r\n/g, '\n');
  // Apply destructive backspace: each \b deletes the preceding char if any.
  // Loop until stable to handle runs like `xxx\b\b\b`.
  // Cap iterations to avoid pathological inputs.
  for (let i = 0; i < 64; i++) {
    const next = out.replace(/[^\b\n]\x08/g, '');
    if (next === out) break;
    out = next;
  }
  // Drop leading backspaces that have nothing to delete.
  out = out.replace(/\x08+/g, '');
  // Bare CR (not followed by LF, after CRLF normalisation) means "carriage
  // return to start of line and overwrite". For our purposes treat as \n.
  out = out.replace(/\r/g, '\n');
  return out;
}

// Compute OpenSSH-style SHA256 fingerprint from a raw key buffer.
function sha256Fingerprint(key: Buffer): { sha256b64: string; sha256hex: string } {
  const digest = createHash('sha256').update(key).digest();
  // Base64 without padding, matching `ssh-keygen -l -E sha256` output.
  const b64 = digest.toString('base64').replace(/=+$/, '');
  return { sha256b64: `SHA256:${b64}`, sha256hex: digest.toString('hex') };
}

export class SSHManager extends EventEmitter {
  private connections: Map<string, SSHConnection> = new Map();
  private defaultConnectionId: string | null = null;

  constructor() {
    super();
  }

  async connect(
    connectionId: string,
    options: ConnectOptions
  ): Promise<string> {
    // Disconnect existing connection if it exists
    if (this.connections.has(connectionId)) {
      await this.disconnect(connectionId);
    }

    const { hostFingerprint, enableSecret, autoConfirm, ...config } = options;

    return new Promise((resolve, reject) => {
      const client = new Client();
      const connection: SSHConnection = {
        client,
        stream: null,
        config,
        connected: false,
        lastActivity: new Date(),
        buffer: '',
        consumers: [],
        prompt: null,
        hostFingerprint,
        autoConfirm: autoConfirm ?? false,
        connectedAt: new Date(),
      };

      let settled = false;
      const settleReject = (err: Error) => {
        if (settled) return;
        settled = true;
        try { client.end(); } catch { /* ignore */ }
        reject(err);
      };
      const settleResolve = (value: string) => {
        if (settled) return;
        settled = true;
        resolve(value);
      };

      client.on('ready', () => {
        // Create a shell for interactive commands
        client.shell((err, stream) => {
          if (err) {
            settleReject(new Error(`Failed to create shell: ${err.message}`));
            return;
          }

          connection.stream = stream;
          connection.connected = true;
          connection.lastActivity = new Date();

          // Single persistent data pump. All command operations register a
          // consumer rather than adding their own data listener; this avoids
          // listener leaks and the `removeAllListeners('data')` race.
          // We fold control chars (\b backspace runs, ANSI escapes, bare CR)
          // here so every consumer sees a clean buffer.
          stream.on('data', (data: Buffer) => {
            connection.buffer = foldControlChars(connection.buffer + data.toString());
            connection.lastActivity = new Date();
            this.drainConsumers(connection);
          });

          stream.on('close', () => {
            connection.connected = false;
          });

          this.connections.set(connectionId, connection);

          if (!this.defaultConnectionId) {
            this.defaultConnectionId = connectionId;
          }

          // Wait for initial prompt, capture it, optionally enable, then
          // disable pagination and fetch device info.
          this.captureInitialPrompt(connection, 5000)
            .then(async () => {
              try {
                // If we're at user EXEC (`>`) and an enable secret was
                // supplied, escalate to privileged EXEC.
                // After login we may be in user EXEC. captureInitialPrompt
                // has already stored the hostname stem; we infer mode from
                // the buffer the next time we observe it, but a simpler
                // heuristic suffices: peek at the last buffer the capture
                // saw via a tiny no-op command. We just call enable() and
                // let it short-circuit if already privileged.
                if (enableSecret) {
                  await this.enable(connectionId, enableSecret).catch(() => {});
                }
                // Disable pagination and line wrapping so long `show` output
                // doesn't hang on "--More--" or get line-wrapped weirdly.
                await this.executeCommand('terminal length 0', connectionId, 5000).catch(() => {});
                await this.executeCommand('terminal width 0', connectionId, 5000).catch(() => {});
                const deviceInfo = await this.getDeviceInfo(connectionId);
                settleResolve(deviceInfo);
              } catch {
                settleResolve('Connected successfully (device info unavailable)');
              }
            })
            .catch(() => {
              settleResolve('Connected successfully');
            });
        });
      });

      client.on('error', (err) => {
        settleReject(new Error(`SSH connection failed: ${err.message}`));
      });

      client.on('end', () => {
        this.handleDisconnectCleanup(connectionId);
      });
      client.on('close', () => {
        this.handleDisconnectCleanup(connectionId);
      });

      // Host key verification: if the caller pinned a fingerprint, enforce it.
      // Otherwise, ssh2 accepts any key (trust-on-first-use). We surface the
      // observed fingerprint via an event so callers can log / pin it.
      const hostVerifier = (key: Buffer): boolean => {
        const { sha256b64, sha256hex } = sha256Fingerprint(key);
        this.emit('hostkey', { connectionId, host: options.host, sha256: sha256b64, sha256hex });
        if (!hostFingerprint) return true; // TOFU
        const expected = hostFingerprint.trim();
        if (expected === sha256b64) return true;
        if (expected.toLowerCase() === sha256hex.toLowerCase()) return true;
        // Accept bare base64 without the "SHA256:" prefix as a convenience.
        if (expected === sha256b64.replace(/^SHA256:/, '')) return true;
        return false;
      };

      // Allow legacy algorithms for old Cisco IOS images (e.g. group1/group14-sha1, hmac-sha1, 3des-cbc).
      const legacyConfig: ConnectConfig = {
        ...config,
        hostVerifier: hostVerifier as any,
        // Keep the SSH session alive across IOS exec-timeout windows.
        // 30s interval with 3 missed -> drop after ~90s of silence.
        keepaliveInterval: config.keepaliveInterval ?? 30_000,
        keepaliveCountMax: config.keepaliveCountMax ?? 3,
        algorithms: {
          kex: [
            'curve25519-sha256',
            'curve25519-sha256@libssh.org',
            'ecdh-sha2-nistp256',
            'ecdh-sha2-nistp384',
            'ecdh-sha2-nistp521',
            'diffie-hellman-group-exchange-sha256',
            'diffie-hellman-group14-sha256' as any,
            'diffie-hellman-group14-sha1',
            'diffie-hellman-group1-sha1' as any,
            'diffie-hellman-group-exchange-sha1' as any,
          ] as any,
          serverHostKey: [
            'ssh-ed25519',
            'ecdsa-sha2-nistp256',
            'ecdsa-sha2-nistp384',
            'ecdsa-sha2-nistp521',
            'rsa-sha2-512',
            'rsa-sha2-256',
            'ssh-rsa',
          ],
          cipher: [
            'aes128-ctr','aes192-ctr','aes256-ctr',
            'aes128-gcm','aes128-gcm@openssh.com',
            'aes256-gcm','aes256-gcm@openssh.com',
            'aes128-cbc','aes192-cbc','aes256-cbc',
            '3des-cbc' as any,
          ] as any,
          hmac: [
            'hmac-sha2-256','hmac-sha2-512',
            'hmac-sha1','hmac-sha1-96' as any,
          ] as any,
        },
      };
      client.connect(legacyConfig);
    });
  }

  async disconnect(connectionId?: string): Promise<void> {
    const id = connectionId || this.defaultConnectionId;
    if (!id) {
      throw new Error('No connection specified and no default connection available');
    }

    const connection = this.connections.get(id);
    if (!connection) {
      throw new Error(`Connection ${id} not found`);
    }

    if (connection.stream) {
      try { connection.stream.end(); } catch { /* ignore */ }
    }
    try { connection.client.end(); } catch { /* ignore */ }
    this.handleDisconnectCleanup(id);
  }

  // Centralised cleanup used by both explicit disconnect() and the
  // client's 'end'/'close' events. Safe to call multiple times.
  private handleDisconnectCleanup(id: string): void {
    const conn = this.connections.get(id);
    if (conn) {
      // Reject any pending consumers so callers don't hang.
      for (const consumer of conn.consumers) {
        try { consumer(''); } catch { /* ignore */ }
      }
      conn.consumers = [];
      conn.connected = false;
    }
    this.connections.delete(id);
    if (this.defaultConnectionId === id) {
      const nextKey = this.connections.keys().next().value;
      this.defaultConnectionId = this.connections.size > 0 ? (nextKey ?? null) : null;
    }
  }

  async executeCommand(
    command: string,
    connectionId?: string,
    timeout: number = 10000
  ): Promise<string> {
    const connection = this.getConnection(connectionId);
    const stream = connection.stream;

    // Clear any buffered junk before sending a new command so we don't
    // confuse the previous command's trailing prompt with the new one's.
    connection.buffer = '';

    const promptHost = connection.prompt;
    const promptMatcher = buildPromptMatcher(promptHost);

    return new Promise((resolve, reject) => {
      let confirmHit: string | null = null;
      const result = this.waitForData(
        connection,
        (buf) => {
          // Auto-answer "--More--" pager just in case terminal length 0 didn't stick.
          if (MORE_RE.test(buf)) {
            try { stream.write(' '); } catch { /* ignore */ }
          }
          // IOS confirmation prompts (`[confirm]`, `[yes/no]:`, etc.) don't
          // end in `#`/`>`. If autoConfirm is on, answer with a newline (for
          // `[confirm]`) or "yes\n" (for yes/no). Otherwise, surface to caller.
          const last = buf.split('\n').pop() || '';
          if (CONFIRM_RE.test(last)) {
            if (connection.autoConfirm) {
              try {
                if (/yes\/no|y\/n/i.test(last)) stream.write('yes\n');
                else stream.write('\n');
              } catch { /* ignore */ }
              return false; // keep waiting for the real prompt
            }
            confirmHit = last;
            return true; // resolve early; we'll throw below
          }
          return promptMatcher.test(buf);
        },
        timeout,
        `Command timeout after ${timeout}ms`
      );

      stream.write(command + '\n');
      connection.lastActivity = new Date();

      result.then((output) => {
        if (confirmHit) {
          reject(new ConfirmationRequiredError(
            this.connectionIdFor(connection) ?? '?',
            confirmHit,
            this.cleanOutput(output, command, promptHost)
          ));
          return;
        }
        resolve(this.cleanOutput(output, command, promptHost));
      }).catch(reject);
    });
  }

  // Reverse-lookup helper: given a connection object, find its id.
  private connectionIdFor(conn: SSHConnection): string | null {
    for (const [id, c] of this.connections) {
      if (c === conn) return id;
    }
    return null;
  }

  /**
   * Send `enable` and respond to the `Password:` challenge. After this,
   * the prompt should transition from `host>` to `host#`. We re-capture
   * the prompt so subsequent matchers use the new value.
   */
  private async enable(connectionId: string, secret: string): Promise<void> {
    const connection = this.getConnection(connectionId);
    const stream = connection.stream;
    connection.buffer = '';

    // Build a matcher that handles both the privileged-EXEC prompt and a
    // Password: challenge.
    const privPrompt = buildPromptMatcher(connection.prompt);
    stream.write('enable\n');
    const out = await this.waitForData(
      connection,
      (buf) => /Password:\s*$/i.test(buf) || privPrompt.test(buf),
      5000,
      'Timeout waiting for enable response'
    );
    if (/Password:\s*$/i.test(out)) {
      connection.buffer = '';
      stream.write(secret + '\n');
      await this.waitForData(
        connection,
        (buf) => privPrompt.test(buf),
        5000,
        'Timeout after sending enable secret'
      );
    }
    await this.recapturePrompt(connection, 5000).catch(() => {});
  }

  /**
   * Re-observe the device prompt and update `connection.prompt`. Used after
   * operations that may change the prompt (`hostname`, `enable`, `disable`).
   */
  private async recapturePrompt(connection: SSHConnection, timeout: number): Promise<void> {
    const promptCapture = /(?:^|\n)([\w\-.]{1,64})(?:\([\w\-]+\))?[#>]\s*$/;
    connection.buffer = '';
    connection.stream.write('\n');
    const out = await this.waitForData(
      connection,
      (buf) => promptCapture.test(buf),
      timeout,
      'Timeout re-capturing prompt'
    );
    const m = out.match(promptCapture);
    if (m) connection.prompt = m[1];
  }

  async configureDevice(
    commands: string[],
    connectionId?: string,
    save: boolean = false
  ): Promise<string> {
    const connection = this.getConnection(connectionId);
    let output = '';
    const errors: string[] = [];

    const run = async (cmd: string) => {
      const out = await this.executeCommand(cmd, connectionId);
      output += out + '\n';
      // Detect IOS error markers. `%` at column 0 is the usual marker
      // (e.g. "% Invalid input detected at '^' marker.").
      if (/^\s*%/m.test(out)) {
        errors.push(`Command '${cmd}' reported an error:\n${out.trim()}`);
      }
      return out;
    };

    // Commands that change the prompt and require us to re-observe it
    // afterwards. `hostname` is the obvious one; `enable`/`disable` shift
    // between user/privileged EXEC.
    const promptChangingRe = /^\s*(?:hostname|no\s+hostname|enable|disable)\b/i;

    await run('configure terminal');

    for (const command of commands) {
      await run(command);
    }

    // `end` returns us to privileged EXEC from any nested config context,
    // unlike `exit` which only pops one level.
    await run('end');

    // If any of the commands altered the prompt (most commonly `hostname`),
    // re-capture so the next `executeCommand` matches against the new prompt.
    if (commands.some((c) => promptChangingRe.test(c))) {
      await this.recapturePrompt(connection, 5000).catch(() => {});
    }

    if (save) {
      // `write memory` returns the next prompt before the device finishes
      // writing config. We must wait for [OK] / [FAIL] explicitly to avoid
      // leaking the trailing async output into the next command's response.
      const stream = connection.stream;
      connection.buffer = '';
      const promptMatcher = buildPromptMatcher(connection.prompt);
      stream.write('write memory\n');
      // Stage 1: wait for [OK] / [FAIL].
      const stage1 = await this.waitForData(
        connection,
        (buf) => SAVE_DONE_RE.test(buf),
        15000,
        'Timeout waiting for save completion ([OK]/[FAIL])'
      );
      output += this.cleanOutput(stage1, 'write memory', connection.prompt) + '\n';
      if (/\[FAIL\]/i.test(stage1)) {
        errors.push(`'write memory' returned [FAIL]:\n${stage1.trim()}`);
      }
      // Stage 2: drain the trailing prompt so it isn't leaked to the next call.
      // The buffer was cleared by waitForData; we just wait for the prompt.
      await this.waitForData(
        connection,
        (buf) => promptMatcher.test(buf),
        5000,
        'Timeout waiting for prompt after save'
      ).catch(() => { /* best-effort drain */ });
    }

    // Track but still return accumulated output; surface errors via thrown exception
    // so the MCP caller actually knows something went wrong.
    if (errors.length > 0) {
      const err = new Error(
        `Configuration completed with ${errors.length} error(s):\n${errors.join('\n\n')}\n\nFull output:\n${output}`
      );
      (err as any).output = output;
      throw err;
    }

    return output;
  }

  async executeShowCommand(
    command: string,
    connectionId?: string,
    parseOutput: boolean = false
  ): Promise<string> {
    const output = await this.executeCommand(command, connectionId);

    if (parseOutput) {
      return this.parseShowOutput(command, output);
    }

    return output;
  }

  async sendRaw(
    text: string,
    connectionId?: string,
    waitForPrompt: boolean = true
  ): Promise<string> {
    const connection = this.getConnection(connectionId);
    const stream = connection.stream;

    if (!waitForPrompt) {
      stream.write(text);
      connection.lastActivity = new Date();
      return 'Text sent (no response waited)';
    }

    connection.buffer = '';
    const promptMatcher = buildPromptMatcher(connection.prompt);

    const result = this.waitForData(
      connection,
      (buf) => promptMatcher.test(buf),
      10000,
      'Timeout waiting for response'
    );

    stream.write(text);
    connection.lastActivity = new Date();
    return result;
  }

  listConnections(): ConnectionInfo[] {
    return Array.from(this.connections.entries()).map(([id, conn]) => ({
      connectionId: id,
      host: conn.config.host,
      port: conn.config.port || 22,
      username: conn.config.username || 'unknown',
      connected: conn.connected,
      lastActivity: conn.lastActivity.toISOString(),
      connectedAt: conn.connectedAt.toISOString(),
      isDefault: this.defaultConnectionId === id,
    }));
  }

  /**
   * Disconnect every active connection. Called from process signal handlers
   * to ensure IOS sees a clean SSH `exit` rather than leaving stale VTYs
   * allocated until exec-timeout fires.
   */
  async disconnectAll(): Promise<void> {
    const ids = Array.from(this.connections.keys());
    await Promise.allSettled(ids.map((id) => this.disconnect(id)));
  }

  private getConnection(connectionId?: string): SSHConnection {
    const id = connectionId || this.defaultConnectionId;
    if (!id) {
      throw new Error('No connection specified and no default connection available');
    }

    const connection = this.connections.get(id);
    if (!connection) {
      throw new Error(`Connection ${id} not found`);
    }

    // Detect a dropped underlying socket. `client._sock` is undocumented but
    // stable on ssh2; we also rely on our own `connected` flag flipped by
    // 'end'/'close' handlers.
    const sock: any = (connection.client as any)._sock;
    const sockDead = !sock || sock.destroyed || sock.readable === false;
    if (!connection.connected || sockDead) {
      // Mark and clean so future calls don't keep hitting this branch.
      this.handleDisconnectCleanup(id);
      throw new ConnectionLostError(id, connection.config.host);
    }

    return connection;
  }

  // Register a consumer that sees the current buffer plus any future data
  // until `done(buf)` returns true (resolve) or the timeout fires (reject).
  // This replaces the old per-call `stream.on('data', …)` pattern so we
  // have exactly one data listener for the lifetime of the connection.
  private waitForData(
    connection: SSHConnection,
    done: (buf: string) => boolean,
    timeoutMs: number,
    timeoutMessage: string
  ): Promise<string> {
    return new Promise((resolve, reject) => {
      let settled = false;
      const timeoutHandle = setTimeout(() => {
        if (settled) return;
        settled = true;
        // Remove this consumer from the queue.
        const i = connection.consumers.indexOf(consumer);
        if (i >= 0) connection.consumers.splice(i, 1);
        reject(new Error(timeoutMessage));
      }, timeoutMs);

      const consumer = (_chunk: string): boolean => {
        if (settled) return true;
        if (!connection.connected && connection.buffer.length === 0) {
          settled = true;
          clearTimeout(timeoutHandle);
          reject(new Error('Connection closed before response received'));
          return true;
        }
        if (done(connection.buffer)) {
          settled = true;
          clearTimeout(timeoutHandle);
          const out = connection.buffer;
          connection.buffer = '';
          resolve(out);
          return true;
        }
        return false;
      };

      connection.consumers.push(consumer);
      // Kick the consumer once in case data already sitting in the buffer
      // is sufficient to satisfy the predicate.
      this.drainConsumers(connection);
    });
  }

  private drainConsumers(connection: SSHConnection): void {
    // Feed current buffer to the first consumer; when it's satisfied it
    // resolves and is removed, then the next one gets a turn. In practice
    // we only ever have one consumer at a time (commands are serialised
    // per-connection), but this keeps things safe.
    while (connection.consumers.length > 0) {
      const consumer = connection.consumers[0];
      const consumed = consumer(connection.buffer);
      if (!consumed) break;
      connection.consumers.shift();
    }
  }

  // Wait for the initial post-login prompt and capture its literal text
  // (e.g. "Switch#") so later operations can match it exactly. This avoids
  // the false-positive prompt detection that happens when `show` output
  // contains a line ending in `#` or `>`.
  private async captureInitialPrompt(connection: SSHConnection, timeout: number): Promise<void> {
    // Match the trailing prompt token, allowing an optional (config…) submode
    // suffix so we don't get confused if the device lands somewhere unusual.
    const promptCapture = /(?:^|\n)([\w\-.]{1,64})(?:\([\w\-]+\))?[#>]\s*$/;
    await this.waitForData(
      connection,
      (buf) => promptCapture.test(buf),
      timeout,
      'Timeout waiting for prompt'
    );
    // The buffer was cleared by waitForData; re-derive prompt from the last
    // line we actually saw. We can't do this post-hoc since the buffer is
    // empty now, so re-run capture by sending a bare newline and reading.
    connection.stream.write('\n');
    const out = await this.waitForData(
      connection,
      (buf) => promptCapture.test(buf),
      timeout,
      'Timeout waiting for prompt'
    );
    const m = out.match(promptCapture);
    if (m) {
      // Store the hostname stem (sans `#`/`>` and any submode parens) so the
      // matcher can recognise both base and config-submode prompts.
      connection.prompt = m[1];
    }
  }

  private async getDeviceInfo(connectionId: string): Promise<string> {
    try {
      const version = await this.executeCommand('show version', connectionId, 5000);
      const lines = version.split('\n');
      const versionLine = lines.find(line => line.includes('Version')) || 'Version info not found';
      // The captured prompt is the hostname stem (no trailing # or >).
      const conn = this.connections.get(connectionId);
      const hostname = conn?.prompt ?? 'Unknown';
      return `Hostname: ${hostname}, ${versionLine.trim()}`;
    } catch {
      return 'Device info unavailable';
    }
  }

  // Strip the echoed command (first occurrence) and the trailing prompt
  // line, without dropping legitimate output lines that merely contain
  // the command text or end with `#`/`>`. Handles both base prompts
  // (`host#`, `host>`) and config submodes (`host(config)#`, etc.).
  private cleanOutput(output: string, command: string, hostname: string | null): string {
    let text = output.replace(ANSI_RE, '');
    text = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
    const lines = text.split('\n');

    const cmd = command.trim();
    // A line is a "prompt-with-echo" if it ends with the command and starts
    // with something that looks like our device prompt. e.g.
    //   "sw-2960(config)#hostname sw-2960"
    //   "sw-2960#show clock"
    const promptEchoRe = hostname
      ? new RegExp(`^${escapeRegex(hostname)}(?:\\([\\w\\-]+\\))?[#>]\\s*${escapeRegex(cmd)}\\s*$`)
      : new RegExp(`^[\\w\\-.]{1,64}(?:\\([\\w\\-]+\\))?[#>]\\s*${escapeRegex(cmd)}\\s*$`);

    // Strip up to the first non-echo, non-blank line. We allow the echo to
    // appear after some leading blank/whitespace lines because IOS sometimes
    // emits a CR + space padding before re-echoing.
    while (lines.length > 0) {
      const first = lines[0].trim();
      if (first === '') { lines.shift(); continue; }
      if (first === cmd) { lines.shift(); break; }
      if (promptEchoRe.test(first)) { lines.shift(); break; }
      // Tolerate a trailing-only-prompt-then-echo split across two lines.
      if (hostname && new RegExp(`^${escapeRegex(hostname)}(?:\\([\\w\\-]+\\))?[#>]\\s*$`).test(first)
          && lines[1]?.trim() === cmd) {
        lines.shift(); lines.shift(); break;
      }
      break;
    }

    // Drop a trailing prompt-only line (base or submode).
    const promptLineRe = hostname
      ? new RegExp(`^${escapeRegex(hostname)}(?:\\([\\w\\-]+\\))?[#>]$`)
      : /^[\w\-.]{1,64}(?:\([\w\-]+\))?[#>]$/;
    while (lines.length > 0) {
      const last = lines[lines.length - 1].trim();
      if (last === '') { lines.pop(); continue; }
      if (promptLineRe.test(last)) { lines.pop(); continue; }
      break;
    }

    return lines.join('\n').trim();
  }

  private parseShowOutput(command: string, output: string): string {
    if (command.includes('show ip interface brief')) {
      return this.parseInterfaceBrief(output);
    } else if (command.includes('show ip route')) {
      return this.parseRouteTable(output);
    } else if (command.includes('show version')) {
      return this.parseVersion(output);
    }
    return output;
  }

  private parseInterfaceBrief(output: string): string {
    try {
      const lines = output.split('\n');
      const interfaces: any[] = [];
      // Find the header row and only parse lines after it, instead of the
      // fragile `!line.includes('Interface')` check which mis-fires on any
      // description containing the word "Interface".
      let headerSeen = false;
      for (const rawLine of lines) {
        const line = rawLine.trimEnd();
        if (!headerSeen) {
          if (/^Interface\s+IP-Address\b/i.test(line.trim())) {
            headerSeen = true;
          }
          continue;
        }
        if (line.trim() === '') continue;
        const match = line.match(/^(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.+)$/);
        if (match) {
          interfaces.push({
            interface: match[1],
            ipAddress: match[2],
            ok: match[3],
            method: match[4],
            status: match[5],
            protocol: match[6].trim(),
          });
        }
      }
      return JSON.stringify(interfaces, null, 2);
    } catch {
      return output;
    }
  }

  private parseRouteTable(output: string): string {
    try {
      const lines = output.split('\n');
      const routes: any[] = [];

      // Codes per Cisco IOS: L, C, S, R, M, B, D, EX, O, IA, N1, N2, E1, E2,
      // i, su, L1, L2, ia, *, U, o, P, H, l, a, +, %, p, H. We accept a
      // letter/star/plus token (1-3 chars) followed by whitespace.
      const routeRe = /^([A-Za-z*+%][A-Za-z0-9*]{0,3})\s+(\S+)(?:\s+\[([^\]]+)\]\s+via\s+(\S+))?(?:.*?(?:via\s+(\S+)))?/;
      const directRe = /^([LC])\s+(\S+)\s+is directly connected,\s+(\S+)/;

      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line) continue;

        const direct = line.match(directRe);
        if (direct) {
          routes.push({
            code: direct[1],
            network: direct[2],
            directlyConnected: true,
            interface: direct[3],
          });
          continue;
        }

        const m = line.match(routeRe);
        if (m && (m[3] || m[4] || m[5])) {
          routes.push({
            code: m[1],
            network: m[2],
            adminDistance: m[3] || null,
            nextHop: m[4] || m[5] || null,
          });
        }
      }

      return JSON.stringify(routes, null, 2);
    } catch {
      return output;
    }
  }

  private parseVersion(output: string): string {
    try {
      const version = {
        ios: '',
        hostname: '',
        uptime: '',
        model: '',
        serial: '',
        memory: ''
      };

      const lines = output.split('\n');
      for (const line of lines) {
        if (line.includes('IOS')) {
          version.ios = line.trim();
        } else if (line.includes('uptime is')) {
          version.uptime = line.trim();
        } else if (line.includes('Model number')) {
          version.model = line.trim();
        } else if (line.includes('System serial number')) {
          version.serial = line.trim();
        }
      }

      return JSON.stringify(version, null, 2);
    } catch {
      return output;
    }
  }
}
