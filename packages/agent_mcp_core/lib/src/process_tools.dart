import 'dart:async';
import 'dart:collection';
import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'config.dart';
import 'encoding_utils.dart';
import 'logging_utils.dart';
import 'privileged_exec.dart';
import 'tool_types.dart';

/// Attaches spawned Windows child processes to a Kernel32 Job Object configured
/// with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (0x2000), ensuring zero orphan
/// background processes or dangling `cloudflared` daemons if the host exits.
class Win32ProcessJobGuard {
  static final Win32ProcessJobGuard instance = Win32ProcessJobGuard._();

  int _jobHandle = 0;
  bool _initialized = false;
  int Function(int, int, int)? _openProcess;
  int Function(int, int)? _assignToJob;
  int Function(int)? _closeHandle;

  Win32ProcessJobGuard._();

  void attachPid(int pid) {
    if (!Platform.isWindows || pid <= 0) return;
    try {
      _ensureInitialized();
      if (_jobHandle == 0 ||
          _openProcess == null ||
          _assignToJob == null ||
          _closeHandle == null) {
        return;
      }
      // PROCESS_SET_QUOTA (0x0100) | PROCESS_TERMINATE (0x0001)
      final hProc = _openProcess!(0x0101, 0, pid);
      if (hProc != 0) {
        _assignToJob!(_jobHandle, hProc);
        _closeHandle!(hProc);
      }
    } catch (_) {}
  }

  void _ensureInitialized() {
    if (_initialized) return;
    _initialized = true;
    try {
      final kernel32 = ffi.DynamicLibrary.open('kernel32.dll');
      final createJob = kernel32.lookupFunction<
          ffi.IntPtr Function(ffi.Pointer<ffi.Void>, ffi.Pointer<Utf16>),
          int Function(ffi.Pointer<ffi.Void>, ffi.Pointer<Utf16>)>(
        'CreateJobObjectW',
      );
      final setInfo = kernel32.lookupFunction<
          ffi.Int32 Function(
              ffi.IntPtr, ffi.Int32, ffi.Pointer<ffi.Uint8>, ffi.Uint32),
          int Function(int, int, ffi.Pointer<ffi.Uint8>, int)>(
        'SetInformationJobObject',
      );
      _openProcess = kernel32.lookupFunction<
          ffi.IntPtr Function(ffi.Uint32, ffi.Int32, ffi.Uint32),
          int Function(int, int, int)>('OpenProcess');
      _assignToJob = kernel32.lookupFunction<
          ffi.Int32 Function(ffi.IntPtr, ffi.IntPtr),
          int Function(int, int)>('AssignProcessToJobObject');
      _closeHandle = kernel32.lookupFunction<
          ffi.Int32 Function(ffi.IntPtr), int Function(int)>('CloseHandle');

      final hJob = createJob(ffi.nullptr, ffi.nullptr);
      if (hJob == 0) return;

      const structSize = 144;
      final buf = calloc<ffi.Uint8>(structSize);
      try {
        // Pure JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (0x2000) without BREAKAWAY_OK
        // so spawned child/grandchild trees (e.g. cmd.exe -> python.exe) cannot
        // escape the Job Object and survive as orphan processes on crash/restart.
        final flagsPtr = ffi.Pointer<ffi.Uint32>.fromAddress(buf.address + 16);
        flagsPtr.value = 0x00002000;
        final ok = setInfo(hJob, 9, buf, structSize);
        if (ok != 0) {
          _jobHandle = hJob;
        }
      } finally {
        calloc.free(buf);
      }
    } catch (_) {}
  }
}

class ManagedProcess {
  final String processId;
  final String command;
  final String cwd;
  final Process? proc;
  final int pid;
  final bool isPrivileged;
  final DateTime startedAt;
  final ListQueue<String> lines = ListQueue<String>(5000);
  final Completer<int> exitCompleter = Completer<int>();
  int? exitCodeValue;
  DateTime? endedAt;
  int totalLinesEmitted = 0;
  final List<Completer<void>> _activityWaiters = [];

  ManagedProcess({
    required this.processId,
    required this.command,
    required this.cwd,
    required this.proc,
    required this.pid,
    required this.startedAt,
    this.isPrivileged = false,
  });

  bool get isRunning => exitCodeValue == null;

  /// Starting 0-based index of the oldest line still retained in [lines].
  int get bufferStartIndex => max(0, totalLinesEmitted - lines.length);

  static const int maxLineChars = 4096;

  void _notifyActivity() {
    if (_activityWaiters.isEmpty) return;
    final list = List<Completer<void>>.from(_activityWaiters);
    _activityWaiters.clear();
    for (final c in list) {
      if (!c.isCompleted) c.complete();
    }
  }

  /// Waits up to [timeout] for either new output beyond [knownTotalLines] or exit.
  Future<void> waitForNewOutputOrExit(
    int knownTotalLines,
    Duration timeout,
  ) async {
    if (!isRunning || totalLinesEmitted > knownTotalLines) return;
    final c = Completer<void>();
    _activityWaiters.add(c);
    try {
      await Future.any([c.future, exitCompleter.future]).timeout(timeout);
    } catch (_) {
    } finally {
      _activityWaiters.remove(c);
    }
  }

  void appendChunk(String decodedText, {bool isStderr = false}) {
    final cleaned = stripAnsiAndControlNoise(decodedText);
    final split = cleaned.replaceAll('\r\n', '\n').split('\n');
    var added = false;
    for (var i = 0; i < split.length; i++) {
      var line = split[i];
      if (i == split.length - 1 && line.isEmpty) continue;
      if (line.length > maxLineChars) {
        line =
            '${line.substring(0, maxLineChars)}... [line truncated, ${line.length} chars]';
      }
      if (isStderr && line.isNotEmpty) {
        line = '[stderr] $line';
      }
      if (lines.length >= 5000) lines.removeFirst();
      lines.addLast(line);
      totalLinesEmitted++;
      added = true;
    }
    if (added) _notifyActivity();
  }
}

final List<(RegExp, String)> _kDefaultDangerousCommandRules = [
  (
    RegExp(
      r'(^|[;&|]\s*)(format\s+[a-zA-Z]:|diskpart\b|bcdedit\b|cipher\s+/w|mkfs(\.[a-z0-9]+)?\b)',
      caseSensitive: false,
    ),
    'destructive disk/filesystem command',
  ),
  (
    RegExp(r'\bdd\s+if=.*\bof=/dev/', caseSensitive: false),
    'raw block device overwrite',
  ),
  (
    RegExp(
      r'\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s+(/|\~|/home|/Users|[a-zA-Z]:[\\/])(\s|$)',
      caseSensitive: false,
    ),
    'recursive delete targeting root or user home',
  ),
  (
    RegExp(
      r'\b(Remove-Item|ri|del|rm)\b[^\n]*-Recurse\b[^\n]*([a-zA-Z]:\\["' "'" r']?(\s|$)|\\\*|\$HOME\b|\$env:USERPROFILE\b)',
      caseSensitive: false,
    ),
    'recursive PowerShell deletion targeting drive root or user profile',
  ),
  (
    RegExp(
      r'\b(rd|rmdir)\s+/s(\s+/q)?\s+["' "'" r']?[a-zA-Z]:\\["' "'" r']?(\s|$)',
      caseSensitive: false,
    ),
    'recursive directory wipe targeting drive root',
  ),
  (
    RegExp(
      r'\breg(\.exe)?\s+delete\s+HK(LM|CU|CR|U|CC)\\',
      caseSensitive: false,
    ),
    'Windows Registry deletion',
  ),
  (
    RegExp(
      r'\b(curl|wget|iwr|Invoke-WebRequest|Invoke-RestMethod)\b[^\n]*\|\s*(sh|bash|zsh|pwsh|powershell|iex|Invoke-Expression)\b',
      caseSensitive: false,
    ),
    'remote download piped directly into shell execution',
  ),
  (
    RegExp(
      r'\b(powershell|pwsh)(\.exe)?\b[^\n]*\s+-(e|ec|enc|encodedcommand)\b',
      caseSensitive: false,
    ),
    'obfuscated PowerShell -EncodedCommand invocation',
  ),
];

final List<(RegExp, String)> _kSecretBlockingCommandRules = [
  (
    RegExp(
      r'(mcp_config\.json|oauth_state\.json|mcp_sub_servers\.json|sub_mcp_tokens\.json|client_blocklist\.json)',
      caseSensitive: false,
    ),
    'access to protected Agent MCP credential/config files',
  ),
  (
    RegExp(
      r'([\\/]\.ssh[\\/]id_|[\\/]\.aws[\\/]credentials|[\\/]\.gnupg[\\/])',
      caseSensitive: false,
    ),
    'access to SSH/AWS/GPG private credentials',
  ),
  (
    RegExp(
      r'^\s*(set|env|printenv|Get-ChildItem\s+Env:|gci\s+env:|dir\s+env:|ls\s+env:)\s*$',
      caseSensitive: false,
    ),
    'full environment variable dump while allow_secrets=false',
  ),
];

/// Evaluates [command] against built-in safety rules and per-profile allow/deny
/// regex lists. Returns a human-readable rejection reason, or `null` if allowed.
String? checkCommandSafety(String command, AccessPolicy policy) {
  final trimmed = command.trim();
  if (trimmed.isEmpty) {
    return 'Command cannot be empty.';
  }

  if (policy.commandAllowPatterns.isNotEmpty) {
    var matchedAllow = false;
    for (final rawPat in policy.commandAllowPatterns) {
      try {
        if (RegExp(rawPat, caseSensitive: false).hasMatch(trimmed)) {
          matchedAllow = true;
          break;
        }
      } catch (_) {}
    }
    if (!matchedAllow) {
      return "Command blocked: does not match any allowed pattern in profile '${policy.profileName}'.";
    }
  }

  for (final rawPat in policy.commandDenyPatterns) {
    try {
      if (RegExp(rawPat, caseSensitive: false).hasMatch(trimmed)) {
        return "Command blocked by deny rule '$rawPat' on profile '${policy.profileName}'.";
      }
    } catch (_) {}
  }

  if (!policy.commandGuardEnabled) return null;

  for (final (re, reason) in _kDefaultDangerousCommandRules) {
    if (re.hasMatch(trimmed)) {
      return 'Command blocked by safety guard ($reason). '
          'Disable command_guard_enabled in profile settings only if you intentionally require this operation.';
    }
  }

  if (!policy.allowSecrets) {
    for (final (re, reason) in _kSecretBlockingCommandRules) {
      if (re.hasMatch(trimmed)) {
        return 'Command blocked by secret guard ($reason). '
            'Enable allow_secrets on this profile if you intentionally need access.';
      }
    }
  }
  return null;
}

final RegExp _kSensitiveEnvNameRe = RegExp(
  r'(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|AUTH_?KEY|CREDENTIAL|COOKIE|SESSION_?ID|OPENAI_|ANTHROPIC_|GEMINI_|AWS_SECRET|AWS_SESSION|AZURE_CLIENT|GH_TOKEN|GITHUB_TOKEN|GITLAB_TOKEN|NPM_TOKEN|PYPI_TOKEN|DEVOPS_ACCESS)',
  caseSensitive: false,
);

const Set<String> _kSafeSystemEnvAllowlist = {
  'PATH',
  'PATHEXT',
  'SYSTEMROOT',
  'WINDIR',
  'COMSPEC',
  'TEMP',
  'TMP',
  'USERPROFILE',
  'HOME',
  'HOMEDRIVE',
  'HOMEPATH',
  'APPDATA',
  'LOCALAPPDATA',
  'PROGRAMFILES',
  'PROGRAMFILES(X86)',
  'PROGRAMDATA',
  'COMPUTERNAME',
  'USERNAME',
  'OS',
  'PROCESSOR_ARCHITECTURE',
  'NUMBER_OF_PROCESSORS',
  'JAVA_HOME',
  'JAVA_TOOL_OPTIONS',
  'MAVEN_HOME',
  'M2_HOME',
  'GOPATH',
  'GOROOT',
  'CARGO_HOME',
  'RUSTUP_HOME',
  'NVM_HOME',
  'NVM_SYMLINK',
  'PYTHONIOENCODING',
  'PYTHONPATH',
  'HTTP_PROXY',
  'HTTPS_PROXY',
  'NO_PROXY',
  'ALL_PROXY',
  'TERM',
  'LANG',
  'LC_ALL',
};

/// Returns a sanitized copy of host environment variables with sensitive keys
/// stripped when `allow_secrets=false`, while preserving build/runtime tooling.
Map<String, String> sanitizeSubprocessEnv(
  Map<String, String> hostEnv,
  AccessPolicy policy, {
  Map<String, String>? extraEnv,
}) {
  final out = <String, String>{};
  for (final e in hostEnv.entries) {
    final upper = e.key.toUpperCase();
    if (!policy.allowSecrets &&
        !_kSafeSystemEnvAllowlist.contains(upper) &&
        _kSensitiveEnvNameRe.hasMatch(upper)) {
      continue;
    }
    out[e.key] = e.value;
  }
  out.putIfAbsent('PYTHONIOENCODING', () => 'utf-8');
  if (extraEnv != null) {
    out.addAll(extraEnv);
  }
  return out;
}

class ProcessManager {
  final Map<String, ManagedProcess> _procs = {};

  static String _randomId() {
    const hex = '0123456789abcdef';
    final rng = Random.secure();
    return List.generate(8, (_) => hex[rng.nextInt(16)]).join();
  }

  static String? _findWindowsExecutable(
    List<String> candidates,
    String nameInPath,
  ) {
    for (final c in candidates) {
      if (File(c).existsSync()) return c;
    }
    final pathEnv = Platform.environment['PATH'] ?? '';
    for (final dir in pathEnv.split(';')) {
      final d = dir.trim();
      if (d.isEmpty) continue;
      final candidate = '$d\\$nameInPath';
      if (File(candidate).existsSync()) {
        if (nameInPath.toLowerCase() == 'bash.exe' &&
            candidate.toLowerCase().contains(r'\system32\bash.exe')) {
          continue;
        }
        return candidate;
      }
    }
    return null;
  }

  static String _encodePowerShellCommand(String script) {
    final units = script.codeUnits;
    final bytes = Uint8List(units.length * 2);
    for (var i = 0; i < units.length; i++) {
      bytes[i * 2] = units[i] & 0xFF;
      bytes[i * 2 + 1] = (units[i] >> 8) & 0xFF;
    }
    return base64Encode(bytes);
  }

  static String _wrapPowerShellUtf8(String command) {
    return r'try { $utf8 = [System.Text.UTF8Encoding]::new($false); '
        r'[Console]::InputEncoding = $utf8; '
        r'[Console]::OutputEncoding = $utf8; '
        r'$OutputEncoding = $utf8 } catch {}; '
        r'$ProgressPreference = "SilentlyContinue"; '
        '$command';
  }

  (String, List<String>, bool) _resolveCommand(String command, String shell) {
    final s = shell.trim().toLowerCase();
    if (Platform.isWindows) {
      if (s == 'powershell') {
        final wrapped = _wrapPowerShellUtf8(command);
        return (
          'powershell.exe',
          [
            '-NoProfile',
            '-NonInteractive',
            '-EncodedCommand',
            _encodePowerShellCommand(wrapped),
          ],
          false,
        );
      }
      if (s == 'pwsh') {
        final pwshExe = _findWindowsExecutable(
          const [
            r'C:\Program Files\PowerShell\7\pwsh.exe',
            r'C:\Program Files\PowerShell\7-preview\pwsh.exe',
          ],
          'pwsh.exe',
        );
        if (pwshExe == null) {
          throw ProcessException(
            'pwsh',
            [command],
            "PowerShell 7 ('pwsh.exe') was not found on this Windows host. Use shell='powershell' or shell='cmd'.",
          );
        }
        final wrapped = _wrapPowerShellUtf8(command);
        return (
          pwshExe,
          [
            '-NoProfile',
            '-NonInteractive',
            '-EncodedCommand',
            _encodePowerShellCommand(wrapped),
          ],
          false,
        );
      }
      if (s == 'bash' || s == 'sh') {
        final pf = Platform.environment['ProgramFiles'] ?? r'C:\Program Files';
        final pf86 = Platform.environment['ProgramFiles(x86)'] ??
            r'C:\Program Files (x86)';
        final bashExe = _findWindowsExecutable(
          [
            '$pf\\Git\\bin\\bash.exe',
            '$pf\\Git\\usr\\bin\\bash.exe',
            '$pf86\\Git\\bin\\bash.exe',
            r'D:\Git\bin\bash.exe',
          ],
          'bash.exe',
        );
        if (bashExe == null) {
          throw ProcessException(
            s,
            [command],
            "No Git Bash executable found on Windows for shell='$s'. Use shell='powershell' or shell='cmd'.",
          );
        }
        return (bashExe, ['-c', command], false);
      }
      return ('cmd.exe', ['/c', command], false);
    } else {
      if (s == 'pwsh') {
        return (
          'pwsh',
          ['-NoProfile', '-NonInteractive', '-Command', command],
          false,
        );
      }
      if (s == 'bash' || s == 'sh' || s == 'zsh') {
        return (s, ['-c', command], false);
      }
      final defaultSh = File('/bin/bash').existsSync()
          ? '/bin/bash'
          : (File('/bin/sh').existsSync() ? '/bin/sh' : '/system/bin/sh');
      return (defaultSh, ['-c', command], false);
    }
  }

  void _pruneExitedProcs({
    Duration maxExitedAge = const Duration(minutes: 30),
    int maxExitedKeep = 24,
  }) {
    final now = DateTime.now();
    final exited = <ManagedProcess>[];
    for (final mp in _procs.values.toList()) {
      if (!mp.isRunning) {
        final ended = mp.endedAt ?? mp.startedAt;
        if (now.difference(ended) > maxExitedAge) {
          _procs.remove(mp.processId);
        } else {
          exited.add(mp);
        }
      }
    }
    if (exited.length > maxExitedKeep) {
      exited.sort(
        (a, b) => (a.endedAt ?? a.startedAt).compareTo(b.endedAt ?? b.startedAt),
      );
      final excess = exited.length - maxExitedKeep;
      for (var i = 0; i < excess; i++) {
        _procs.remove(exited[i].processId);
      }
    }
  }

  Future<ManagedProcess> start({
    required String command,
    required String cwd,
    String shell = 'auto',
    Map<String, String>? env,
    AccessPolicy? policy,
    bool closeStdinImmediately = false,
    String? initialStdin,
    bool trackInRegistry = true,
  }) async {
    _pruneExitedProcs();
    if (Platform.isAndroid &&
        await PrivilegedExecutor.instance.ensureActiveIfRequested()) {
      final res = await PrivilegedExecutor.instance.procStart(
        command: command,
        cwd: cwd,
        shell: shell,
        env: env,
      );
      if (res['ok'] != true) {
        throw ProcessException(
          shell,
          [command],
          (res['error'] ?? 'Privileged procStart failed').toString(),
        );
      }
      final id = (res['process_id'] ?? _randomId()).toString();
      final pid = int.tryParse('${res['pid'] ?? -1}') ?? -1;
      final actualCwd = (res['cwd'] ?? cwd).toString();
      final mp = ManagedProcess(
        processId: id,
        command: command,
        cwd: actualCwd,
        proc: null,
        pid: pid,
        startedAt: DateTime.now(),
        isPrivileged: true,
      );
      if (trackInRegistry) _procs[id] = mp;
      return mp;
    }

    final mergedEnv = policy != null
        ? sanitizeSubprocessEnv(Platform.environment, policy, extraEnv: env)
        : (Map<String, String>.from(Platform.environment)
          ..putIfAbsent('PYTHONIOENCODING', () => 'utf-8')
          ..addAll(env ?? const <String, String>{}));

    final (exe, args, runInShell) = _resolveCommand(command, shell);
    final proc = await Process.start(
      exe,
      args,
      workingDirectory: cwd,
      environment: mergedEnv,
      runInShell: runInShell,
    );
    Win32ProcessJobGuard.instance.attachPid(proc.pid);

    if (initialStdin != null && initialStdin.isNotEmpty) {
      try {
        proc.stdin.add(utf8.encode(initialStdin));
        await proc.stdin.flush();
      } catch (_) {}
    }
    if (closeStdinImmediately) {
      try {
        await proc.stdin.close();
      } catch (_) {}
    }

    final id = _randomId();
    final mp = ManagedProcess(
      processId: id,
      command: command,
      cwd: cwd,
      proc: proc,
      pid: proc.pid,
      startedAt: DateTime.now(),
    );
    if (trackInRegistry) _procs[id] = mp;

    // Decode line-by-line so mixed UTF-8 (Python/Node/git) and GBK (Windows
    // native commands) within the same 50ms flush window never corrupt each other.
    void decodeAndAppendRaw(Uint8List raw, {required bool isStderr}) {
      if (raw.isEmpty) return;
      final sb = StringBuffer();
      var start = 0;
      for (var i = 0; i < raw.length; i++) {
        if (raw[i] == 10) {
          sb.write(decodeBytesSmart(raw.sublist(start, i + 1)));
          start = i + 1;
        }
      }
      if (start < raw.length) {
        sb.write(decodeBytesSmart(raw.sublist(start)));
      }
      mp.appendChunk(sb.toString(), isStderr: isStderr);
    }

    StreamSubscription<List<int>> listenPipe(
      Stream<List<int>> stream,
      Completer<void> doneCompleter,
      void Function(void Function()) registerFinalFlush, {
      required bool isStderr,
    }) {
      final pending = BytesBuilder(copy: false);
      Timer? flushTimer;

      void flush({bool forceAll = false}) {
        flushTimer?.cancel();
        flushTimer = null;
        if (pending.isEmpty) return;
        final raw = pending.takeBytes();
        if (forceAll || raw.length >= 65536) {
          decodeAndAppendRaw(raw, isStderr: isStderr);
          return;
        }
        var lastNl = -1;
        for (var i = raw.length - 1; i >= 0; i--) {
          if (raw[i] == 10) {
            lastNl = i;
            break;
          }
        }
        if (lastNl >= 0) {
          decodeAndAppendRaw(raw.sublist(0, lastNl + 1), isStderr: isStderr);
          if (lastNl + 1 < raw.length) {
            pending.add(raw.sublist(lastNl + 1));
          }
        } else {
          // No newline yet (e.g. interactive prompt); flush cleanly as complete chunk
          decodeAndAppendRaw(raw, isStderr: isStderr);
        }
      }

      registerFinalFlush(() => flush(forceAll: true));

      return stream.listen(
        (chunk) {
          if (chunk.isEmpty) return;
          pending.add(chunk);
          if (pending.length >= 65536) {
            flush(forceAll: false);
          } else {
            flushTimer ??= Timer(
              const Duration(milliseconds: 50),
              () => flush(forceAll: false),
            );
          }
        },
        onDone: () {
          flush(forceAll: true);
          if (!doneCompleter.isCompleted) doneCompleter.complete();
        },
        onError: (_) {
          flush(forceAll: true);
          if (!doneCompleter.isCompleted) doneCompleter.complete();
        },
      );
    }

    final outDone = Completer<void>();
    final errDone = Completer<void>();
    final finalFlushes = <void Function()>[];
    final outSub = listenPipe(
      proc.stdout,
      outDone,
      finalFlushes.add,
      isStderr: false,
    );
    final errSub = listenPipe(
      proc.stderr,
      errDone,
      finalFlushes.add,
      isStderr: true,
    );

    unawaited(
      proc.exitCode.then((rc) async {
        // Wait for stdout/stderr pipes to drain naturally (fast 0ms when already closed,
        // bounded by 500ms safety cap if an orphaned grandchild holds a pipe open).
        await Future.wait([outDone.future, errDone.future]).timeout(
          const Duration(milliseconds: 500),
          onTimeout: () => const <void>[],
        );
        for (final fn in finalFlushes) {
          fn();
        }
        mp.exitCodeValue = rc;
        mp.endedAt = DateTime.now();
        if (!mp.exitCompleter.isCompleted) {
          mp.exitCompleter.complete(rc);
        }
        mp._notifyActivity();
        unawaited(outSub.cancel());
        unawaited(errSub.cancel());
        McpLogger.instance.info(
          '[PROC EXIT] id=${mp.processId} pid=${proc.pid} exit_code=$rc cmd=${abbrevValue(mp.command, 80)}',
        );
      }),
    );

    return mp;
  }

  Future<void> killManaged(ManagedProcess mp) async {
    if (mp.isPrivileged) {
      try {
        await PrivilegedExecutor.instance.procManage(
          action: 'kill',
          processId: mp.processId,
        );
      } catch (_) {}
      mp.exitCodeValue ??= -9;
      mp.endedAt ??= DateTime.now();
      return;
    }
    if (mp.proc != null) {
      await killTree(mp.proc!, pidOverride: mp.pid);
    }
  }

  static Future<void> killTreeProcess(Process proc, {int? pidOverride}) async {
    final pid = pidOverride ?? proc.pid;
    if (pid <= 0) return;
    if (Platform.isWindows) {
      try {
        await Process.run('taskkill', ['/F', '/T', '/PID', '$pid']);
      } catch (_) {
        proc.kill(ProcessSignal.sigkill);
      }
    } else {
      try {
        await Process.run('pkill', ['-KILL', '-P', '$pid']);
      } catch (_) {}
      proc.kill(ProcessSignal.sigkill);
    }
  }

  Future<void> killTree(Process proc, {int? pidOverride}) =>
      killTreeProcess(proc, pidOverride: pidOverride);

  ManagedProcess? get(String processId) => _procs[processId];

  Future<List<Map<String, dynamic>>> listAllAsync() async {
    final privMap = <String, Map<String, dynamic>>{};
    if (PrivilegedExecutor.instance.isActive) {
      try {
        final r = await PrivilegedExecutor.instance.procManage(action: 'list');
        final list = (r['processes'] as List?) ?? const [];
        for (final item in list) {
          if (item is Map) {
            final m = Map<String, dynamic>.from(item);
            final id = (m['process_id'] ?? '').toString();
            if (id.isNotEmpty) privMap[id] = m;
          }
        }
      } catch (_) {}
    }

    final now = DateTime.now();
    return _procs.values.map((mp) {
      if (mp.isPrivileged && privMap.containsKey(mp.processId)) {
        return privMap[mp.processId]!;
      }
      final end = mp.endedAt ?? now;
      final elapsedSec = end.difference(mp.startedAt).inMilliseconds / 1000.0;
      return <String, dynamic>{
        'process_id': mp.processId,
        'pid': mp.pid,
        'command': mp.command,
        'cwd': mp.cwd,
        'status': mp.isRunning ? 'running' : 'exited (${mp.exitCodeValue})',
        'buffered_lines': mp.lines.length,
        'elapsed_sec': double.parse(elapsedSec.toStringAsFixed(2)),
      };
    }).toList();
  }

  Future<void> stopAll() async {
    for (final mp in _procs.values.toList()) {
      if (mp.isRunning) {
        await killManaged(mp);
      }
    }
    await PrivilegedExecutor.instance.procStopAll();
  }
}

void registerProcessTools(
  RegisterToolFn registerTool,
  ServerConfig config,
  ProcessManager procMgr,
) {
  // Register process tools unconditionally so live hot-reloading of `read_only`
  // works without restarting; runtime enforcement happens in `tools/list` and `_executeToolAudited`.
  const jsonEncoder = JsonEncoder.withIndent('  ');

  Map<String, String>? parseEnvMap(dynamic raw) {
    if (raw is! Map) return null;
    return raw.map((k, v) => MapEntry(k.toString(), v.toString()));
  }

  String resolveWorkDir(String? rawCwd) {
    final policy = getEffectivePolicy(config);
    final roots = policy.effectiveRoots;
    if (rawCwd != null && rawCwd.trim().isNotEmpty) {
      return normalizePath(rawCwd, roots);
    }
    final concrete = policy.concreteRoots;
    if (concrete.isNotEmpty) return concrete.first;
    return Directory.current.absolute.path;
  }

  String finalizeCmdOut(String rawOutput, AccessPolicy policy) {
    var text = rawOutput;
    if (!policy.allowSecrets && policy.redactSensitiveOutputs) {
      text = redactSensitiveText(text);
    }
    final (output, _) = truncateHeadTail(text, config.maxCmdChars);
    return output;
  }

  registerTool(
    name: 'run_command',
    description:
        'Execute a command synchronously with per-line UTF-8/GBK decoding, ANSI cleanup, secret redaction, head+tail truncation, and process-tree timeout/cancel kill.',
    annotations: destructiveAnn,
    inputSchema: {
      'type': 'object',
      'properties': {
        'command': {
          'type': 'string',
          'description': 'Shell command to execute.',
        },
        'cwd': {
          'type': 'string',
          'description':
              'Working directory (defaults to server cwd or first root).',
        },
        'timeout': {
          'type': 'integer',
          'description': 'Timeout in seconds.',
          'default': config.defaultTimeout,
          'minimum': 1,
          'maximum': 600,
        },
        'shell': {
          'type': 'string',
          'enum': ['auto', 'cmd', 'powershell', 'pwsh', 'bash', 'sh'],
          'description': 'Shell to invoke.',
          'default': 'auto',
        },
        'stdin': {
          'type': 'string',
          'description':
              'Optional text fed to stdin before closing stdin immediately (prevents interactive hangs).',
        },
        'env': {
          'type': 'object',
          'additionalProperties': {'type': 'string'},
          'description': 'Extra environment variables.',
        },
      },
      'required': ['command'],
    },
    handler: (args) async {
      final policy = getEffectivePolicy(config);
      if (!policy.allowCommands) {
        return "Error: Command execution is disabled for profile '${policy.profileName}'.";
      }
      final command = (args['command'] ?? '').toString();
      final guardErr = checkCommandSafety(command, policy);
      if (guardErr != null) return 'Error: $guardErr';

      final rawCwd = args['cwd']?.toString();
      final timeoutSec =
          (int.tryParse('${args['timeout'] ?? config.defaultTimeout}') ??
                  config.defaultTimeout)
              .clamp(1, 600);
      final shell = (args['shell'] ?? 'auto').toString();
      final stdinText = args['stdin']?.toString();
      final extraEnv = parseEnvMap(args['env']);

      final workDir = resolveWorkDir(rawCwd);
      final err = checkAccess(workDir, config);
      if (err != null) return 'Error: $err';
      if (!await PrivFs.isDirectory(workDir)) {
        return 'Error: cwd is not a directory: $workDir';
      }

      final ManagedProcess mp;
      try {
        mp = await procMgr.start(
          command: command,
          cwd: workDir,
          shell: shell,
          env: extraEnv,
          policy: policy,
          closeStdinImmediately: true,
          initialStdin: stdinText,
          trackInRegistry: false,
        );
      } on ProcessException catch (e) {
        return 'Error: ${e.message}';
      }

      var cancelled = false;
      getCurrentCancelToken()?.onCancel(() {
        cancelled = true;
        unawaited(procMgr.killManaged(mp));
      });

      if (mp.isPrivileged) {
        final waitRes = await PrivilegedExecutor.instance.procWait(
          processId: mp.processId,
          timeoutMs: timeoutSec * 1000,
        );
        final stillRunning = waitRes['running'] == true;
        var rc = -1;
        if (stillRunning) {
          await procMgr.killManaged(mp);
        } else {
          rc = int.tryParse('${waitRes['exit_code'] ?? 0}') ?? 0;
          mp.exitCodeValue = rc;
          mp.endedAt = DateTime.now();
        }
        final outLines = ((waitRes['lines'] as List?) ?? const [])
            .map((e) => stripAnsiAndControlNoise(e.toString()))
            .toList();
        final output = finalizeCmdOut(outLines.join('\n'), policy);
        final status = cancelled
            ? 'CANCELLED (process tree killed)'
            : (stillRunning
                ? 'TIMEOUT after ${timeoutSec}s (process tree killed)'
                : 'exit_code=$rc');
        final header = '[$status] cwd=${mp.cwd}';
        return output.isNotEmpty ? '$header\n$output' : '$header\n(no output)';
      }

      var timedOut = false;
      int rc;
      try {
        rc = await mp.exitCompleter.future
            .timeout(Duration(seconds: timeoutSec));
      } on TimeoutException {
        timedOut = true;
        rc = -1;
        await procMgr.killManaged(mp);
        await Future<void>.delayed(const Duration(milliseconds: 25));
      }

      final output = finalizeCmdOut(mp.lines.join('\n'), policy);
      final status = cancelled
          ? 'CANCELLED (process tree killed)'
          : (timedOut
              ? 'TIMEOUT after ${timeoutSec}s (process tree killed)'
              : 'exit_code=$rc');
      final header = '[$status] cwd=$workDir';
      return output.isNotEmpty ? '$header\n$output' : '$header\n(no output)';
    },
  );

  registerTool(
    name: 'start_process',
    description:
        'Start a background process (e.g. build, dev server) and return its process_id.',
    annotations: destructiveAnn,
    inputSchema: {
      'type': 'object',
      'properties': {
        'command': {
          'type': 'string',
          'description': 'Long-running command to start in the background.',
        },
        'cwd': {
          'type': 'string',
          'description': 'Working directory.',
        },
        'shell': {
          'type': 'string',
          'enum': ['auto', 'cmd', 'powershell', 'pwsh', 'bash', 'sh'],
          'description': 'Shell to invoke.',
          'default': 'auto',
        },
        'env': {
          'type': 'object',
          'additionalProperties': {'type': 'string'},
          'description': 'Extra environment variables.',
        },
      },
      'required': ['command'],
    },
    handler: (args) async {
      final policy = getEffectivePolicy(config);
      if (!policy.allowCommands) {
        return "Error: Background process execution is disabled for profile '${policy.profileName}'.";
      }
      final command = (args['command'] ?? '').toString();
      final guardErr = checkCommandSafety(command, policy);
      if (guardErr != null) return 'Error: $guardErr';

      final rawCwd = args['cwd']?.toString();
      final shell = (args['shell'] ?? 'auto').toString();
      final extraEnv = parseEnvMap(args['env']);

      final workDir = resolveWorkDir(rawCwd);
      final err = checkAccess(workDir, config);
      if (err != null) return 'Error: $err';
      if (!await PrivFs.isDirectory(workDir)) {
        return 'Error: cwd is not a directory: $workDir';
      }

      final ManagedProcess mp;
      try {
        mp = await procMgr.start(
          command: command,
          cwd: workDir,
          shell: shell,
          env: extraEnv,
          policy: policy,
        );
      } on ProcessException catch (e) {
        return 'Error: ${e.message}';
      }
      return jsonEncoder.convert({
        'process_id': mp.processId,
        'pid': mp.pid,
        'cwd': mp.cwd,
        'status': 'running',
        if (mp.isPrivileged)
          'privileged_uid': PrivilegedExecutor.instance.effectiveUid,
      });
    },
  );

  registerTool(
    name: 'manage_process',
    description:
        'List, incrementally read output from (with from_line cursor & wait_seconds), send stdin to, or terminate background processes.',
    annotations: destructiveAnn,
    inputSchema: {
      'type': 'object',
      'properties': {
        'action': {
          'type': 'string',
          'enum': ['list', 'read', 'write', 'kill'],
          'description': 'Action on managed background processes.',
        },
        'process_id': {
          'type': 'string',
          'description': 'Target process_id (required for read/write/kill).',
        },
        'input_text': {
          'type': 'string',
          'description': "Text to send to stdin (for action='write').",
        },
        'close_stdin': {
          'type': 'boolean',
          'description': "Send EOF by closing stdin after writing (for action='write').",
          'default': false,
        },
        'tail_lines': {
          'type': 'integer',
          'description':
              "Number of recent output lines to return (for action='read' when from_line is omitted).",
          'default': 100,
          'minimum': 1,
          'maximum': 2000,
        },
        'from_line': {
          'type': 'integer',
          'description':
              "Optional 0-based incremental line cursor (pass previous next_line to fetch only new output for action='read').",
          'minimum': 0,
        },
        'wait_seconds': {
          'type': 'integer',
          'description':
              "Optional seconds (0-30) to wait for new output or process exit before returning (for action='read').",
          'default': 0,
          'minimum': 0,
          'maximum': 30,
        },
      },
      'required': ['action'],
    },
    handler: (args) async {
      final policy = getEffectivePolicy(config);
      final action = (args['action'] ?? '').toString();
      if ((action == 'write' || action == 'kill') && !policy.allowProcesses) {
        return "Error: Process management ('$action') is disabled for profile '${policy.profileName}'.";
      }
      if (action == 'list') {
        return jsonEncoder.convert(await procMgr.listAllAsync());
      }

      final processId = (args['process_id'] ?? '').toString().trim();
      if (processId.isEmpty) {
        return "Error: 'process_id' is required for action='$action'.";
      }
      final mp = procMgr.get(processId);
      if (mp == null) {
        return "Error: Unknown process_id '$processId'.";
      }

      if (action == 'read') {
        final tailLines =
            (int.tryParse('${args['tail_lines'] ?? 100}') ?? 100)
                .clamp(1, 2000);
        final fromLine = args['from_line'] != null
            ? int.tryParse('${args['from_line']}')
            : null;
        final waitSec =
            (int.tryParse('${args['wait_seconds'] ?? 0}') ?? 0).clamp(0, 30);

        if (mp.isPrivileged) {
          final r = await PrivilegedExecutor.instance.procManage(
            action: 'read',
            processId: processId,
            tailLines: tailLines,
          );
          if (r['ok'] != true) {
            return 'Error: ${r['error'] ?? 'Failed to read process'}';
          }
          final running = r['running'] == true;
          final rc = r['exit_code'];
          if (!running && rc != null) {
            mp.exitCodeValue = int.tryParse('$rc');
          }
          final lines = ((r['lines'] as List?) ?? const [])
              .map((e) => stripAnsiAndControlNoise(e.toString()))
              .join('\n');
          final body = finalizeCmdOut(lines, policy);
          final status = running ? 'running' : 'exited ($rc)';
          return '[${mp.processId} | pid=${mp.pid} | $status]\n${body.isEmpty ? "(no output yet)" : body}';
        }

        if (waitSec > 0 && mp.isRunning) {
          final targetKnown = fromLine ?? mp.totalLinesEmitted;
          await mp.waitForNewOutputOrExit(
            targetKnown,
            Duration(seconds: waitSec),
          );
        }

        final all = mp.lines.toList();
        final bufStart = mp.bufferStartIndex;
        final total = mp.totalLinesEmitted;
        final List<String> slice;
        final int returnedFrom;
        if (fromLine != null) {
          final clampedFrom = fromLine.clamp(bufStart, total);
          final localStart = clampedFrom - bufStart;
          final localEnd = min(all.length, localStart + tailLines);
          slice = all.sublist(localStart, localEnd);
          returnedFrom = clampedFrom;
        } else {
          final localStart = max(0, all.length - tailLines);
          slice = all.sublist(localStart);
          returnedFrom = bufStart + localStart;
        }
        final nextLine = returnedFrom + slice.length;
        final body = finalizeCmdOut(slice.join('\n'), policy);
        final status =
            mp.isRunning ? 'running' : 'exited (${mp.exitCodeValue})';
        return '[${mp.processId} | pid=${mp.pid} | $status | total_lines=$total | next_line=$nextLine]\n'
            '${body.isEmpty ? "(no new output)" : body}';
      }

      if (action == 'write') {
        final inputText = args['input_text']?.toString();
        final closeStdin = args['close_stdin'] == true;
        if (inputText == null && !closeStdin) {
          return "Error: 'input_text' or 'close_stdin=true' is required for action='write'.";
        }
        if (mp.isPrivileged) {
          final r = await PrivilegedExecutor.instance.procManage(
            action: 'write',
            processId: processId,
            inputText: inputText ?? '',
          );
          if (r['ok'] != true) {
            return 'Error: ${r['error'] ?? 'Failed to write to stdin'}';
          }
          return 'Sent ${(inputText ?? '').length} chars to process $processId.';
        }

        if (!mp.isRunning) {
          return 'Error: Process $processId already exited (${mp.exitCodeValue}).';
        }
        try {
          if (inputText != null && inputText.isNotEmpty) {
            mp.proc!.stdin.add(utf8.encode(inputText));
            await mp.proc!.stdin.flush();
          }
          if (closeStdin) {
            await mp.proc!.stdin.close();
          }
        } catch (e) {
          return 'Error: Failed writing to stdin of process $processId: $e';
        }
        return closeStdin
            ? 'Sent ${(inputText ?? '').length} chars and closed stdin of process $processId.'
            : 'Sent ${(inputText ?? '').length} chars to process $processId.';
      }

      if (action == 'kill') {
        await procMgr.killManaged(mp);
        return 'Terminated process $processId (pid=${mp.pid}).';
      }

      return "Error: Unsupported action '$action'.";
    },
  );
}