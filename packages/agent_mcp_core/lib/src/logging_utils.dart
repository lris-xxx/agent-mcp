import 'dart:async';
import 'dart:collection';
import 'dart:convert';
import 'dart:io';

import 'config.dart';

const String jsonEventPrefix = '@@MCP_EVENT@@';

/// Detects a detached Windows GUI executable (including renamed builds such as
/// `computer_use.exe`) without hardcoding `agent_mcp_app.exe`.
bool isDetachedWindowsGuiHost() {
  if (!Platform.isWindows) return false;
  final exe = Platform.resolvedExecutable.toLowerCase();
  if (exe.endsWith('agent_mcp_app.exe')) return true;
  if (exe.endsWith('dart.exe') ||
      exe.endsWith('dartaotruntime.exe') ||
      exe.endsWith('agent-mcp.exe') ||
      exe.endsWith('flutter_tester.exe')) {
    return false;
  }
  try {
    return !stderr.hasTerminal;
  } catch (_) {
    return true;
  }
}

class StructuredEventBus {
  static final StructuredEventBus instance = StructuredEventBus._();
  StructuredEventBus._();

  final ListQueue<Map<String, dynamic>> _history =
      ListQueue<Map<String, dynamic>>(1500);
  final StreamController<Map<String, dynamic>> _controller =
      StreamController<Map<String, dynamic>>.broadcast();

  bool emitStderrJsonEvents = Platform.environment['MCP_JSON_EVENTS'] == '1' &&
      !isDetachedWindowsGuiHost();

  Stream<Map<String, dynamic>> get stream => _controller.stream;

  List<Map<String, dynamic>> getHistory() =>
      List<Map<String, dynamic>>.unmodifiable(_history);

  void clearHistory() => _history.clear();

  void emit(Map<String, dynamic> event) {
    final now = DateTime.now();
    final ts =
        '${_two(now.hour)}:${_two(now.minute)}:${_two(now.second)}';
    final tsFull =
        '${now.year}-${_two(now.month)}-${_two(now.day)} $ts';
    final payload = <String, dynamic>{
      'ts': ts,
      'ts_full': tsFull,
      ...event,
    };
    if (_history.length >= 1500) {
      _history.removeFirst();
    }
    _history.addLast(payload);
    if (!_controller.isClosed) {
      _controller.add(payload);
    }
    if (emitStderrJsonEvents) {
      try {
        stderr.writeln('$jsonEventPrefix${jsonEncode(payload)}');
      } catch (_) {
        emitStderrJsonEvents = false;
      }
    }
  }
}

String _two(int n) => n.toString().padLeft(2, '0');

enum LogLevel { debug, info, warning, error }

class McpLogger {
  static final McpLogger instance = McpLogger._();
  McpLogger._();

  String serverName = 'local-agent-mcp';
  LogLevel minLevel = LogLevel.info;
  bool useColor = true;
  File? logFile;
  IOSink? _logSink;
  int _approxLogBytes = 0;
  static const int maxLogFileBytes = 10 * 1024 * 1024;
  static const int maxRotatedLogFiles = 3;
  bool quietStderr = isDetachedWindowsGuiHost();

  void configure({
    required String name,
    required String levelName,
    String? logFilePath,
    bool noColor = false,
    bool quiet = false,
  }) {
    serverName = name;
    minLevel = _parseLevel(levelName);
    final isWinGuiExe = isDetachedWindowsGuiHost();
    quietStderr = quiet || isWinGuiExe;
    useColor = !noColor && !isWinGuiExe && _safeHasTerminal();
    final prevSink = _logSink;
    _logSink = null;
    _approxLogBytes = 0;
    if (prevSink != null) {
      unawaited(prevSink.close().catchError((_) {}));
    }
    if (logFilePath != null && logFilePath.trim().isNotEmpty) {
      final resolved = expandAndResolvePath(logFilePath.trim());
      final f = File(resolved);
      f.parent.createSync(recursive: true);
      logFile = f;
      _openLogSink(f);
    } else {
      logFile = null;
    }
  }

  static bool _safeHasTerminal() {
    try {
      return stderr.hasTerminal;
    } catch (_) {
      return false;
    }
  }

  void _openLogSink(File f) {
    try {
      _approxLogBytes = f.existsSync() ? f.lengthSync() : 0;
      _logSink = f.openWrite(mode: FileMode.append);
    } catch (_) {
      _logSink = null;
    }
  }

  void _rotateLogIfNeeded() {
    final f = logFile;
    if (f == null || _approxLogBytes < maxLogFileBytes) return;
    final oldSink = _logSink;
    _logSink = null;
    _approxLogBytes = 0;
    if (oldSink != null) {
      unawaited(oldSink.close().catchError((_) {}));
    }
    try {
      for (var i = maxRotatedLogFiles; i >= 1; i--) {
        final src = i == 1 ? f : File('${f.path}.${i - 1}');
        final dst = File('${f.path}.$i');
        if (!src.existsSync()) continue;
        if (dst.existsSync()) {
          try {
            dst.deleteSync();
          } catch (_) {}
        }
        try {
          src.renameSync(dst.path);
        } catch (_) {}
      }
    } catch (_) {}
    _openLogSink(f);
  }

  LogLevel _parseLevel(String raw) {
    switch (raw.trim().toUpperCase()) {
      case 'DEBUG':
        return LogLevel.debug;
      case 'WARNING':
      case 'WARN':
        return LogLevel.warning;
      case 'ERROR':
      case 'CRITICAL':
        return LogLevel.error;
      default:
        return LogLevel.info;
    }
  }

  void debug(String msg) => _log(LogLevel.debug, 'DEBUG', msg);
  void info(String msg) => _log(LogLevel.info, 'INFO', msg);
  void warning(String msg) => _log(LogLevel.warning, 'WARNING', msg);
  void error(String msg, [Object? err, StackTrace? st]) {
    final full = err == null ? msg : '$msg\n$err${st != null ? '\n$st' : ''}';
    _log(LogLevel.error, 'ERROR', full);
  }

  void _log(LogLevel lvl, String label, String msg) {
    if (lvl.index < minLevel.index) return;
    final now = DateTime.now();
    final ts =
        '${now.year}-${_two(now.month)}-${_two(now.day)} ${_two(now.hour)}:${_two(now.minute)}:${_two(now.second)}';
    final srcCol = '[${serverName.padRight(18).substring(0, 18)}]';
    final lvlCol = '[${label.padRight(7)}]';
    final plain = '$ts $lvlCol $srcCol $msg';

    if (_logSink != null) {
      try {
        _logSink!.writeln(plain);
        _approxLogBytes += plain.length + 1;
        if (_approxLogBytes >= maxLogFileBytes) {
          _rotateLogIfNeeded();
        }
      } catch (_) {
        _logSink = null;
      }
    } else if (logFile != null) {
      unawaited(
        logFile!
            .writeAsString('$plain\n', mode: FileMode.append)
            .catchError((_) => logFile!),
      );
    }

    if (quietStderr) return;

    if (!useColor) {
      try {
        stderr.writeln(plain);
      } catch (_) {
        quietStderr = true;
      }
      return;
    }

    final lvlAnsi = switch (lvl) {
      LogLevel.debug => '\x1B[36m',
      LogLevel.info => '\x1B[32m',
      LogLevel.warning => '\x1B[33m',
      LogLevel.error => '\x1B[91m',
    };
    final colored = '\x1B[90m$ts\x1B[0m '
        '$lvlAnsi$lvlCol\x1B[0m '
        '\x1B[34m$srcCol\x1B[0m '
        '$msg';
    try {
      stderr.writeln(colored);
    } catch (_) {
      quietStderr = true;
    }
  }
}

final RegExp _inlineBearerRe = RegExp(
  r'\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}',
  caseSensitive: false,
);

final RegExp _pemPrivateKeyRe = RegExp(
  r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----',
);

final RegExp _highConfidenceSecretRe = RegExp(
  r'\b(?:'
  r'sk-ant-[A-Za-z0-9_-]{20,}|'
  r'sk-(?:proj-)?[A-Za-z0-9_-]{20,}|'
  r'gh[pousr]_[A-Za-z0-9]{20,}|'
  r'github_pat_[A-Za-z0-9_]{20,}|'
  r'AIza[0-9A-Za-z_-]{35}|'
  r'AKIA[0-9A-Z]{16}|'
  r'xox[baprs]-[0-9A-Za-z-]{10,}|'
  r'eyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}'
  r')\b',
);

final RegExp _inlineSecretAssignRe = RegExp(
  r'(\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|passwd|devops_access_key|auth_token)\b\s*[:=]\s*["' "'" r']?)([^\s"' "'" r',;}{]{8,})',
  caseSensitive: false,
);

/// Masks high-confidence credentials (PEM private keys, Bearer tokens, API keys,
/// JWTs) in tool outputs returned to remote AI clients when `allow_secrets=false`.
String redactSensitiveText(String text) {
  if (text.isEmpty) return text;
  var out = text;
  if (out.contains('PRIVATE KEY-----')) {
    out = out.replaceAll(_pemPrivateKeyRe, '[REDACTED PRIVATE KEY]');
  }
  if (_inlineBearerRe.hasMatch(out)) {
    out = out.replaceAllMapped(_inlineBearerRe, (m) => '${m.group(1)}***');
  }
  if (_highConfidenceSecretRe.hasMatch(out)) {
    out = out.replaceAll(_highConfidenceSecretRe, '[REDACTED_SECRET]');
  }
  if (_inlineSecretAssignRe.hasMatch(out)) {
    out = out.replaceAllMapped(
      _inlineSecretAssignRe,
      (m) => '${m.group(1)}***',
    );
  }
  return out;
}

bool isSensitiveKeyName(String key) {
  final kl = key.trim().toLowerCase();
  if (kl == 'pin' || kl == 'pin_code' || kl == 'pincode') return true;
  return kl.contains('password') ||
      kl.contains('passwd') ||
      kl.contains('secret') ||
      kl.contains('token') ||
      kl.contains('api_key') ||
      kl.contains('apikey') ||
      kl.contains('authorization') ||
      kl.contains('cookie') ||
      kl.contains('private_key') ||
      kl.contains('credential');
}

dynamic _redactDynamic(dynamic value, int depth) {
  if (depth > 6 || value == null) return value;
  if (value is String) {
    if (_inlineBearerRe.hasMatch(value)) {
      return value.replaceAllMapped(_inlineBearerRe, (m) => '${m.group(1)}***');
    }
    return value;
  }
  if (value is Map) {
    final out = <String, dynamic>{};
    value.forEach((rawKey, v) {
      final k = rawKey.toString();
      out[k] = isSensitiveKeyName(k) ? '***' : _redactDynamic(v, depth + 1);
    });
    return out;
  }
  if (value is List) {
    return value.map((item) => _redactDynamic(item, depth + 1)).toList();
  }
  return value;
}

Map<String, dynamic> redactArgs(Map<String, dynamic> args) {
  final res = _redactDynamic(args, 0);
  return res is Map<String, dynamic> ? res : Map<String, dynamic>.from(res as Map);
}

dynamic _truncateEventDynamic(
  dynamic value, {
  required int maxStringLen,
  required int maxListItems,
  required int maxDepth,
  int depth = 0,
}) {
  if (value == null) return null;
  if (depth > maxDepth) return '... (max depth reached)';
  if (value is String) {
    if (value.length <= maxStringLen) return value;
    final lineCount = '\n'.allMatches(value).length + 1;
    return '${value.substring(0, maxStringLen)}\n... (truncated for activity feed, total ${value.length} chars, $lineCount lines)';
  }
  if (value is List) {
    final capped = value
        .take(maxListItems)
        .map(
          (item) => _truncateEventDynamic(
            item,
            maxStringLen: maxStringLen,
            maxListItems: maxListItems,
            maxDepth: maxDepth,
            depth: depth + 1,
          ),
        )
        .toList();
    if (value.length > maxListItems) {
      capped.add('... (+${value.length - maxListItems} more items)');
    }
    return capped;
  }
  if (value is Map) {
    final out = <String, dynamic>{};
    var count = 0;
    for (final entry in value.entries) {
      if (count >= maxListItems) {
        out['_truncated_keys'] = '+${value.length - count} more keys';
        break;
      }
      out[entry.key.toString()] = _truncateEventDynamic(
        entry.value,
        maxStringLen: maxStringLen,
        maxListItems: maxListItems,
        maxDepth: maxDepth,
        depth: depth + 1,
      );
      count++;
    }
    return out;
  }
  return value;
}

/// Returns a bounded, UI-safe copy of redacted tool arguments so large
/// payloads (e.g. 45KB `create_file` bodies) never stall the event bus,
/// SSE streams, search-blob indexing, or Flutter detail rendering.
Map<String, dynamic> truncateArgsForEvent(
  Map<String, dynamic> redactedArgs, {
  int maxStringLen = 1200,
  int maxListItems = 30,
  int maxDepth = 6,
}) {
  final res = _truncateEventDynamic(
    redactedArgs,
    maxStringLen: maxStringLen,
    maxListItems: maxListItems,
    maxDepth: maxDepth,
  );
  return res is Map<String, dynamic> ? res : Map<String, dynamic>.from(res as Map);
}

String abbrevValue(dynamic val, [int maxLen = 120, int depth = 0]) {
  if (depth > 6) return '...';
  if (val is String) {
    final masked = _inlineBearerRe.hasMatch(val)
        ? val.replaceAllMapped(_inlineBearerRe, (m) => '${m.group(1)}***')
        : val;
    final s = masked.replaceAll('\r', r'\r').replaceAll('\n', r'\n');
    if (s.length > maxLen) {
      return "'${s.substring(0, maxLen)}...' (len=${val.length})";
    }
    return "'$s'";
  }
  if (val is List) {
    if (val.length > 5) {
      final preview =
          val.take(3).map((e) => abbrevValue(e, 40, depth + 1)).join(', ');
      return '[$preview, ... (${val.length} items)]';
    }
    return '[${val.map((e) => abbrevValue(e, 60, depth + 1)).join(', ')}]';
  }
  if (val is Map) {
    final entries = val.entries.toList();
    final parts = <String>[];
    for (final e in entries.take(5)) {
      final k = e.key.toString();
      parts.add(
        isSensitiveKeyName(k)
            ? '$k=***'
            : '$k=${abbrevValue(e.value, 50, depth + 1)}',
      );
    }
    if (entries.length > 5) {
      parts.add('...(+${entries.length - 5})');
    }
    return '{${parts.join(', ')}}';
  }
  final s = '$val';
  return s.length > maxLen ? '${s.substring(0, maxLen)}...' : s;
}

String formatCallArgs(Map<String, dynamic> args) {
  final parts = <String>[];
  for (final e in args.entries) {
    parts.add(
      isSensitiveKeyName(e.key)
          ? '${e.key}=***'
          : '${e.key}=${abbrevValue(e.value)}',
    );
  }
  final joined = parts.join(', ');
  return joined.length > 320 ? '${joined.substring(0, 320)}... (truncated)' : joined;
}
