import 'dart:async';
import 'dart:collection';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:math';
import 'dart:typed_data';

import 'package:path/path.dart' as p;

import 'config.dart';
import 'encoding_utils.dart';
import 'logging_utils.dart';
import 'privileged_exec.dart';
import 'process_tools.dart';
import 'tool_types.dart';

class UndoSnapshot {
  final bool existed;
  final Uint8List? bytes;
  final String note;
  const UndoSnapshot({
    required this.existed,
    required this.bytes,
    required this.note,
  });

  int get byteSize => bytes?.length ?? 0;
}

/// Per-file async mutex preventing lost updates when parallel Agent tool calls
/// edit or patch the same file concurrently.
class FileAsyncMutex {
  final Map<String, Future<void>> _tails = {};

  static String _normKey(String filePath) {
    final norm = p.normalize(p.absolute(filePath));
    return Platform.isWindows ? norm.toLowerCase() : norm;
  }

  Future<T> synchronized<T>(String filePath, Future<T> Function() action) {
    final key = _normKey(filePath);
    final prev = _tails[key] ?? Future<void>.value();
    final done = Completer<void>();
    final nextTail = prev.whenComplete(() => done.future);
    _tails[key] = nextTail;

    return prev.then((_) => action()).whenComplete(() {
      if (!done.isCompleted) done.complete();
      if (identical(_tails[key], nextTail)) {
        _tails.remove(key);
      }
    });
  }
}

class UndoStore {
  final int maxPerFile;
  final int maxTotalBytes;
  final Map<String, ListQueue<UndoSnapshot>> _history = {};
  final ListQueue<(String, UndoSnapshot)> _globalOrder = ListQueue();
  int _totalBytes = 0;

  UndoStore({
    this.maxPerFile = 10,
    this.maxTotalBytes = 64 * 1024 * 1024,
  });

  int get totalBytes => _totalBytes;

  String _key(String filePath) {
    final norm = p.normalize(p.absolute(filePath));
    return Platform.isWindows ? norm.toLowerCase() : norm;
  }

  void save(File file, String note) {
    final k = _key(file.path);
    final existed = file.existsSync();
    Uint8List? data;
    if (existed) {
      final len = file.lengthSync();
      if (len <= maxTotalBytes) {
        data = file.readAsBytesSync();
      } else {
        return;
      }
    }
    _pushSnapshot(k, UndoSnapshot(existed: existed, bytes: data, note: note));
  }

  Future<void> savePath(String filePath, String note) async {
    final k = _key(filePath);
    final st = await PrivFs.stat(filePath);
    final existed = st.isFile;
    Uint8List? data;
    if (existed) {
      if (st.size > maxTotalBytes) return;
      data = await PrivFs.readBytes(filePath);
    }
    _pushSnapshot(k, UndoSnapshot(existed: existed, bytes: data, note: note));
  }

  void _pushSnapshot(String k, UndoSnapshot snap) {
    final q = _history.putIfAbsent(k, () => ListQueue<UndoSnapshot>());
    while (q.length >= maxPerFile) {
      final evicted = q.removeFirst();
      _removeFromGlobalOrder(k, evicted);
    }
    while (_totalBytes + snap.byteSize > maxTotalBytes &&
        _globalOrder.isNotEmpty) {
      final (oldKey, oldSnap) = _globalOrder.removeFirst();
      final oldQ = _history[oldKey];
      if (oldQ != null && oldQ.remove(oldSnap)) {
        _totalBytes -= oldSnap.byteSize;
        if (oldQ.isEmpty) _history.remove(oldKey);
      }
    }
    q.addLast(snap);
    _globalOrder.addLast((k, snap));
    _totalBytes += snap.byteSize;
  }

  void _removeFromGlobalOrder(String k, UndoSnapshot snap) {
    final kept = <(String, UndoSnapshot)>[];
    var removed = false;
    while (_globalOrder.isNotEmpty) {
      final pair = _globalOrder.removeFirst();
      if (!removed && pair.$1 == k && identical(pair.$2, snap)) {
        _totalBytes -= snap.byteSize;
        removed = true;
      } else {
        kept.add(pair);
      }
    }
    _globalOrder.addAll(kept);
  }

  UndoSnapshot? popPath(String filePath) {
    final k = _key(filePath);
    final q = _history[k];
    if (q == null || q.isEmpty) return null;
    final snap = q.removeLast();
    _removeFromGlobalOrder(k, snap);
    if (q.isEmpty) _history.remove(k);
    return snap;
  }

  UndoSnapshot? pop(File file) => popPath(file.path);
}

Future<List<String>> loadGitignorePatternsPath(String rootDirPath) async {
  final giPath = p.join(rootDirPath, '.gitignore');
  if (!await PrivFs.isFile(giPath)) return const <String>[];
  final out = <String>[];
  try {
    final dec = await PrivFs.readText(giPath);
    for (final line in splitLinesNoEol(dec.text)) {
      final s = line.trim();
      if (s.isNotEmpty && !s.startsWith('#') && !s.startsWith('!')) {
        out.add(s.replaceAll(RegExp(r'/+$'), ''));
      }
    }
  } catch (_) {}
  return out;
}

bool isIgnoredEntry(
  String relPosix,
  String name,
  List<String> giPatterns, {
  required bool showHidden,
}) {
  if (!showHidden && name.startsWith('.') && name != '.env.example') {
    return true;
  }
  if (defaultIgnoreDirs.contains(name)) return true;
  for (final pat in giPatterns) {
    if (wildcardMatch(name, pat) || wildcardMatch(relPosix, pat)) {
      return true;
    }
  }
  return false;
}

const Duration kDefaultFsWalkTimeout = Duration(seconds: 15);
const int kDefaultFsMaxScannedEntries = 50000;
const int kDefaultFsMaxScannedDirs = 5000;

/// Immutable, isolate-sendable snapshot of the active profile's filesystem
/// access policy so recursive traversals can enforce identical security rules
/// inside a background worker Isolate without touching main-isolate singletons.
class _FsAccessSnapshot {
  final bool allowAllRoots;
  final List<String> roots;
  final bool allowSecrets;
  final String configDirResolved;
  final String dataDirResolved;
  final String configFileResolved;

  const _FsAccessSnapshot({
    required this.allowAllRoots,
    required this.roots,
    required this.allowSecrets,
    required this.configDirResolved,
    required this.dataDirResolved,
    required this.configFileResolved,
  });

  factory _FsAccessSnapshot.capture(ServerConfig config) {
    final policy = getEffectivePolicy(config);
    final storage = StoragePaths.instance;
    return _FsAccessSnapshot(
      allowAllRoots: policy.allowAllRoots,
      roots: List<String>.unmodifiable(policy.roots),
      allowSecrets: policy.allowSecrets,
      configDirResolved: expandAndResolvePath(storage.configDir.path),
      dataDirResolved: expandAndResolvePath(storage.dataDir.path),
      configFileResolved: expandAndResolvePath(config.configFile.path),
    );
  }

  bool isAllowed(String candidatePath) {
    final norm = expandAndResolvePath(candidatePath);
    if (!allowAllRoots) {
      if (roots.isEmpty) return false;
      if (!roots.any((r) => matchesRootWhitelistRule(norm, r))) return false;
    }
    if (!allowSecrets) {
      final isSameCfg = Platform.isWindows
          ? norm.toLowerCase() == configFileResolved.toLowerCase()
          : norm == configFileResolved;
      if (isSameCfg ||
          isWithin(norm, configDirResolved) ||
          isWithin(norm, dataDirResolved)) {
        return false;
      }
      final baseLower = p.basename(norm).toLowerCase();
      if (baseLower != '.env.example') {
        for (final pat in secretFilenamePatterns) {
          if (wildcardMatch(baseLower, pat.toLowerCase(), caseSensitive: false)) {
            return false;
          }
        }
      }
      final parts = p.split(norm);
      if (parts.any((part) => secretDirParts.contains(part.toLowerCase()))) {
        return false;
      }
    }
    return true;
  }
}

class _FsWalkBudget {
  final Stopwatch _sw = Stopwatch()..start();
  final int maxTimeoutMs;
  int scannedEntries = 0;
  int scannedDirs = 0;
  String? stopReason;

  _FsWalkBudget({Duration timeout = kDefaultFsWalkTimeout})
      : maxTimeoutMs = timeout.inMilliseconds;

  bool get exceeded {
    if (stopReason != null) return true;
    if (_sw.elapsedMilliseconds >= maxTimeoutMs) {
      stopReason =
          'traversal time budget (${(maxTimeoutMs / 1000).toStringAsFixed(0)}s) reached after scanning $scannedEntries entries';
      return true;
    }
    if (scannedEntries >= kDefaultFsMaxScannedEntries) {
      stopReason = 'scan safety cap ($kDefaultFsMaxScannedEntries entries) reached';
      return true;
    }
    if (scannedDirs >= kDefaultFsMaxScannedDirs) {
      stopReason = 'directory safety cap ($kDefaultFsMaxScannedDirs dirs) reached';
      return true;
    }
    return false;
  }
}

String _listDirInWorker({
  required String rootPath,
  required int maxDepth,
  required bool showHidden,
  required int maxEntries,
  required List<String> giPatterns,
  required _FsAccessSnapshot access,
}) {
  final budget = _FsWalkBudget();
  final lines = <String>['$rootPath/'];
  var count = 0;
  var hitLimit = false;

  void walk(String curDir, int depth, String prefix) {
    if (depth > maxDepth || hitLimit || budget.exceeded) return;
    budget.scannedDirs++;
    List<FileSystemEntity> rawEntries;
    try {
      rawEntries = Directory(curDir).listSync(followLinks: false);
    } on FileSystemException {
      lines.add('$prefix[Permission Denied]');
      return;
    }

    final visible = <({String name, String path, bool isDir})>[];
    for (final e in rawEntries) {
      budget.scannedEntries++;
      if (budget.exceeded) break;
      final name = p.basename(e.path);
      final relPosix = p.relative(e.path, from: rootPath).replaceAll(r'\', '/');
      if (!isIgnoredEntry(relPosix, name, giPatterns, showHidden: showHidden) &&
          access.isAllowed(e.path)) {
        visible.add((name: name, path: e.path, isDir: e is Directory));
      }
    }

    visible.sort((a, b) {
      final aDir = a.isDir ? 0 : 1;
      final bDir = b.isDir ? 0 : 1;
      if (aDir != bDir) return aDir.compareTo(bDir);
      return a.name.toLowerCase().compareTo(b.name.toLowerCase());
    });

    for (var idx = 0; idx < visible.length; idx++) {
      if (count >= maxEntries) {
        hitLimit = true;
        return;
      }
      if (budget.exceeded) return;
      final entry = visible[idx];
      final isLast = idx == visible.length - 1;
      final connector = isLast ? '└── ' : '├── ';
      final childPrefix = prefix + (isLast ? '    ' : '│   ');
      count++;
      if (entry.isDir) {
        lines.add('$prefix$connector${entry.name}/');
        walk(entry.path, depth + 1, childPrefix);
      } else {
        var sz = 0;
        try {
          sz = File(entry.path).lengthSync();
        } catch (_) {}
        lines.add('$prefix$connector${entry.name} ($sz B)');
      }
    }
  }

  walk(rootPath, 1, '');
  if (budget.stopReason != null) {
    lines.add(
      '\n[Stopped early: ${budget.stopReason}. Narrow path or reduce max_depth.]',
    );
  } else if (hitLimit) {
    lines.add(
      '\n[Truncated at $maxEntries entries. Narrow path or reduce max_depth.]',
    );
  }
  return lines.join('\n');
}

String _globFilesInWorker({
  required String rootPath,
  required String pattern,
  required int maxResults,
  required String sortBy,
  required List<String> giPatterns,
  required _FsAccessSnapshot access,
}) {
  final budget = _FsWalkBudget();
  final matches = <({String path, int mtimeMs})>[];
  final normalizedPat =
      pattern.startsWith('**/') ? pattern.substring(3) : pattern;
  final collectCap = sortBy == 'mtime' ? max(maxResults * 4, 1000) : maxResults;

  void scan(String dirPath) {
    if (matches.length >= collectCap || budget.exceeded) return;
    budget.scannedDirs++;
    List<FileSystemEntity> rawEntries;
    try {
      rawEntries = Directory(dirPath).listSync(followLinks: false);
    } catch (_) {
      return;
    }

    final items = <({String name, String path, bool isDir})>[];
    for (final e in rawEntries) {
      budget.scannedEntries++;
      if (budget.exceeded) break;
      items.add((name: p.basename(e.path), path: e.path, isDir: e is Directory));
    }
    items.sort((a, b) => a.name.toLowerCase().compareTo(b.name.toLowerCase()));

    final subDirs = <String>[];
    for (final it in items) {
      if (matches.length >= collectCap || budget.exceeded) return;
      final relPosix =
          p.relative(it.path, from: rootPath).replaceAll(r'\', '/');
      if (isIgnoredEntry(relPosix, it.name, giPatterns, showHidden: false)) {
        continue;
      }
      if (it.isDir) {
        subDirs.add(it.path);
      } else {
        final matched = wildcardMatch(relPosix, pattern) ||
            wildcardMatch(relPosix, normalizedPat) ||
            wildcardMatch(it.name, pattern) ||
            wildcardMatch(it.name, normalizedPat);
        if (matched && access.isAllowed(it.path)) {
          var mtime = 0;
          if (sortBy == 'mtime') {
            try {
              mtime = File(it.path).lastModifiedSync().millisecondsSinceEpoch;
            } catch (_) {}
          }
          matches.add((path: it.path, mtimeMs: mtime));
          if (matches.length >= collectCap) return;
        }
      }
    }
    for (final sd in subDirs) {
      if (matches.length >= collectCap || budget.exceeded) return;
      scan(sd);
    }
  }

  scan(rootPath);
  if (matches.isEmpty) {
    if (budget.stopReason != null) {
      return "No files matched '$pattern' before stopping (${budget.stopReason}). Narrow the target path.";
    }
    return "No files matched '$pattern' under $rootPath.";
  }
  if (sortBy == 'mtime') {
    matches.sort((a, b) => b.mtimeMs.compareTo(a.mtimeMs));
  }
  final truncatedByCount = matches.length > maxResults;
  final shown =
      matches.take(maxResults).map((e) => e.path).toList(growable: false);
  final suffixParts = <String>[];
  if (truncatedByCount || matches.length >= maxResults) {
    suffixParts.add(
      '[Showing first $maxResults matches${sortBy == 'mtime' ? ' (newest first)' : ''}]',
    );
  }
  if (budget.stopReason != null) {
    suffixParts.add('[Stopped early: ${budget.stopReason}; narrow path for full scan]');
  }
  final suffix = suffixParts.isEmpty ? '' : '\n${suffixParts.join('\n')}';
  return '${shown.join('\n')}$suffix';
}

const int _kSearchMaxLineChars = 500;

String _truncateSearchLine(String line) {
  if (line.length <= _kSearchMaxLineChars) return line;
  return '${line.substring(0, _kSearchMaxLineChars)}... [line truncated, ${line.length} chars]';
}

String _searchTextInWorker({
  required String targetPath,
  required bool targetIsFile,
  required String pattern,
  required bool useRegex,
  required bool caseSensitive,
  required String? globFilter,
  required int contextLines,
  required int maxResults,
  required bool filesOnly,
  required int maxOutputChars,
  required List<String> giPatterns,
  required _FsAccessSnapshot access,
}) {
  final RegExp compiled;
  try {
    compiled = RegExp(
      useRegex ? pattern : RegExp.escape(pattern),
      caseSensitive: caseSensitive,
    );
  } on FormatException catch (e) {
    return "Error: Invalid regex '$pattern': ${e.message}";
  }

  final budget = _FsWalkBudget();
  final hits = <String>[];
  var matchCount = 0;
  var totalChars = 0;
  var hitCharCap = false;

  void addHit(String line) {
    hits.add(line);
    totalChars += line.length + 1;
    if (totalChars >= maxOutputChars) {
      hitCharCap = true;
    }
  }

  bool scanFile(String fpPath) {
    int fpSize;
    try {
      fpSize = File(fpPath).lengthSync();
    } catch (_) {
      return false;
    }
    if (fpSize > 8 * 1024 * 1024) return false;
    DecodedTextFile dec;
    try {
      dec = readTextSmart(File(fpPath));
    } catch (_) {
      return false;
    }
    final fileLines = splitLinesNoEol(dec.text);
    for (var idx = 1; idx <= fileLines.length; idx++) {
      final line = fileLines[idx - 1];
      if (compiled.hasMatch(line)) {
        matchCount++;
        if (filesOnly) {
          addHit(fpPath);
          if (matchCount >= maxResults || hitCharCap) {
            hits.add('... [Stopped after $matchCount matching files]');
            return true;
          }
          return false;
        }
        if (contextLines == 0) {
          addHit('$fpPath:$idx:${_truncateSearchLine(line)}');
        } else {
          final startC = max(1, idx - contextLines);
          final endC = min(fileLines.length, idx + contextLines);
          addHit('--- $fpPath:$idx ---');
          for (var ci = startC; ci <= endC; ci++) {
            final marker = ci == idx ? '>' : ' ';
            addHit('$marker $ci: ${_truncateSearchLine(fileLines[ci - 1])}');
          }
        }
        if (matchCount >= maxResults || hitCharCap) {
          hits.add(
            hitCharCap
                ? '... [Stopped: character budget ($maxOutputChars) reached]'
                : '... [Stopped after $maxResults matches]',
          );
          return true;
        }
      }
    }
    return false;
  }

  if (targetIsFile) {
    scanFile(targetPath);
  } else {
    void walk(String dirPath) {
      if (matchCount >= maxResults || hitCharCap || budget.exceeded) return;
      budget.scannedDirs++;
      List<FileSystemEntity> rawEntries;
      try {
        rawEntries = Directory(dirPath).listSync(followLinks: false);
      } catch (_) {
        return;
      }
      final children = <({String name, String path, bool isDir})>[];
      for (final e in rawEntries) {
        budget.scannedEntries++;
        if (budget.exceeded) break;
        children.add(
          (name: p.basename(e.path), path: e.path, isDir: e is Directory),
        );
      }
      children.sort(
        (a, b) => a.name.toLowerCase().compareTo(b.name.toLowerCase()),
      );
      for (final ch in children) {
        if (matchCount >= maxResults || hitCharCap || budget.exceeded) return;
        final relPosix =
            p.relative(ch.path, from: targetPath).replaceAll(r'\', '/');
        if (isIgnoredEntry(relPosix, ch.name, giPatterns, showHidden: false)) {
          continue;
        }
        if (ch.isDir) {
          walk(ch.path);
        } else {
          if (globFilter != null &&
              globFilter.isNotEmpty &&
              !wildcardMatch(ch.name, globFilter)) {
            continue;
          }
          if (access.isAllowed(ch.path)) {
            if (scanFile(ch.path)) return;
          }
        }
      }
    }

    walk(targetPath);
  }

  if (hits.isEmpty) {
    if (budget.stopReason != null) {
      return "No matches found for '$pattern' before stopping (${budget.stopReason}). Narrow the target path.";
    }
    return "No matches found for '$pattern' in $targetPath.";
  }
  if (budget.stopReason != null && matchCount < maxResults && !hitCharCap) {
    hits.add('... [Stopped early: ${budget.stopReason}; narrow path for full search]');
  }
  return hits.join('\n');
}

({List<String> files, String? stopReason}) _collectReplaceCandidatesInWorker({
  required String targetPath,
  required String? globFilter,
  required List<String> giPatterns,
  required _FsAccessSnapshot access,
}) {
  final budget = _FsWalkBudget();
  final candidates = <String>[];

  void walk(String dirPath) {
    if (budget.exceeded) return;
    budget.scannedDirs++;
    List<FileSystemEntity> rawEntries;
    try {
      rawEntries = Directory(dirPath).listSync(followLinks: false);
    } catch (_) {
      return;
    }
    final children = <({String name, String path, bool isDir})>[];
    for (final e in rawEntries) {
      budget.scannedEntries++;
      if (budget.exceeded) break;
      children.add(
        (name: p.basename(e.path), path: e.path, isDir: e is Directory),
      );
    }
    children.sort(
      (a, b) => a.name.toLowerCase().compareTo(b.name.toLowerCase()),
    );
    for (final ch in children) {
      if (budget.exceeded) return;
      final relPosix =
          p.relative(ch.path, from: targetPath).replaceAll(r'\', '/');
      if (isIgnoredEntry(relPosix, ch.name, giPatterns, showHidden: false)) {
        continue;
      }
      if (ch.isDir) {
        walk(ch.path);
      } else {
        if (globFilter != null &&
            globFilter.isNotEmpty &&
            !wildcardMatch(ch.name, globFilter)) {
          continue;
        }
        if (access.isAllowed(ch.path)) {
          candidates.add(ch.path);
        }
      }
    }
  }

  walk(targetPath);
  return (files: candidates, stopReason: budget.stopReason);
}

String _formatLocalTime(DateTime dt) {
  String two(int n) => n.toString().padLeft(2, '0');
  final l = dt.toLocal();
  return '${l.year}-${two(l.month)}-${two(l.day)} ${two(l.hour)}:${two(l.minute)}:${two(l.second)}';
}

const int _kStatMaxFullReadBytes = 2 * 1024 * 1024;
const int _kStatMaxStreamCountBytes = 64 * 1024 * 1024;

Map<String, dynamic> _statLargeFileInWorker(String filePath, int totalSize) {
  final f = File(filePath);
  final raf = f.openSync(mode: FileMode.read);
  try {
    final sampleLen = min(totalSize, 8192);
    final sample = raf.readSync(sampleLen);
    if (isBinaryBytes(sample)) {
      return const {'is_binary': true};
    }

    var hasCrlf = false;
    for (var i = 0; i < sample.length - 1; i++) {
      if (sample[i] == 13 && sample[i + 1] == 10) {
        hasCrlf = true;
        break;
      }
    }
    var encoding = 'utf-8';
    if (sample.length >= 3 &&
        sample[0] == 0xEF &&
        sample[1] == 0xBB &&
        sample[2] == 0xBF) {
      encoding = 'utf-8';
    } else {
      try {
        utf8.decode(sample, allowMalformed: false);
        encoding = 'utf-8';
      } catch (_) {
        encoding = 'gbk';
      }
    }

    if (totalSize > _kStatMaxStreamCountBytes) {
      var sampleLines = 0;
      for (final b in sample) {
        if (b == 10) sampleLines++;
      }
      final estLines = sample.isEmpty
          ? 0
          : max(1, (sampleLines * (totalSize / sample.length)).round());
      return {
        'is_binary': false,
        'encoding': encoding,
        'newline': hasCrlf ? 'CRLF' : 'LF',
        'estimated_lines': estLines,
        'estimated_tokens': max(1, totalSize ~/ 4),
        'sampled': true,
      };
    }

    // Stream-count newline bytes in 64KB chunks with O(1) memory
    raf.setPositionSync(0);
    final buf = Uint8List(65536);
    var newlineCount = 0;
    var lastByte = -1;
    while (true) {
      final n = raf.readIntoSync(buf);
      if (n <= 0) break;
      for (var i = 0; i < n; i++) {
        if (buf[i] == 10) newlineCount++;
      }
      lastByte = buf[n - 1];
    }
    final totalLines = totalSize == 0
        ? 0
        : (lastByte == 10 ? newlineCount : newlineCount + 1);
    return {
      'is_binary': false,
      'encoding': encoding,
      'newline': hasCrlf ? 'CRLF' : 'LF',
      'total_lines': totalLines,
      'estimated_tokens': max(1, totalSize ~/ 4),
    };
  } finally {
    raf.closeSync();
  }
}

final Map<String, ({String? path, DateTime checkedAt})> _execPathCache = {};

/// Streams a bounded slice of a large (>2MB) text file inside a worker Isolate
/// with O(limit) memory instead of loading the entire file into RAM.
Map<String, dynamic> _readLargeFileSliceInWorker({
  required String filePath,
  required int totalSize,
  required int offset,
  required int limit,
  required bool tailMode,
}) {
  final f = File(filePath);
  final raf = f.openSync(mode: FileMode.read);
  try {
    final sampleLen = min(totalSize, 8192);
    final sample = raf.readSync(sampleLen);
    if (isBinaryBytes(sample)) {
      return {'error': "'$filePath' appears to be a binary file."};
    }

    if (totalSize == 0) {
      return {'empty': true};
    }

    var startPos = 0;
    if (sample.length >= 3 &&
        sample[0] == 0xEF &&
        sample[1] == 0xBB &&
        sample[2] == 0xBF) {
      startPos = 3;
    }

    if (tailMode) {
      // Read backwards in 64KB chunks until we capture at least `limit` lines
      // (capped at 4MB of tail bytes to guard against single giant lines).
      const maxTailBytes = 4 * 1024 * 1024;
      final wantLines = limit.clamp(1, 2000);
      var pos = totalSize;
      var collected = 0;
      var newlineCount = 0;
      final chunks = <Uint8List>[];
      while (pos > startPos && collected < maxTailBytes) {
        final readLen = min(65536, pos - startPos);
        pos -= readLen;
        raf.setPositionSync(pos);
        final chunk = raf.readSync(readLen);
        chunks.add(chunk);
        collected += chunk.length;
        for (var i = 0; i < chunk.length; i++) {
          if (chunk[i] == 10) newlineCount++;
        }
        if (newlineCount > wantLines + 1) break;
      }
      final merged = BytesBuilder(copy: false);
      for (var i = chunks.length - 1; i >= 0; i--) {
        merged.add(chunks[i]);
      }
      final tailText = decodeBytesSmart(merged.takeBytes());
      var tailLines = splitLinesNoEol(tailText);
      // If we started mid-file, drop the partial first line unless we hit BOF
      if (pos > startPos && tailLines.length > wantLines) {
        tailLines = tailLines.sublist(tailLines.length - wantLines);
      } else if (tailLines.length > wantLines) {
        tailLines = tailLines.sublist(tailLines.length - wantLines);
      }
      // Estimate or count exact total lines if <= 64MB
      int? exactTotal;
      if (totalSize <= _kStatMaxStreamCountBytes) {
        raf.setPositionSync(0);
        final buf = Uint8List(65536);
        var nl = 0;
        var lastB = -1;
        while (true) {
          final n = raf.readIntoSync(buf);
          if (n <= 0) break;
          for (var i = 0; i < n; i++) {
            if (buf[i] == 10) nl++;
          }
          lastB = buf[n - 1];
        }
        exactTotal = lastB == 10 ? nl : nl + 1;
      }
      final endLineNum = exactTotal ?? tailLines.length;
      final startLineNum = exactTotal != null
          ? max(1, exactTotal - tailLines.length + 1)
          : 1;
      return {
        'lines': tailLines,
        'start_line': startLineNum,
        'end_line': endLineNum,
        'total_lines': exactTotal,
        'tail_only': exactTotal == null,
      };
    }

    // Forward streaming slice for lines `safeOffset .. safeEnd`
    final safeOffset = max(1, offset);
    final safeLimit = limit.clamp(1, 2000);
    final safeEnd = safeOffset + safeLimit - 1;
    raf.setPositionSync(startPos);
    final buf = Uint8List(65536);
    final lineBuf = BytesBuilder(copy: false);
    final selected = <String>[];
    var curLine = 1;
    var hasMore = false;
    var lastByte = -1;
    var countRemainingTotal = totalSize <= _kStatMaxStreamCountBytes;
    var totalNewlines = 0;

    void finishLine() {
      if (curLine >= safeOffset && curLine <= safeEnd) {
        var rawLine = lineBuf.takeBytes();
        if (rawLine.isNotEmpty && rawLine.last == 13) {
          rawLine = Uint8List.sublistView(rawLine, 0, rawLine.length - 1);
        }
        selected.add(decodeBytesSmart(rawLine));
      } else {
        lineBuf.clear();
      }
      curLine++;
    }

    outer:
    while (true) {
      final n = raf.readIntoSync(buf);
      if (n <= 0) break;
      lastByte = buf[n - 1];
      for (var i = 0; i < n; i++) {
        final b = buf[i];
        if (b == 10) {
          totalNewlines++;
          if (curLine <= safeEnd) {
            finishLine();
          } else {
            hasMore = true;
            curLine++;
            if (!countRemainingTotal) break outer;
          }
        } else if (curLine >= safeOffset && curLine <= safeEnd) {
          if (lineBuf.length < 256 * 1024) {
            lineBuf.addByte(b);
          }
        } else if (curLine > safeEnd) {
          hasMore = true;
          if (!countRemainingTotal) break outer;
        }
      }
    }

    if (lineBuf.isNotEmpty && curLine >= safeOffset && curLine <= safeEnd) {
      finishLine();
    }

    final exactTotal = countRemainingTotal
        ? (lastByte == 10 ? totalNewlines : totalNewlines + 1)
        : null;
    if (selected.isEmpty) {
      return {
        'offset_exceeded': true,
        'total_lines': exactTotal ?? (curLine - 1),
      };
    }
    return {
      'lines': selected,
      'start_line': safeOffset,
      'end_line': safeOffset + selected.length - 1,
      'total_lines': exactTotal,
      'has_more': exactTotal != null
          ? (safeOffset + selected.length - 1) < exactTotal
          : hasMore,
    };
  } finally {
    raf.closeSync();
  }
}

String _expandRegexReplacement(Match match, String template) {
  if (!template.contains(r'$')) return template;
  final buf = StringBuffer();
  for (var i = 0; i < template.length; i++) {
    final ch = template[i];
    if (ch == r'$' && i + 1 < template.length) {
      final next = template[i + 1];
      if (next == r'$') {
        buf.write(r'$');
        i++;
        continue;
      }
      if (next == '{') {
        final close = template.indexOf('}', i + 2);
        if (close > i + 2) {
          final idx = int.tryParse(template.substring(i + 2, close));
          if (idx != null && idx >= 0 && idx <= match.groupCount) {
            buf.write(match.group(idx) ?? '');
            i = close;
            continue;
          }
        }
      } else {
        final code = next.codeUnitAt(0);
        if (code >= 48 && code <= 57) {
          var end = i + 2;
          while (end < template.length &&
              template.codeUnitAt(end) >= 48 &&
              template.codeUnitAt(end) <= 57) {
            final cand = int.tryParse(template.substring(i + 1, end + 1));
            if (cand != null && cand <= match.groupCount) {
              end++;
            } else {
              break;
            }
          }
          final idx = int.tryParse(template.substring(i + 1, end));
          if (idx != null && idx >= 0 && idx <= match.groupCount) {
            buf.write(match.group(idx) ?? '');
            i = end - 1;
            continue;
          }
        }
      }
    }
    buf.write(ch);
  }
  return buf.toString();
}

String? _findExecutableInPath(String cmd) {
  final cached = _execPathCache[cmd];
  if (cached != null &&
      DateTime.now().difference(cached.checkedAt).inSeconds < 60) {
    return cached.path;
  }
  final exeNames = Platform.isWindows ? ['$cmd.exe', '$cmd.cmd', cmd] : [cmd];
  final pathEnv = Platform.environment['PATH'] ?? '';
  final sep = Platform.isWindows ? ';' : ':';
  String? found;
  for (final dir in pathEnv.split(sep)) {
    final trimmed = dir.trim();
    if (trimmed.isEmpty) continue;
    for (final name in exeNames) {
      final f = File(p.join(trimmed, name));
      if (f.existsSync()) {
        found = f.path;
        break;
      }
    }
    if (found != null) break;
  }
  _execPathCache[cmd] = (path: found, checkedAt: DateTime.now());
  return found;
}

void registerFileTools(
  RegisterToolFn registerTool,
  ServerConfig config,
  UndoStore undoStore,
) {
  const jsonEncoder = JsonEncoder.withIndent('  ');
  final fileMutex = FileAsyncMutex();

  String resolveTarget(String rawPath) {
    final roots = getEffectivePolicy(config).effectiveRoots;
    return normalizePath(rawPath, roots);
  }

  Future<String> readFileImpl({
    required String rawPath,
    int offset = 1,
    int limit = 200,
    bool tail = false,
  }) async {
    final policy = getEffectivePolicy(config);
    final targetPath = resolveTarget(rawPath);
    final err = checkAccess(targetPath, config);
    if (err != null) return 'Error: $err';

    final st = await PrivFs.stat(targetPath);
    if (!st.isFile) {
      return 'Error: Not a file or does not exist: $targetPath';
    }

    final isTailMode = tail || offset < 0;
    final effectiveLimit =
        (offset < 0 ? offset.abs() : limit).clamp(1, 2000);

    // Stream-slice large files (> 2MB) in a worker Isolate with O(limit) RAM
    if (st.size > _kStatMaxFullReadBytes &&
        !await PrivFs.useBridgeForPath(targetPath)) {
      final slice = await Isolate.run(
        () => _readLargeFileSliceInWorker(
          filePath: targetPath,
          totalSize: st.size,
          offset: offset,
          limit: effectiveLimit,
          tailMode: isTailMode,
        ),
      );
      if (slice['error'] != null) {
        final msg = slice['error'].toString();
        if (msg.contains('binary file')) {
          return 'Error: $msg '
              'Tip: MCP text tools only read text; to download or transfer binary files via HTTP without token bloat, '
              'call manage_expose(action="open", target=${jsonEncode(targetPath)}) and fetch its direct_file_url '
              '(or pass allow_upload=true to upload/replace binary files via HTTP PUT/POST).';
        }
        return 'Error: $msg';
      }
      if (slice['empty'] == true) {
        return 'File: $targetPath (empty file, 0 lines)';
      }
      if (slice['offset_exceeded'] == true) {
        return 'Error: offset $offset exceeds total lines (${slice['total_lines']}) in $targetPath.';
      }
      final lines = ((slice['lines'] as List?) ?? const [])
          .map((e) => e.toString())
          .toList();
      final startLine = (slice['start_line'] as int?) ?? 1;
      final endLine = (slice['end_line'] as int?) ?? (startLine + lines.length - 1);
      final totalLines = slice['total_lines'] as int?;
      final tailOnly = slice['tail_only'] == true;
      final hasMore = slice['has_more'] == true;
      final width = endLine.toString().length;
      final numbered = <String>[];
      for (var i = 0; i < lines.length; i++) {
        final lineNum = startLine + i;
        final label = tailOnly ? 'tail-${lines.length - i}' : lineNum.toString().padLeft(width);
        numbered.add('$label | ${lines[i]}');
      }
      var joined = numbered.join('\n');
      if (!policy.allowSecrets && policy.redactSensitiveOutputs) {
        joined = redactSensitiveText(joined);
      }
      final (body, truncated) = truncateHeadTail(joined, config.maxReadChars);
      final totalLabel = totalLines != null
          ? 'of $totalLines'
          : '(large file ${(st.size / 1048576).toStringAsFixed(1)} MB)';
      final header = tailOnly
          ? 'File: $targetPath (last ${lines.length} lines, $totalLabel)'
          : 'File: $targetPath (lines $startLine-$endLine $totalLabel)';
      final footerBuf = StringBuffer();
      if (!isTailMode && hasMore) {
        footerBuf.write(
          '\n\n[More lines available: call read_file(path=${jsonEncode(targetPath)}, offset=${endLine + 1}, limit=$effectiveLimit)]',
        );
      }
      if (truncated) {
        footerBuf.write('\n[Output was character-truncated; use a smaller limit.]');
      }
      return '$header\n$body$footerBuf';
    }

    final DecodedTextFile decoded;
    try {
      decoded = await PrivFs.readText(targetPath);
    } on FormatException catch (e) {
      if (e.message.contains('binary file')) {
        return 'Error: ${e.message} '
            'Tip: MCP text tools only read text; to download or transfer binary files via HTTP without token bloat, '
            'call manage_expose(action="open", target=${jsonEncode(targetPath)}) and fetch its direct_file_url '
            '(or pass allow_upload=true to upload/replace binary files via HTTP PUT/POST).';
      }
      return 'Error: ${e.message}';
    } catch (e) {
      return 'Error: $e';
    }

    final lines = splitLinesNoEol(decoded.text);
    final total = lines.length;
    if (total == 0) {
      return 'File: $targetPath (empty file, 0 lines)';
    }

    final int safeOffset;
    final int end;
    if (isTailMode) {
      safeOffset = max(1, total - effectiveLimit + 1);
      end = total;
    } else {
      if (offset > total) {
        return 'Error: offset $offset exceeds total lines ($total) in $targetPath.';
      }
      safeOffset = max(1, offset);
      end = min(total, safeOffset + effectiveLimit - 1);
    }
    final width = end.toString().length;
    final numbered = <String>[];
    for (var i = safeOffset; i <= end; i++) {
      numbered.add('${i.toString().padLeft(width)} | ${lines[i - 1]}');
    }
    var joined = numbered.join('\n');
    if (!policy.allowSecrets && policy.redactSensitiveOutputs) {
      joined = redactSensitiveText(joined);
    }
    final (body, truncated) = truncateHeadTail(joined, config.maxReadChars);

    final header = 'File: $targetPath (lines $safeOffset-$end of $total)';
    final footerBuf = StringBuffer();
    if (end < total) {
      footerBuf.write(
        '\n\n[More lines available: call read_file(path=${jsonEncode(targetPath)}, offset=${end + 1}, limit=$effectiveLimit)]',
      );
    }
    if (truncated) {
      footerBuf.write('\n[Output was character-truncated; use a smaller limit.]');
    }
    return '$header\n$body$footerBuf';
  }

  registerTool(
    name: 'stat_file',
    description:
        'Check file or directory metadata (size, line count, estimated tokens, type) before reading.',
    annotations: readOnlyAnn,
    inputSchema: {
      'type': 'object',
      'properties': {
        'path': {
          'type': 'string',
          'description': 'Absolute or relative file/directory path.',
        },
      },
      'required': ['path'],
    },
    handler: (args) async {
      final rawPath = (args['path'] ?? '').toString();
      if (rawPath.isEmpty) return "Error: 'path' is required.";
      final targetPath = resolveTarget(rawPath);
      final err = checkAccess(targetPath, config);
      if (err != null) return 'Error: $err';

      final st = await PrivFs.stat(targetPath);
      if (!st.exists) {
        return 'Error: Path does not exist: $targetPath';
      }
      final info = <String, dynamic>{
        'path': targetPath,
        'type': st.isDirectory ? 'directory' : 'file',
        'size_bytes': st.size,
        'modified_time': _formatLocalTime(st.modified),
      };
      if (st.isFile) {
        if (st.size <= _kStatMaxFullReadBytes) {
          try {
            final dec = await PrivFs.readText(targetPath);
            final lines = splitLinesNoEol(dec.text);
            info.addAll({
              'is_binary': false,
              'encoding': dec.encoding == 'utf-8-bom' ? 'utf-8' : dec.encoding,
              'newline': dec.newline == '\r\n' ? 'CRLF' : 'LF',
              'total_lines': lines.length,
              'total_chars': dec.text.length,
              'estimated_tokens': max(1, dec.text.length ~/ 4),
            });
          } on FormatException {
            info['is_binary'] = true;
          } catch (_) {}
        } else if (!await PrivFs.useBridgeForPath(targetPath)) {
          try {
            final largeStats = await Isolate.run(
              () => _statLargeFileInWorker(targetPath, st.size),
            );
            info.addAll(largeStats);
          } catch (_) {}
        } else {
          info.addAll({
            'estimated_tokens': max(1, st.size ~/ 4),
            'skipped_content_scan': true,
          });
        }
      }
      return jsonEncoder.convert(info);
    },
  );

  registerTool(
    name: 'read_file',
    description:
        'Read a text file with line numbers, streaming range slicing, or tail mode (tail=true or negative offset like -100 to read last 100 lines). '
        'Text files only; for binary/media files (PDF, images, Office, APK, ZIP, audio/video), call manage_expose(action="open", target=path) and HTTP GET direct_file_url.',
    annotations: readOnlyAnn,
    inputSchema: {
      'type': 'object',
      'properties': {
        'path': {'type': 'string', 'description': 'File path to read.'},
        'offset': {
          'type': 'integer',
          'description':
              '1-based starting line number, or negative value (e.g. -100) to read the last N lines.',
          'default': 1,
        },
        'limit': {
          'type': 'integer',
          'description': 'Maximum number of lines to return.',
          'default': 200,
          'minimum': 1,
          'maximum': 2000,
        },
        'tail': {
          'type': 'boolean',
          'description': 'When true, read the last `limit` lines of the file.',
          'default': false,
        },
      },
      'required': ['path'],
    },
    handler: (args) async {
      final rawPath = (args['path'] ?? '').toString();
      final offset = int.tryParse('${args['offset'] ?? 1}') ?? 1;
      final limit = int.tryParse('${args['limit'] ?? 200}') ?? 200;
      final tail = args['tail'] == true;
      return readFileImpl(
        rawPath: rawPath,
        offset: offset,
        limit: limit,
        tail: tail,
      );
    },
  );

  registerTool(
    name: 'read_files',
    description:
        'Batch-read multiple files in a single tool call to reduce round-trips. Each item can be a path string or {path, offset, limit, tail}.',
    annotations: readOnlyAnn,
    inputSchema: {
      'type': 'object',
      'properties': {
        'paths': {
          'type': 'array',
          'items': {
            'description':
                'File path string, or object {"path": "...", "offset": 1, "limit": 150, "tail": false}.',
          },
          'description': 'List of file paths or range specs to read in one batch (max 20).',
        },
        'max_lines_per_file': {
          'type': 'integer',
          'description': 'Default max lines per file.',
          'default': 150,
          'minimum': 1,
          'maximum': 500,
        },
      },
      'required': ['paths'],
    },
    handler: (args) async {
      final rawList = (args['paths'] as List?) ?? const [];
      if (rawList.length > 20) {
        return 'Error: Maximum 20 files per batch.';
      }
      final maxLines =
          (int.tryParse('${args['max_lines_per_file'] ?? 150}') ?? 150)
              .clamp(1, 500);
      final readEntries = await Future.wait(
        rawList.map((item) async {
          if (item is Map) {
            final pStr = (item['path'] ?? '').toString();
            final off = int.tryParse('${item['offset'] ?? 1}') ?? 1;
            final lim =
                (int.tryParse('${item['limit'] ?? maxLines}') ?? maxLines)
                    .clamp(1, 1000);
            final tail = item['tail'] == true;
            final res = await readFileImpl(
              rawPath: pStr,
              offset: off,
              limit: lim,
              tail: tail,
            );
            return (pStr, res);
          }
          final pStr = item.toString();
          final res =
              await readFileImpl(rawPath: pStr, offset: 1, limit: maxLines);
          return (pStr, res);
        }),
      );
      final chunks = <String>[];
      var totalChars = 0;
      for (final (pStr, res) in readEntries) {
        if (totalChars + res.length > config.maxReadChars) {
          chunks.add(
            '=== $pStr ===\n[Skipped: batch character budget reached; read individually]',
          );
          continue;
        }
        chunks.add(res);
        totalChars += res.length;
      }
      return chunks.join('\n\n---\n\n');
    },
  );

  registerTool(
    name: 'list_dir',
    description:
        'List directory contents as a clean tree, skipping .git, node_modules, build, and .gitignore matches.',
    annotations: readOnlyAnn,
    inputSchema: {
      'type': 'object',
      'properties': {
        'path': {
          'type': 'string',
          'description': 'Directory path to list.',
          'default': '.',
        },
        'max_depth': {
          'type': 'integer',
          'description': 'Directory traversal depth (1 = immediate children).',
          'default': 2,
          'minimum': 1,
          'maximum': 6,
        },
        'show_hidden': {
          'type': 'boolean',
          'description': 'Include dotfiles/hidden entries.',
          'default': false,
        },
        'max_entries': {
          'type': 'integer',
          'description': 'Maximum entries to return.',
          'default': 300,
          'minimum': 10,
          'maximum': 1000,
        },
      },
    },
    handler: (args) async {
      final rawPath = (args['path'] ?? '.').toString();
      final maxDepth =
          (int.tryParse('${args['max_depth'] ?? 2}') ?? 2).clamp(1, 6);
      final showHidden = args['show_hidden'] == true;
      final maxEntries =
          (int.tryParse('${args['max_entries'] ?? 300}') ?? 300)
              .clamp(10, 1000);

      final rootPath = resolveTarget(rawPath);
      final err = checkAccess(rootPath, config);
      if (err != null) return 'Error: $err';
      if (!await PrivFs.isDirectory(rootPath)) {
        return 'Error: Not a directory: $rootPath';
      }

      final giPatterns = await loadGitignorePatternsPath(rootPath);
      if (!await PrivFs.useBridgeForPath(rootPath)) {
        final access = _FsAccessSnapshot.capture(config);
        return Isolate.run(
          () => _listDirInWorker(
            rootPath: rootPath,
            maxDepth: maxDepth,
            showHidden: showHidden,
            maxEntries: maxEntries,
            giPatterns: giPatterns,
            access: access,
          ),
        );
      }

      final budget = _FsWalkBudget();
      final lines = <String>['$rootPath/'];
      var count = 0;
      var hitLimit = false;

      Future<void> walk(String curDir, int depth, String prefix) async {
        if (depth > maxDepth || hitLimit || budget.exceeded) return;
        budget.scannedDirs++;
        if (budget.scannedDirs % 16 == 0) {
          await Future<void>.delayed(Duration.zero);
        }
        List<PrivDirEntry> entries;
        try {
          entries = await PrivFs.listDir(curDir);
        } on FileSystemException {
          lines.add('$prefix[Permission Denied]');
          return;
        }
        entries.sort((a, b) {
          final aDir = a.isDirectory ? 0 : 1;
          final bDir = b.isDirectory ? 0 : 1;
          if (aDir != bDir) return aDir.compareTo(bDir);
          return a.name.toLowerCase().compareTo(b.name.toLowerCase());
        });

        final visible = <PrivDirEntry>[];
        for (final e in entries) {
          budget.scannedEntries++;
          if (budget.exceeded) break;
          final relPosix =
              p.relative(e.path, from: rootPath).replaceAll(r'\', '/');
          if (!isIgnoredEntry(
                relPosix,
                e.name,
                giPatterns,
                showHidden: showHidden,
              ) &&
              checkAccess(e.path, config) == null) {
            visible.add(e);
          }
        }

        for (var idx = 0; idx < visible.length; idx++) {
          if (count >= maxEntries) {
            hitLimit = true;
            return;
          }
          if (budget.exceeded) return;
          final entry = visible[idx];
          final isLast = idx == visible.length - 1;
          final connector = isLast ? '└── ' : '├── ';
          final childPrefix = prefix + (isLast ? '    ' : '│   ');
          count++;
          if (entry.isDirectory) {
            lines.add('$prefix$connector${entry.name}/');
            await walk(entry.path, depth + 1, childPrefix);
          } else {
            lines.add('$prefix$connector${entry.name} (${entry.size} B)');
          }
        }
      }

      await walk(rootPath, 1, '');
      if (budget.stopReason != null) {
        lines.add(
          '\n[Stopped early: ${budget.stopReason}. Narrow path or reduce max_depth.]',
        );
      } else if (hitLimit) {
        lines.add(
          '\n[Truncated at $maxEntries entries. Narrow path or reduce max_depth.]',
        );
      }
      return lines.join('\n');
    },
  );
  registerTool(
    name: 'glob_files',
    description:
        'Find files matching a glob pattern while respecting default ignore directories. Supports sorting by name or mtime (newest first).',
    annotations: readOnlyAnn,
    inputSchema: {
      'type': 'object',
      'properties': {
        'pattern': {
          'type': 'string',
          'description': "Glob pattern, e.g. '**/*.py' or 'src/*.kt'.",
        },
        'path': {
          'type': 'string',
          'description': 'Base directory to search from.',
          'default': '.',
        },
        'max_results': {
          'type': 'integer',
          'description': 'Maximum matching paths to return.',
          'default': 200,
          'minimum': 1,
          'maximum': 500,
        },
        'sort_by': {
          'type': 'string',
          'enum': ['name', 'mtime'],
          'description':
              "Sort order: 'name' (lexicographical) or 'mtime' (most recently modified first).",
          'default': 'name',
        },
      },
      'required': ['pattern'],
    },
    handler: (args) async {
      final pattern = (args['pattern'] ?? '').toString();
      final rawPath = (args['path'] ?? '.').toString();
      final maxResults =
          (int.tryParse('${args['max_results'] ?? 200}') ?? 200).clamp(1, 500);
      final sortBy =
          (args['sort_by'] ?? 'name').toString().trim().toLowerCase() == 'mtime'
              ? 'mtime'
              : 'name';

      final rootPath = resolveTarget(rawPath);
      final err = checkAccess(rootPath, config);
      if (err != null) return 'Error: $err';
      if (!await PrivFs.isDirectory(rootPath)) {
        return 'Error: Not a directory: $rootPath';
      }

      final giPatterns = await loadGitignorePatternsPath(rootPath);
      if (!await PrivFs.useBridgeForPath(rootPath)) {
        final access = _FsAccessSnapshot.capture(config);
        return Isolate.run(
          () => _globFilesInWorker(
            rootPath: rootPath,
            pattern: pattern,
            maxResults: maxResults,
            sortBy: sortBy,
            giPatterns: giPatterns,
            access: access,
          ),
        );
      }

      final budget = _FsWalkBudget();
      final matches = <String>[];
      final normalizedPat =
          pattern.startsWith('**/') ? pattern.substring(3) : pattern;

      Future<void> scan(String dirPath) async {
        if (matches.length >= maxResults || budget.exceeded) return;
        budget.scannedDirs++;
        if (budget.scannedDirs % 16 == 0) {
          await Future<void>.delayed(Duration.zero);
        }
        List<PrivDirEntry> items;
        try {
          items = await PrivFs.listDir(dirPath, includeSizes: false);
        } catch (_) {
          return;
        }
        items.sort(
          (a, b) => a.name.toLowerCase().compareTo(b.name.toLowerCase()),
        );
        final subDirs = <String>[];
        for (final it in items) {
          budget.scannedEntries++;
          if (budget.exceeded) return;
          final relPosix =
              p.relative(it.path, from: rootPath).replaceAll(r'\', '/');
          if (isIgnoredEntry(relPosix, it.name, giPatterns, showHidden: false)) {
            continue;
          }
          if (it.isDirectory) {
            subDirs.add(it.path);
          } else {
            final matched = wildcardMatch(relPosix, pattern) ||
                wildcardMatch(relPosix, normalizedPat) ||
                wildcardMatch(it.name, pattern) ||
                wildcardMatch(it.name, normalizedPat);
            if (matched && checkAccess(it.path, config) == null) {
              matches.add(it.path);
              if (matches.length >= maxResults) return;
            }
          }
        }
        for (final sd in subDirs) {
          if (matches.length >= maxResults || budget.exceeded) return;
          await scan(sd);
        }
      }

      await scan(rootPath);
      if (matches.isEmpty) {
        if (budget.stopReason != null) {
          return "No files matched '$pattern' before stopping (${budget.stopReason}). Narrow the target path.";
        }
        return "No files matched '$pattern' under $rootPath.";
      }
      final suffixParts = <String>[];
      if (matches.length >= maxResults) {
        suffixParts.add('[Showing first $maxResults matches]');
      }
      if (budget.stopReason != null) {
        suffixParts.add('[Stopped early: ${budget.stopReason}; narrow path for full scan]');
      }
      final suffix = suffixParts.isEmpty ? '' : '\n${suffixParts.join('\n')}';
      return '${matches.join('\n')}$suffix';
    },
  );

  registerTool(
    name: 'search_text',
    description:
        'Search file contents (uses ripgrep if available, otherwise pure Dart fallback).',
    annotations: readOnlyAnn,
    inputSchema: {
      'type': 'object',
      'properties': {
        'pattern': {
          'type': 'string',
          'description':
              'Search pattern (regex by default, or literal if regex=False).',
        },
        'path': {
          'type': 'string',
          'description': 'File or directory to search.',
          'default': '.',
        },
        'glob': {
          'type': 'string',
          'description': "Optional file glob filter, e.g. '*.py' or '*.dart'.",
        },
        'case_sensitive': {
          'type': 'boolean',
          'description': 'Case-sensitive matching.',
          'default': true,
        },
        'regex': {
          'type': 'boolean',
          'description': 'Treat pattern as regular expression.',
          'default': true,
        },
        'context_lines': {
          'type': 'integer',
          'description': 'Number of context lines around each match.',
          'default': 0,
          'minimum': 0,
          'maximum': 5,
        },
        'max_results': {
          'type': 'integer',
          'description': 'Maximum matches to return.',
          'default': 50,
          'minimum': 1,
          'maximum': 200,
        },
        'files_only': {
          'type': 'boolean',
          'description':
              'Return only matching file paths without line content (saves tokens).',
          'default': false,
        },
      },
      'required': ['pattern'],
    },
    handler: (args) async {
      final policy = getEffectivePolicy(config);
      final pattern = (args['pattern'] ?? '').toString();
      final rawPath = (args['path'] ?? '.').toString();
      final globFilter = args['glob']?.toString();
      final caseSensitive = args['case_sensitive'] != false;
      final useRegex = args['regex'] != false;
      final contextLines =
          (int.tryParse('${args['context_lines'] ?? 0}') ?? 0).clamp(0, 5);
      final maxResults =
          (int.tryParse('${args['max_results'] ?? 50}') ?? 50).clamp(1, 200);
      final filesOnly = args['files_only'] == true;

      final targetPath = resolveTarget(rawPath);
      final err = checkAccess(targetPath, config);
      if (err != null) return 'Error: $err';
      final st = await PrivFs.stat(targetPath);
      if (!st.exists) {
        return 'Error: Path does not exist: $targetPath';
      }

      String finalizeSearchOut(String out) {
        if (!policy.allowSecrets && policy.redactSensitiveOutputs) {
          return redactSensitiveText(out);
        }
        return out;
      }

      // Streaming fast path via ripgrep on desktop/sandbox:
      // - Bounds global matches & output chars strictly (killing `rg` immediately on cap)
      // - Kills `rg` cleanly on timeout or MCP notifications/cancelled
      // - Enforces secret exclusions AND symlink-resolving `_FsAccessSnapshot` post-filter
      final rgBin = _findExecutableInPath('rg');
      if (rgBin != null && !await PrivFs.useBridgeForPath(targetPath)) {
        final access = _FsAccessSnapshot.capture(config);
        final rgArgs = <String>[
          if (filesOnly)
            '--files-with-matches'
          else ...[
            '--with-filename',
            '--null',
            '--line-number',
            '--no-heading',
            if (contextLines > 0) ...['-C', '$contextLines'],
            '--max-count',
            '$maxResults',
          ],
          '--color',
          'never',
          '--max-filesize',
          '8M',
          if (!caseSensitive) '--ignore-case',
          if (!useRegex) '--fixed-strings',
          if (globFilter != null && globFilter.isNotEmpty) ...[
            '--glob',
            globFilter,
          ],
          if (!st.isFile && !access.allowSecrets) ...[
            for (final pat in secretFilenamePatterns) ...['--glob', '!$pat'],
            for (final dir in secretDirParts) ...['--glob', '!**/$dir/**'],
          ],
          '--',
          pattern,
          targetPath,
        ];
        Process? rgProc;
        Timer? killTimer;
        try {
          rgProc = await Process.start(rgBin, rgArgs);
          Win32ProcessJobGuard.instance.attachPid(rgProc.pid);
          try {
            await rgProc.stdin.close();
          } catch (_) {}

          var killedByCap = false;
          var killedByTimeout = false;
          var killedByCancel = false;
          void terminateRg() {
            try {
              rgProc?.kill(ProcessSignal.sigkill);
            } catch (_) {}
          }

          getCurrentCancelToken()?.onCancel(() {
            killedByCancel = true;
            terminateRg();
          });
          killTimer = Timer(const Duration(seconds: 20), () {
            killedByTimeout = true;
            terminateRg();
          });

          // Drain stderr asynchronously so rg never blocks on a full stderr pipe
          final errBuf = StringBuffer();
          final errSub = rgProc.stderr
              .transform(const Utf8Decoder(allowMalformed: true))
              .listen(
            (chunk) {
              if (errBuf.length < 1024) errBuf.write(chunk);
            },
            onError: (_) {},
          );

          final filteredLines = <String>[];
          final seenFiles = <String>{};
          var matchCount = 0;
          var totalChars = 0;
          final capLines = filesOnly
              ? maxResults
              : maxResults * (1 + 2 * contextLines);
          var truncatedReason = '';

          final lineStream = rgProc.stdout
              .transform(const Utf8Decoder(allowMalformed: true))
              .transform(const LineSplitter());

          await for (final rawLine in lineStream) {
            if (rawLine.isEmpty) continue;
            if (filesOnly) {
              final fp = rawLine.trim();
              if (fp.isEmpty || !access.isAllowed(fp)) continue;
              if (seenFiles.add(fp)) {
                filteredLines.add(fp);
                matchCount++;
                totalChars += fp.length + 1;
              }
            } else if (rawLine == '--') {
              if (filteredLines.isNotEmpty && filteredLines.last != '--') {
                filteredLines.add('--');
                totalChars += 3;
              }
            } else {
              final nulIdx = rawLine.indexOf('\x00');
              String formatted;
              var isMatchLine = true;
              if (nulIdx > 0) {
                final fp = rawLine.substring(0, nulIdx);
                if (!access.isAllowed(fp)) continue;
                final rest = rawLine.substring(nulIdx + 1);
                final sepIdx = rest.indexOf(RegExp(r'[:\-]'));
                final sep = (sepIdx >= 0 && rest[sepIdx] == '-') ? '-' : ':';
                isMatchLine = sep == ':';
                final linePart = sepIdx >= 0
                    ? '${rest.substring(0, sepIdx + 1)}${_truncateSearchLine(rest.substring(sepIdx + 1))}'
                    : _truncateSearchLine(rest);
                formatted = '$fp$sep$linePart';
              } else {
                formatted = _truncateSearchLine(rawLine);
              }
              filteredLines.add(formatted);
              totalChars += formatted.length + 1;
              if (isMatchLine) matchCount++;
            }

            if (matchCount >= maxResults ||
                filteredLines.length >= capLines ||
                totalChars >= config.maxReadChars) {
              killedByCap = true;
              truncatedReason = totalChars >= config.maxReadChars
                  ? 'character budget (${config.maxReadChars}) reached'
                  : 'stopped after $maxResults match(es)';
              terminateRg();
              break;
            }
          }

          final exitCode = await rgProc.exitCode
              .timeout(const Duration(seconds: 2), onTimeout: () => -1);
          await errSub.cancel();
          killTimer.cancel();

          if (killedByCancel) {
            return 'Error: Search cancelled by client.';
          }
          if (filteredLines.isNotEmpty &&
              (exitCode == 0 ||
                  exitCode == 2 ||
                  killedByCap ||
                  killedByTimeout)) {
            final footer = <String>[];
            if (killedByCap) {
              footer.add('... [Truncated: $truncatedReason; refine query or glob]');
            } else if (killedByTimeout) {
              footer.add('... [Stopped after 20s timeout; narrow target path]');
            }
            final joined = footer.isEmpty
                ? filteredLines.join('\n')
                : '${filteredLines.join('\n')}\n${footer.join('\n')}';
            return finalizeSearchOut(joined);
          }
          if (exitCode == 1 || (exitCode == 0 && filteredLines.isEmpty)) {
            return "No matches found for '$pattern' in $targetPath.";
          }
          if (killedByTimeout) {
            return "No matches found for '$pattern' before 20s timeout. Narrow target path.";
          }
          // If rg reported an explicit regex parse error, surface it directly
          final errText = errBuf.toString().trim();
          if (useRegex && errText.contains('regex parse error')) {
            return "Error: Invalid regex '$pattern': $errText";
          }
        } catch (_) {
          killTimer?.cancel();
          try {
            rgProc?.kill(ProcessSignal.sigkill);
          } catch (_) {}
        }
      }

      if (!await PrivFs.useBridgeForPath(targetPath)) {
        final giPatterns = st.isFile
            ? const <String>[]
            : await loadGitignorePatternsPath(targetPath);
        final access = _FsAccessSnapshot.capture(config);
        final workerOut = await Isolate.run(
          () => _searchTextInWorker(
            targetPath: targetPath,
            targetIsFile: st.isFile,
            pattern: pattern,
            useRegex: useRegex,
            caseSensitive: caseSensitive,
            globFilter: globFilter,
            contextLines: contextLines,
            maxResults: maxResults,
            filesOnly: filesOnly,
            maxOutputChars: config.maxReadChars,
            giPatterns: giPatterns,
            access: access,
          ),
        );
        return finalizeSearchOut(workerOut);
      }

      final RegExp compiled;
      try {
        compiled = RegExp(
          useRegex ? pattern : RegExp.escape(pattern),
          caseSensitive: caseSensitive,
        );
      } on FormatException catch (e) {
        return "Error: Invalid regex '$pattern': ${e.message}";
      }

      final budget = _FsWalkBudget();
      final filesToScan = <(String, int)>[];
      if (st.isFile) {
        filesToScan.add((targetPath, st.size));
      } else {
        final giPatterns = await loadGitignorePatternsPath(targetPath);
        Future<void> collect(String dirPath) async {
          if (budget.exceeded) return;
          budget.scannedDirs++;
          if (budget.scannedDirs % 16 == 0) {
            await Future<void>.delayed(Duration.zero);
          }
          List<PrivDirEntry> children;
          try {
            children = await PrivFs.listDir(dirPath);
          } catch (_) {
            return;
          }
          children.sort(
            (a, b) => a.name.toLowerCase().compareTo(b.name.toLowerCase()),
          );
          for (final ch in children) {
            budget.scannedEntries++;
            if (budget.exceeded) return;
            final relPosix =
                p.relative(ch.path, from: targetPath).replaceAll(r'\', '/');
            if (isIgnoredEntry(relPosix, ch.name, giPatterns, showHidden: false)) {
              continue;
            }
            if (ch.isDirectory) {
              await collect(ch.path);
            } else {
              if (globFilter != null &&
                  globFilter.isNotEmpty &&
                  !wildcardMatch(ch.name, globFilter)) {
                continue;
              }
              if (checkAccess(ch.path, config) == null) {
                filesToScan.add((ch.path, ch.size));
              }
            }
          }
        }

        await collect(targetPath);
      }

      final hits = <String>[];
      var matchCount = 0;
      for (final (fpPath, fpSize) in filesToScan) {
        if (fpSize > 8 * 1024 * 1024) continue;
        DecodedTextFile dec;
        try {
          dec = await PrivFs.readText(fpPath);
        } catch (_) {
          continue;
        }
        final fileLines = splitLinesNoEol(dec.text);
        for (var idx = 1; idx <= fileLines.length; idx++) {
          final line = fileLines[idx - 1];
          if (compiled.hasMatch(line)) {
            matchCount++;
            if (contextLines == 0) {
              hits.add('$fpPath:$idx:$line');
            } else {
              final startC = max(1, idx - contextLines);
              final endC = min(fileLines.length, idx + contextLines);
              hits.add('--- $fpPath:$idx ---');
              for (var ci = startC; ci <= endC; ci++) {
                final marker = ci == idx ? '>' : ' ';
                hits.add('$marker $ci: ${fileLines[ci - 1]}');
              }
            }
            if (matchCount >= maxResults) {
              hits.add('... [Stopped after $maxResults matches]');
              return hits.join('\n');
            }
          }
        }
      }
      if (hits.isEmpty) {
        if (budget.stopReason != null) {
          return "No matches found for '$pattern' before stopping (${budget.stopReason}). Narrow the target path.";
        }
        return "No matches found for '$pattern' in $targetPath.";
      }
      if (budget.stopReason != null) {
        hits.add('... [Stopped early: ${budget.stopReason}; narrow path for full search]');
      }
      return hits.join('\n');
    },
  );

  // Register write tools unconditionally so live hot-reloading of `read_only`
  // works without restarting; runtime enforcement happens in `tools/list` and `_executeToolAudited`.

  registerTool(
    name: 'create_file',
    description:
        'Create a new text file (creating parent directories automatically) or overwrite if overwrite=True. '
        'Text content only; to upload binary files (PDF, images, Office, APK, ZIP, audio/video) to this host, call manage_expose(action="open", target=path, allow_upload=true) and HTTP PUT/POST raw bytes using transfer_guide.',
    annotations: safeWriteAnn,
    inputSchema: {
      'type': 'object',
      'properties': {
        'path': {
          'type': 'string',
          'description': 'Target file path to create or overwrite.',
        },
        'content': {
          'type': 'string',
          'description': 'Full text content to write.',
        },
        'overwrite': {
          'type': 'boolean',
          'description': 'Must be True to replace an existing file.',
          'default': false,
        },
      },
      'required': ['path', 'content'],
    },
    handler: (args) async {
      final rawPath = (args['path'] ?? '').toString();
      final content = (args['content'] ?? '').toString();
      final overwrite = args['overwrite'] == true;

      final targetPath = resolveTarget(rawPath);
      final err = checkAccess(targetPath, config);
      if (err != null) return 'Error: $err';

      return fileMutex.synchronized(targetPath, () async {
        final st = await PrivFs.stat(targetPath);
        if (st.isDirectory) {
          return 'Error: Target is a directory: $targetPath';
        }
        if (st.exists) {
          if (!overwrite) {
            return 'Error: File already exists: $targetPath. Pass overwrite=True or use edit_file.';
          }
          await undoStore.savePath(targetPath, 'create_file(overwrite=True)');
        } else {
          await undoStore.savePath(targetPath, 'create_file(new)');
        }

        final written = await PrivFs.writeText(targetPath, content);
        final lineCount = splitLinesNoEol(content).length;
        return 'Written $written bytes ($lineCount lines) to $targetPath.';
      });
    },
  );

  registerTool(
    name: 'edit_file',
    description:
        'Apply exact surgical text replacements to a file atomically, with close-match hints on failure.',
    annotations: safeWriteAnn,
    inputSchema: {
      'type': 'object',
      'properties': {
        'path': {'type': 'string', 'description': 'File path to edit.'},
        'edits': {
          'type': 'array',
          'description':
              "List of atomic edit objects. Each object requires 'old_str' and 'new_str', with optional 'replace_all' (default false).",
          'items': {
            'type': 'object',
            'properties': {
              'old_str': {
                'type': 'string',
                'description': 'Exact existing text to locate in the file.',
              },
              'new_str': {
                'type': 'string',
                'description': 'Replacement text.',
              },
              'replace_all': {
                'type': 'boolean',
                'description': 'Replace every occurrence of old_str.',
                'default': false,
              },
            },
            'required': ['old_str', 'new_str'],
          },
        },
        'dry_run': {
          'type': 'boolean',
          'description': 'Preview unified diff without modifying the file.',
          'default': false,
        },
      },
      'required': ['path', 'edits'],
    },
    handler: (args) async {
      final rawPath = (args['path'] ?? '').toString();
      final rawEdits = (args['edits'] as List?) ?? const [];
      final dryRun = args['dry_run'] == true;

      final targetPath = resolveTarget(rawPath);
      final err = checkAccess(targetPath, config);
      if (err != null) return 'Error: $err';
      return fileMutex.synchronized(targetPath, () async {
        if (!await PrivFs.isFile(targetPath)) {
          return 'Error: File does not exist: $targetPath';
        }

        final DecodedTextFile dec;
        try {
          dec = await PrivFs.readText(targetPath);
        } on FormatException catch (e) {
          return 'Error: ${e.message}';
        }

        var working = dec.text.replaceAll('\r\n', '\n').replaceAll('\r', '\n');
        for (var idx = 0; idx < rawEdits.length; idx++) {
          final item = rawEdits[idx];
          if (item is! Map) {
            return "Error: Edit #${idx + 1} must be an object containing 'old_str' and 'new_str'.";
          }
          final oldStr = item['old_str'];
          final newStr = item['new_str'];
          final replaceAll = item['replace_all'] == true;
          if (oldStr == null || newStr == null) {
            return "Error: Edit #${idx + 1} must contain 'old_str' and 'new_str'.";
          }

          final oldNorm =
              oldStr.toString().replaceAll('\r\n', '\n').replaceAll('\r', '\n');
          final newNorm =
              newStr.toString().replaceAll('\r\n', '\n').replaceAll('\r', '\n');
          if (oldNorm.isEmpty) {
            return "Error: Edit #${idx + 1} 'old_str' cannot be empty.";
          }
          final count = _countOccurrences(working, oldNorm);

          if (count == 0) {
            final trimmedMatch = _matchTrailingWhitespaceInsensitive(
              working,
              oldNorm,
              newNorm,
              replaceAll: replaceAll,
            );
            if (trimmedMatch.status == 'applied') {
              working = trimmedMatch.updated!;
              continue;
            } else if (trimmedMatch.status == 'ambiguous') {
              return "Error: Edit #${idx + 1} 'old_str' matched ${trimmedMatch.count} times (ignoring trailing spaces) in $targetPath. "
                  'Include more surrounding context to make it unique, or set replace_all=True.';
            }

            final oldLines = splitLinesNoEol(oldNorm);
            final firstLine = oldLines.isNotEmpty ? oldLines.first : oldNorm;
            final fileLines = splitLinesNoEol(working);
            final close = findClosestLines(firstLine, fileLines);
            var hint = '';
            if (close.isNotEmpty) {
              final hintLines =
                  close.map((e) => '  line ${e.$1}: ${e.$2}').join('\n');
              hint = '\nClosest lines in file:\n$hintLines';
            }
            return "Error: Edit #${idx + 1} 'old_str' not found in $targetPath.$hint";
          }

          if (count > 1 && !replaceAll) {
            return "Error: Edit #${idx + 1} 'old_str' matched $count times in $targetPath. "
                'Include more surrounding context to make it unique, or set replace_all=True.';
          }

          working = replaceAll
              ? working.replaceAll(oldNorm, newNorm)
              : working.replaceFirst(oldNorm, newNorm);
        }

        final origNorm =
            dec.text.replaceAll('\r\n', '\n').replaceAll('\r', '\n');
        final (diffPreview, _) = truncateHeadTail(
          makeUnifiedDiff(origNorm, working, p.basename(targetPath)),
          config.maxReadChars,
        );
        if (dryRun) {
          return '[DRY RUN] Diff for $targetPath:\n${diffPreview.isEmpty ? "(no changes)" : diffPreview}';
        }

        await undoStore.savePath(
          targetPath,
          'edit_file(${rawEdits.length} edits)',
        );
        await PrivFs.writeText(
          targetPath,
          working,
          encoding: dec.encoding,
          newline: dec.newline,
        );
        return 'Successfully applied ${rawEdits.length} edit(s) to $targetPath.\n$diffPreview';
      });
    },
  );

  registerTool(
    name: 'apply_patch',
    description:
        'Apply a unified diff patch to a file with optional dry-run preview.',
    annotations: safeWriteAnn,
    inputSchema: {
      'type': 'object',
      'properties': {
        'path': {'type': 'string', 'description': 'Target file path to patch.'},
        'unified_diff': {
          'type': 'string',
          'description': 'Unified diff text containing @@ hunks.',
        },
        'dry_run': {
          'type': 'boolean',
          'description': 'Preview result without writing to disk.',
          'default': false,
        },
      },
      'required': ['path', 'unified_diff'],
    },
    handler: (args) async {
      final rawPath = (args['path'] ?? '').toString();
      final unifiedDiff = (args['unified_diff'] ?? '').toString();
      final dryRun = args['dry_run'] == true;

      final targetPath = resolveTarget(rawPath);
      final err = checkAccess(targetPath, config);
      if (err != null) return 'Error: $err';
      return fileMutex.synchronized(targetPath, () async {
        if (!await PrivFs.isFile(targetPath)) {
          return 'Error: File does not exist: $targetPath';
        }

        final DecodedTextFile dec;
        final String patched;
        try {
          dec = await PrivFs.readText(targetPath);
          patched = applyUnifiedDiffText(
            dec.text.replaceAll('\r\n', '\n').replaceAll('\r', '\n'),
            unifiedDiff,
          );
        } on FormatException catch (e) {
          return 'Error: ${e.message}';
        }

        final origNorm =
            dec.text.replaceAll('\r\n', '\n').replaceAll('\r', '\n');
        final diffPreview =
            makeUnifiedDiff(origNorm, patched, p.basename(targetPath));
        if (dryRun) {
          return '[DRY RUN] Patch preview for $targetPath:\n${diffPreview.isEmpty ? "(no changes)" : diffPreview}';
        }

        await undoStore.savePath(targetPath, 'apply_patch');
        await PrivFs.writeText(
          targetPath,
          patched,
          encoding: dec.encoding,
          newline: dec.newline,
        );
        return 'Patch applied to $targetPath.\n$diffPreview';
      });
    },
  );

  registerTool(
    name: 'replace_text',
    description:
        'Find and replace text across one or multiple files, with dry-run diff preview.',
    annotations: destructiveAnn,
    inputSchema: {
      'type': 'object',
      'properties': {
        'pattern': {
          'type': 'string',
          'description': 'Text or regex pattern to replace.',
        },
        'replacement': {
          'type': 'string',
          'description': 'Replacement string.',
        },
        'path': {
          'type': 'string',
          'description': 'File or directory to process.',
          'default': '.',
        },
        'glob': {
          'type': 'string',
          'description': "Optional file glob filter, e.g. '*.dart'.",
        },
        'regex': {
          'type': 'boolean',
          'description': 'Treat pattern as regular expression.',
          'default': false,
        },
        'case_sensitive': {
          'type': 'boolean',
          'description': 'Case-sensitive match.',
          'default': true,
        },
        'dry_run': {
          'type': 'boolean',
          'description': 'Preview changes across files without modifying disk.',
          'default': false,
        },
        'max_files': {
          'type': 'integer',
          'description': 'Safety cap on modified files.',
          'default': 50,
          'minimum': 1,
          'maximum': 200,
        },
      },
      'required': ['pattern', 'replacement'],
    },
    handler: (args) async {
      final pattern = (args['pattern'] ?? '').toString();
      final replacement = (args['replacement'] ?? '').toString();
      final rawPath = (args['path'] ?? '.').toString();
      final globFilter = args['glob']?.toString();
      final useRegex = args['regex'] == true;
      final caseSensitive = args['case_sensitive'] != false;
      final dryRun = args['dry_run'] == true;
      final maxFiles =
          (int.tryParse('${args['max_files'] ?? 50}') ?? 50).clamp(1, 200);

      final targetPath = resolveTarget(rawPath);
      final err = checkAccess(targetPath, config);
      if (err != null) return 'Error: $err';
      final st = await PrivFs.stat(targetPath);
      if (!st.exists) {
        return 'Error: Path does not exist: $targetPath';
      }

      final RegExp compiled;
      try {
        compiled = RegExp(
          useRegex ? pattern : RegExp.escape(pattern),
          caseSensitive: caseSensitive,
        );
      } on FormatException catch (e) {
        return "Error: Invalid regex '$pattern': ${e.message}";
      }

      final candidates = <String>[];
      String? scanStopReason;
      if (st.isFile) {
        candidates.add(targetPath);
      } else {
        final giPatterns = await loadGitignorePatternsPath(targetPath);
        if (!await PrivFs.useBridgeForPath(targetPath)) {
          final access = _FsAccessSnapshot.capture(config);
          final workerRes = await Isolate.run(
            () => _collectReplaceCandidatesInWorker(
              targetPath: targetPath,
              globFilter: globFilter,
              giPatterns: giPatterns,
              access: access,
            ),
          );
          candidates.addAll(workerRes.files);
          scanStopReason = workerRes.stopReason;
        } else {
          final budget = _FsWalkBudget();
          Future<void> walk(String dirPath) async {
            if (budget.exceeded) return;
            budget.scannedDirs++;
            if (budget.scannedDirs % 16 == 0) {
              await Future<void>.delayed(Duration.zero);
            }
            List<PrivDirEntry> children;
            try {
              children = await PrivFs.listDir(dirPath, includeSizes: false);
            } catch (_) {
              return;
            }
            children.sort(
              (a, b) => a.name.toLowerCase().compareTo(b.name.toLowerCase()),
            );
            for (final ch in children) {
              budget.scannedEntries++;
              if (budget.exceeded) return;
              final relPosix =
                  p.relative(ch.path, from: targetPath).replaceAll(r'\', '/');
              if (isIgnoredEntry(relPosix, ch.name, giPatterns, showHidden: false)) {
                continue;
              }
              if (ch.isDirectory) {
                await walk(ch.path);
              } else {
                if (globFilter != null &&
                    globFilter.isNotEmpty &&
                    !wildcardMatch(ch.name, globFilter)) {
                  continue;
                }
                if (checkAccess(ch.path, config) == null) {
                  candidates.add(ch.path);
                }
              }
            }
          }

          await walk(targetPath);
          scanStopReason = budget.stopReason;
        }
      }

      final changedReports = <String>[];
      var actualModifiedFiles = 0;
      var hitMaxFilesCap = false;
      for (final fpPath in candidates) {
        final rep = await fileMutex.synchronized<String?>(fpPath, () async {
          DecodedTextFile dec;
          try {
            dec = await PrivFs.readText(fpPath);
          } catch (_) {
            return null;
          }
          final origNorm = dec.text.replaceAll('\r\n', '\n');
          var count = 0;
          final newText = origNorm.replaceAllMapped(compiled, (m) {
            count++;
            return useRegex
                ? _expandRegexReplacement(m, replacement)
                : replacement;
          });
          if (count <= 0) return null;
          if (actualModifiedFiles >= maxFiles) {
            hitMaxFilesCap = true;
            return null;
          }
          actualModifiedFiles++;
          if (!dryRun) {
            await undoStore.savePath(fpPath, 'replace_text($pattern)');
            await PrivFs.writeText(
              fpPath,
              newText,
              encoding: dec.encoding,
              newline: dec.newline,
            );
          }
          return '$fpPath: $count replacement(s)';
        });
        if (rep != null) changedReports.add(rep);
        if (hitMaxFilesCap) {
          changedReports.add('[Stopped: exceeded max_files=$maxFiles]');
          break;
        }
      }

      if (actualModifiedFiles == 0) {
        if (scanStopReason != null) {
          return "No occurrences of '$pattern' found before stopping ($scanStopReason). Narrow the target path.";
        }
        return "No occurrences of '$pattern' found in $targetPath.";
      }
      if (scanStopReason != null) {
        changedReports.add('[Stopped file discovery early: $scanStopReason]');
      }
      final prefix = dryRun ? '[DRY RUN] ' : '';
      return '${prefix}Updated $actualModifiedFiles file(s):\n${changedReports.join('\n')}';
    },
  );

  registerTool(
    name: 'file_op',
    description: 'Move, copy, or delete a file or directory safely.',
    annotations: destructiveAnn,
    inputSchema: {
      'type': 'object',
      'properties': {
        'action': {
          'type': 'string',
          'enum': ['move', 'copy', 'delete'],
          'description': 'Operation to perform.',
        },
        'src': {
          'type': 'string',
          'description': 'Source file or directory path.',
        },
        'dst': {
          'type': 'string',
          'description': 'Destination path (required for move/copy).',
        },
        'overwrite': {
          'type': 'boolean',
          'description': 'Allow overwriting destination if it exists.',
          'default': false,
        },
      },
      'required': ['action', 'src'],
    },
    handler: (args) async {
      final action = (args['action'] ?? '').toString();
      final rawSrc = (args['src'] ?? '').toString();
      final rawDst = args['dst']?.toString();
      final overwrite = args['overwrite'] == true;

      final srcPath = resolveTarget(rawSrc);
      final err = checkAccess(srcPath, config);
      if (err != null) return 'Error: $err';
      final srcSt = await PrivFs.stat(srcPath);
      if (!srcSt.exists) {
        return 'Error: Source does not exist: $srcPath';
      }

      if (action == 'delete') {
        return fileMutex.synchronized(srcPath, () async {
          if (srcSt.isFile) {
            await undoStore.savePath(srcPath, 'file_op(delete)');
            await PrivFs.delete(srcPath);
            return 'Deleted file: $srcPath (undoable via undo_edit).';
          }
          await PrivFs.delete(srcPath, recursive: true);
          return 'Deleted directory: $srcPath';
        });
      }

      if (rawDst == null || rawDst.trim().isEmpty) {
        return "Error: 'dst' is required for action='$action'.";
      }
      final dstPath = resolveTarget(rawDst);
      final dstErr = checkAccess(dstPath, config);
      if (dstErr != null) return 'Error: $dstErr';

      return fileMutex.synchronized(srcPath, () async {
        final dstSt = await PrivFs.stat(dstPath);
        if (dstSt.exists && !overwrite) {
          return 'Error: Destination exists: $dstPath. Set overwrite=True to replace.';
        }

        if (dstSt.isFile && overwrite) {
          await undoStore.savePath(dstPath, 'file_op($action, overwrite)');
        }

        if (action == 'move') {
          await PrivFs.move(srcPath, dstPath, overwrite: overwrite);
          return 'Moved $srcPath -> $dstPath';
        }

        if (action == 'copy') {
          await PrivFs.copy(srcPath, dstPath, overwrite: overwrite);
          return 'Copied $srcPath -> $dstPath';
        }

        return "Error: Unsupported action '$action'.";
      });
    },
  );

  registerTool(
    name: 'undo_edit',
    description:
        'Undo the most recent create/edit/patch/delete operation on a file.',
    annotations: safeWriteAnn,
    inputSchema: {
      'type': 'object',
      'properties': {
        'path': {
          'type': 'string',
          'description': 'File path to restore to its previous version.',
        },
      },
      'required': ['path'],
    },
    handler: (args) async {
      final rawPath = (args['path'] ?? '').toString();
      final targetPath = resolveTarget(rawPath);
      final err = checkAccess(targetPath, config);
      if (err != null) return 'Error: $err';

      return fileMutex.synchronized(targetPath, () async {
        final snap = undoStore.popPath(targetPath);
        if (snap == null) {
          return 'Error: No undo history available for $targetPath.';
        }
        if (!snap.existed) {
          final st = await PrivFs.stat(targetPath);
          if (st.exists) await PrivFs.delete(targetPath);
          return "Undid '${snap.note}': removed newly created $targetPath.";
        }
        await PrivFs.writeBytes(targetPath, snap.bytes!, createParents: true);
        return "Undid '${snap.note}': restored $targetPath (${snap.bytes!.length} bytes).";
      });
    },
  );
}

int _countOccurrences(String text, String needle) {
  if (needle.isEmpty) return 0;
  var count = 0;
  var idx = 0;
  while (true) {
    final found = text.indexOf(needle, idx);
    if (found == -1) break;
    count++;
    idx = found + needle.length;
  }
  return count;
}

({String status, String? updated, int count}) _matchTrailingWhitespaceInsensitive(
  String working,
  String oldNorm,
  String newNorm, {
  required bool replaceAll,
}) {
  final oldLines = oldNorm.split('\n');
  if (oldLines.isEmpty || (oldLines.length == 1 && oldLines.first.trim().isEmpty)) {
    return (status: 'none', updated: null, count: 0);
  }
  final workLines = working.split('\n');
  if (oldLines.length > workLines.length) {
    return (status: 'none', updated: null, count: 0);
  }

  final matchStarts = <int>[];
  var i = 0;
  while (i <= workLines.length - oldLines.length) {
    var ok = true;
    for (var j = 0; j < oldLines.length; j++) {
      if (workLines[i + j].trimRight() != oldLines[j].trimRight()) {
        ok = false;
        break;
      }
    }
    if (ok) {
      matchStarts.add(i);
      i += oldLines.length;
    } else {
      i++;
    }
  }

  if (matchStarts.isEmpty) {
    return (status: 'none', updated: null, count: 0);
  }
  if (matchStarts.length > 1 && !replaceAll) {
    return (status: 'ambiguous', updated: null, count: matchStarts.length);
  }

  final newLines = newNorm.split('\n');
  final targets = replaceAll ? matchStarts : <int>[matchStarts.first];
  final out = <String>[];
  var cursor = 0;
  for (final start in targets) {
    out.addAll(workLines.sublist(cursor, start));
    out.addAll(newLines);
    cursor = start + oldLines.length;
  }
  out.addAll(workLines.sublist(cursor));
  return (status: 'applied', updated: out.join('\n'), count: matchStarts.length);
}
