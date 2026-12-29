import 'dart:async';
import 'dart:collection';
import 'dart:convert';
import 'dart:io';

import 'config.dart';
import 'logging_utils.dart';

const Object _activeClientZoneKey = #agentMcpActiveClientId;

T runWithClientId<T>(String clientId, T Function() body) {
  return runZoned(body, zoneValues: {_activeClientZoneKey: clientId});
}

String? getCurrentClientId() {
  final v = Zone.current[_activeClientZoneKey];
  return v is String && v.isNotEmpty ? v : null;
}

class ConnectedClientRecord {
  final String id;
  final Set<String> sessionIds = <String>{};
  String clientName;
  String clientVersion;
  String protocolVersion;
  String transport; // 'streamable-http' | 'sse' | 'stdio'
  String authType; // 'oauth-local' | 'bearer' | 'none'
  String? oauthClientId;
  String profileId;
  String profileName;
  String remoteIp;
  String host;
  String userAgent;
  final int connectedAtMs;
  int lastSeenAtMs;
  int requestCount = 0;
  int toolCallCount = 0;
  int errorCount = 0;
  String lastMethod = '';
  String lastTool = '';
  bool forceReadOnly = false;
  final ListQueue<Map<String, dynamic>> recentTools =
      ListQueue<Map<String, dynamic>>(10);
  final Map<String, void Function()> _disconnectHooks = {};

  ConnectedClientRecord({
    required this.id,
    required this.clientName,
    this.clientVersion = '',
    this.protocolVersion = '',
    this.transport = 'streamable-http',
    this.authType = 'none',
    this.oauthClientId,
    this.profileId = 'default',
    this.profileName = '默认入口',
    this.remoteIp = '',
    this.host = '',
    this.userAgent = '',
    int? connectedAtMs,
    int? lastSeenAtMs,
  })  : connectedAtMs = connectedAtMs ?? DateTime.now().millisecondsSinceEpoch,
        lastSeenAtMs = lastSeenAtMs ?? DateTime.now().millisecondsSinceEpoch;

  int get activeSseStreams => _disconnectHooks.length;

  bool isOnlineAt(int nowMs, {int idleWindowMs = 5 * 60 * 1000}) {
    return _disconnectHooks.isNotEmpty || (nowMs - lastSeenAtMs) <= idleWindowMs;
  }

  void addDisconnectHook(String streamKey, void Function() onClose) {
    _disconnectHooks[streamKey] = onClose;
  }

  void removeDisconnectHook(String streamKey) {
    _disconnectHooks.remove(streamKey);
  }

  int closeAllStreams() {
    final hooks = _disconnectHooks.values.toList();
    _disconnectHooks.clear();
    var closed = 0;
    for (final fn in hooks) {
      try {
        fn();
        closed++;
      } catch (_) {}
    }
    return closed;
  }

  void recordToolCall({
    required String tool,
    required bool ok,
    required double ms,
  }) {
    toolCallCount++;
    if (!ok) errorCount++;
    lastTool = tool;
    lastSeenAtMs = DateTime.now().millisecondsSinceEpoch;
    final now = DateTime.now();
    final ts =
        '${now.hour.toString().padLeft(2, '0')}:${now.minute.toString().padLeft(2, '0')}:${now.second.toString().padLeft(2, '0')}';
    if (recentTools.length >= 10) recentTools.removeFirst();
    recentTools.addLast({
      'tool': tool,
      'ts': ts,
      'ok': ok,
      'ms': ms,
    });
  }
}

/// Tracks every AI client (Gemini, Claude, Cursor, CLI, etc.) connected to or
/// authorized against this local MCP server, with live kick, OAuth revocation,
/// per-client temporary read-only lock, and persistent client/IP blocklists.
class ConnectedClientTracker {
  static final ConnectedClientTracker instance = ConnectedClientTracker();

  final File? _customBlocklistFile;
  final Map<String, ConnectedClientRecord> _clients = {};
  final Map<String, Map<String, dynamic>> _blockedClients = {};
  final Map<String, Map<String, dynamic>> _blockedIps = {};
  bool _blocklistLoaded = false;

  /// Optional hooks registered by `McpServerEngine` to coordinate with OAuth.
  int Function(String clientId)? onRevokeOAuthClient;
  List<Map<String, dynamic>> Function()? onListAuthorizedOAuthClients;
  void Function(String clientId)? onCancelClientInflightCalls;

  static const int _maxTrackedClients = 100;

  ConnectedClientTracker([this._customBlocklistFile]);

  File get blocklistFile =>
      _customBlocklistFile ?? StoragePaths.instance.clientBlocklistFile;

  void _ensureBlocklistLoaded() {
    if (_blocklistLoaded) return;
    _blocklistLoaded = true;
    final f = blocklistFile;
    if (!f.existsSync()) return;
    try {
      final raw = jsonDecode(f.readAsStringSync());
      if (raw is Map) {
        final clients = raw['clients'];
        if (clients is Map) {
          for (final e in clients.entries) {
            if (e.value is Map) {
              _blockedClients[e.key.toString()] =
                  Map<String, dynamic>.from(e.value as Map);
            }
          }
        }
        final ips = raw['ips'];
        if (ips is Map) {
          for (final e in ips.entries) {
            if (e.value is Map) {
              _blockedIps[e.key.toString()] =
                  Map<String, dynamic>.from(e.value as Map);
            }
          }
        }
      }
    } catch (_) {}
  }

  void _saveBlocklist() {
    final f = blocklistFile;
    try {
      f.parent.createSync(recursive: true);
      final payload = {
        'version': 1,
        'clients': _blockedClients,
        'ips': _blockedIps,
      };
      f.writeAsStringSync(
        '${const JsonEncoder.withIndent('  ').convert(payload)}\n',
        flush: true,
      );
    } catch (_) {}
  }

  void resetForTesting() {
    for (final c in _clients.values.toList()) {
      c.closeAllStreams();
    }
    _clients.clear();
    _blockedClients.clear();
    _blockedIps.clear();
    _blocklistLoaded = false;
    onRevokeOAuthClient = null;
    onListAuthorizedOAuthClients = null;
    onCancelClientInflightCalls = null;
  }

  static String deriveClientRecordId({
    String? oauthClientId,
    String? sessionId,
    String? profileId,
    String? remoteIp,
    String authType = 'none',
  }) {
    final cid = (oauthClientId ?? '').trim();
    if (cid.isNotEmpty) return 'oauth:$cid';
    final sid = (sessionId ?? '').trim();
    if (sid.isNotEmpty) return 'sess:$sid';
    return '$authType:${profileId ?? 'default'}:${remoteIp ?? 'local'}';
  }

  static String _friendlyNameFromUa(String ua, String fallback) {
    final lower = ua.toLowerCase();
    if (lower.contains('gemini') || lower.contains('google')) {
      return 'Gemini / Google Client';
    }
    if (lower.contains('claude') || lower.contains('anthropic')) {
      return 'Claude / Anthropic Client';
    }
    if (lower.contains('chatgpt') || lower.contains('openai')) {
      return 'ChatGPT / OpenAI Client';
    }
    if (lower.contains('cursor')) return 'Cursor';
    if (lower.contains('vscode') || lower.contains('visual studio code')) {
      return 'VS Code';
    }
    return fallback;
  }

  /// Checks whether a client or IP is currently blocked. Returns rejection
  /// reason string if blocked, or `null` if permitted.
  String? checkBlocked({
    String? recordId,
    String? oauthClientId,
    String? ip,
  }) {
    _ensureBlocklistLoaded();
    if (recordId != null &&
        recordId.isNotEmpty &&
        _blockedClients.containsKey(recordId)) {
      final r = (_blockedClients[recordId]?['reason'] ?? '').toString().trim();
      return r.isNotEmpty
          ? "Client '$recordId' is blocked ($r)."
          : "Client '$recordId' is blocked by local host administrator.";
    }
    if (oauthClientId != null && oauthClientId.isNotEmpty) {
      final oauthKey = 'oauth:$oauthClientId';
      if (_blockedClients.containsKey(oauthClientId) ||
          _blockedClients.containsKey(oauthKey)) {
        final rec =
            _blockedClients[oauthKey] ?? _blockedClients[oauthClientId];
        final r = (rec?['reason'] ?? '').toString().trim();
        return r.isNotEmpty
            ? "OAuth client '$oauthClientId' is blocked ($r)."
            : "OAuth client '$oauthClientId' is blocked by local host administrator.";
      }
    }
    final cleanIp = (ip ?? '').trim();
    if (cleanIp.isNotEmpty && _blockedIps.containsKey(cleanIp)) {
      final r = (_blockedIps[cleanIp]?['reason'] ?? '').toString().trim();
      return r.isNotEmpty
          ? "IP '$cleanIp' is blocked ($r)."
          : "IP '$cleanIp' is blocked by local host administrator.";
    }
    return null;
  }

  bool isForceReadOnly(String? recordId) {
    if (recordId == null || recordId.isEmpty) return false;
    return _clients[recordId]?.forceReadOnly == true;
  }

  ConnectedClientRecord recordActivity({
    required String recordId,
    String? sessionId,
    String? oauthClientId,
    String? oauthClientName,
    String transport = 'streamable-http',
    String authType = 'none',
    String profileId = 'default',
    String profileName = '默认入口',
    String remoteIp = '',
    String host = '',
    String userAgent = '',
    String? method,
  }) {
    final nowMs = DateTime.now().millisecondsSinceEpoch;
    var rec = _clients[recordId];
    if (rec == null) {
      _evictIfNeeded();
      final initialName = (oauthClientName != null &&
              oauthClientName.trim().isNotEmpty &&
              oauthClientName != 'MCP Dynamic Client')
          ? oauthClientName.trim()
          : _friendlyNameFromUa(
              userAgent,
              oauthClientId != null && oauthClientId.isNotEmpty
                  ? oauthClientId
                  : '$profileName 客户端',
            );
      rec = ConnectedClientRecord(
        id: recordId,
        clientName: initialName,
        transport: transport,
        authType: authType,
        oauthClientId: oauthClientId,
        profileId: profileId,
        profileName: profileName,
        remoteIp: remoteIp,
        host: host,
        userAgent: userAgent,
        connectedAtMs: nowMs,
        lastSeenAtMs: nowMs,
      );
      _clients[recordId] = rec;
    } else {
      rec.lastSeenAtMs = nowMs;
      if (transport.isNotEmpty) rec.transport = transport;
      if (authType.isNotEmpty) rec.authType = authType;
      if (oauthClientId != null && oauthClientId.isNotEmpty) {
        rec.oauthClientId = oauthClientId;
      }
      if (profileId.isNotEmpty) rec.profileId = profileId;
      if (profileName.isNotEmpty) rec.profileName = profileName;
      if (remoteIp.isNotEmpty) rec.remoteIp = remoteIp;
      if (host.isNotEmpty) rec.host = host;
      if (userAgent.isNotEmpty) rec.userAgent = userAgent;
    }
    if (sessionId != null && sessionId.isNotEmpty) {
      rec.sessionIds.add(sessionId);
    }
    rec.requestCount++;
    if (method != null && method.isNotEmpty) {
      rec.lastMethod = method;
    }
    return rec;
  }

  void recordInitialize({
    required String recordId,
    Map<String, dynamic>? clientInfo,
    String? protocolVersion,
  }) {
    final rec = _clients[recordId];
    if (rec == null) return;
    if (clientInfo != null) {
      final title = (clientInfo['title'] ?? '').toString().trim();
      final name = (clientInfo['name'] ?? '').toString().trim();
      final ver = (clientInfo['version'] ?? '').toString().trim();
      if (title.isNotEmpty) {
        rec.clientName = title;
      } else if (name.isNotEmpty) {
        rec.clientName = name;
      }
      if (ver.isNotEmpty) rec.clientVersion = ver;
    }
    if (protocolVersion != null && protocolVersion.isNotEmpty) {
      rec.protocolVersion = protocolVersion;
    }
    rec.lastSeenAtMs = DateTime.now().millisecondsSinceEpoch;
  }

  void recordToolCall({
    required String? recordId,
    required String tool,
    required bool ok,
    required double ms,
  }) {
    if (recordId == null || recordId.isEmpty) return;
    _clients[recordId]?.recordToolCall(tool: tool, ok: ok, ms: ms);
  }

  void registerStream(
    String recordId,
    String streamKey,
    void Function() onClose,
  ) {
    _clients[recordId]?.addDisconnectHook(streamKey, onClose);
  }

  void unregisterStream(String recordId, String streamKey) {
    _clients[recordId]?.removeDisconnectHook(streamKey);
  }

  Map<String, dynamic> disconnectClient(
    String id, {
    bool revokeTokens = false,
  }) {
    final rec = _clients[id] ??
        _clients.values
            .where((c) => c.oauthClientId == id)
            .firstOrNull;
    var closedStreams = 0;
    var revokedTokens = 0;
    String? oauthCid;
    if (rec != null) {
      closedStreams = rec.closeAllStreams();
      oauthCid = rec.oauthClientId;
      onCancelClientInflightCalls?.call(rec.id);
    } else if (id.startsWith('oauth:')) {
      oauthCid = id.substring(6);
    } else {
      oauthCid = id;
    }

    if (revokeTokens && oauthCid != null && oauthCid.isNotEmpty) {
      revokedTokens = onRevokeOAuthClient?.call(oauthCid) ?? 0;
    }

    McpLogger.instance.warning(
      '[CLIENT KICK] id=$id closed_streams=$closedStreams revoked_tokens=$revokedTokens',
    );
    StructuredEventBus.instance.emit({
      'kind': 'oauth',
      'badge': '客户端管控',
      'level': 'WARNING',
      'summary':
          '已断开客户端 ${rec?.clientName ?? id}（关闭 $closedStreams 条长连接${revokedTokens > 0 ? '，吊销 $revokedTokens 枚令牌' : ''}）',
    });

    return {
      'ok': true,
      'id': rec?.id ?? id,
      'closed_streams': closedStreams,
      'revoked_tokens': revokedTokens,
    };
  }

  Map<String, dynamic> revokeOAuthClient(String clientId) {
    final clean = clientId.startsWith('oauth:')
        ? clientId.substring(6)
        : clientId.trim();
    if (clean.isEmpty) {
      return {'ok': false, 'error': 'client_id 不能为空'};
    }
    final revoked = onRevokeOAuthClient?.call(clean) ?? 0;
    final rec = _clients['oauth:$clean'];
    final closedStreams = rec?.closeAllStreams() ?? 0;
    if (rec != null) {
      onCancelClientInflightCalls?.call(rec.id);
    }
    McpLogger.instance.warning(
      '[CLIENT REVOKE] oauth_client_id=$clean revoked_tokens=$revoked closed_streams=$closedStreams',
    );
    StructuredEventBus.instance.emit({
      'kind': 'oauth',
      'badge': '吊销授权',
      'level': 'WARNING',
      'summary':
          '已吊销 OAuth 客户端 ${rec?.clientName ?? clean} 的授权（清理 $revoked 枚令牌）',
    });
    return {
      'ok': true,
      'client_id': clean,
      'revoked_tokens': revoked,
      'closed_streams': closedStreams,
    };
  }

  Map<String, dynamic> setClientReadOnly(String id, bool readOnly) {
    final rec = _clients[id] ??
        _clients.values.where((c) => c.oauthClientId == id).firstOrNull;
    if (rec == null) {
      return {'ok': false, 'error': '未找到活跃客户端记录: $id'};
    }
    rec.forceReadOnly = readOnly;
    McpLogger.instance.info(
      '[CLIENT POLICY] id=${rec.id} force_read_only=$readOnly',
    );
    StructuredEventBus.instance.emit({
      'kind': 'info',
      'badge': readOnly ? '只读锁定' : '恢复权限',
      'level': 'INFO',
      'summary':
          '客户端 ${rec.clientName} 已${readOnly ? '切换为临时只读模式' : '恢复默认读写权限'}',
    });
    return {'ok': true, 'id': rec.id, 'force_read_only': readOnly};
  }

  Map<String, dynamic> setBlocked({
    String? id,
    String? oauthClientId,
    String? ip,
    required bool blocked,
    String? reason,
  }) {
    _ensureBlocklistLoaded();
    final nowIso = DateTime.now().toUtc().toIso8601String();
    var changed = false;
    var closedStreams = 0;
    var revokedTokens = 0;

    final cleanIp = (ip ?? '').trim();
    if (cleanIp.isNotEmpty) {
      if (blocked) {
        _blockedIps[cleanIp] = {
          'ip': cleanIp,
          'reason': (reason ?? '').trim(),
          'blocked_at': nowIso,
        };
        for (final c in _clients.values) {
          if (c.remoteIp == cleanIp) {
            closedStreams += c.closeAllStreams();
            onCancelClientInflightCalls?.call(c.id);
          }
        }
      } else {
        _blockedIps.remove(cleanIp);
      }
      changed = true;
    }

    final targetKey = (id != null && id.trim().isNotEmpty)
        ? id.trim()
        : ((oauthClientId != null && oauthClientId.trim().isNotEmpty)
            ? 'oauth:${oauthClientId.trim()}'
            : '');
    if (targetKey.isNotEmpty) {
      final rec = _clients[targetKey];
      final cid = (oauthClientId != null && oauthClientId.trim().isNotEmpty)
          ? oauthClientId.trim()
          : (rec?.oauthClientId ??
              (targetKey.startsWith('oauth:')
                  ? targetKey.substring(6)
                  : null));
      if (blocked) {
        _blockedClients[targetKey] = {
          'id': targetKey,
          'label': rec?.clientName ?? cid ?? targetKey,
          if (cid != null && cid.isNotEmpty) 'oauth_client_id': cid,
          'reason': (reason ?? '').trim(),
          'blocked_at': nowIso,
        };
        if (rec != null) {
          closedStreams += rec.closeAllStreams();
          onCancelClientInflightCalls?.call(rec.id);
        }
        if (cid != null && cid.isNotEmpty) {
          revokedTokens += onRevokeOAuthClient?.call(cid) ?? 0;
        }
      } else {
        _blockedClients.remove(targetKey);
        if (cid != null && cid.isNotEmpty) {
          _blockedClients.remove(cid);
          _blockedClients.remove('oauth:$cid');
        }
      }
      changed = true;
    }

    if (!changed) {
      return {'ok': false, 'error': '请提供 id、client_id 或 ip'};
    }
    _saveBlocklist();
    StructuredEventBus.instance.emit({
      'kind': 'oauth',
      'badge': blocked ? '拉黑客户端' : '解封客户端',
      'level': blocked ? 'WARNING' : 'INFO',
      'summary':
          '${blocked ? '已拉黑' : '已解封'} ${targetKey.isNotEmpty ? targetKey : cleanIp}${reason != null && reason.trim().isNotEmpty ? '（${reason.trim()}）' : ''}',
    });
    return {
      'ok': true,
      'blocked': blocked,
      'closed_streams': closedStreams,
      'revoked_tokens': revokedTokens,
    };
  }

  Map<String, dynamic> disconnectAll({bool revokeTokens = false}) {
    var closedStreams = 0;
    var revokedTokens = 0;
    var affected = 0;
    for (final c in _clients.values.toList()) {
      affected++;
      closedStreams += c.closeAllStreams();
      onCancelClientInflightCalls?.call(c.id);
      if (revokeTokens &&
          c.oauthClientId != null &&
          c.oauthClientId!.isNotEmpty) {
        revokedTokens += onRevokeOAuthClient?.call(c.oauthClientId!) ?? 0;
      }
    }
    if (revokeTokens) {
      final authClients = onListAuthorizedOAuthClients?.call() ?? const [];
      for (final ac in authClients) {
        final cid = (ac['client_id'] ?? '').toString();
        if (cid.isNotEmpty) {
          revokedTokens += onRevokeOAuthClient?.call(cid) ?? 0;
        }
      }
    }
    McpLogger.instance.warning(
      '[CLIENT KICK ALL] affected=$affected closed_streams=$closedStreams revoked_tokens=$revokedTokens',
    );
    StructuredEventBus.instance.emit({
      'kind': 'oauth',
      'badge': '紧急熔断',
      'level': 'WARNING',
      'summary':
          '已断开全部客户端（关闭 $closedStreams 条长连接${revokedTokens > 0 ? '，吊销 $revokedTokens 枚令牌' : ''}）',
    });
    return {
      'ok': true,
      'affected_clients': affected,
      'closed_streams': closedStreams,
      'revoked_tokens': revokedTokens,
    };
  }

  Map<String, dynamic> getSummary() {
    _ensureBlocklistLoaded();
    final snap = getSnapshot();
    return {
      'active_count': snap['active_count'],
      'total_count': snap['total_count'],
      'blocked_count': snap['blocked_count'],
      'readonly_locked_count': snap['readonly_locked_count'],
    };
  }

  Map<String, dynamic> getSnapshot() {
    _ensureBlocklistLoaded();
    final nowMs = DateTime.now().millisecondsSinceEpoch;

    // Merge persisted OAuth authorized clients with live tracked clients
    final oauthMap = <String, Map<String, dynamic>>{};
    for (final ac in onListAuthorizedOAuthClients?.call() ?? const []) {
      final cid = (ac['client_id'] ?? '').toString();
      if (cid.isNotEmpty) oauthMap[cid] = ac;
    }

    final items = <Map<String, dynamic>>[];
    final seenOAuthCids = <String>{};

    for (final rec in _clients.values) {
      final cid = rec.oauthClientId;
      if (cid != null && cid.isNotEmpty) seenOAuthCids.add(cid);
      final oauthInfo = cid != null ? oauthMap[cid] : null;
      final blockedReason = checkBlocked(
        recordId: rec.id,
        oauthClientId: cid,
        ip: rec.remoteIp,
      );
      final online = blockedReason == null && rec.isOnlineAt(nowMs);
      items.add({
        'id': rec.id,
        'client_name': rec.clientName,
        'client_version': rec.clientVersion,
        'protocol_version': rec.protocolVersion,
        'transport': rec.transport,
        'auth_type': rec.authType,
        if (cid != null && cid.isNotEmpty) 'oauth_client_id': cid,
        'profile_id': rec.profileId,
        'profile_name': rec.profileName,
        'remote_ip': rec.remoteIp,
        'host': rec.host,
        'user_agent': rec.userAgent,
        'connected_at_ms': rec.connectedAtMs,
        'last_seen_at_ms': rec.lastSeenAtMs,
        'online': online,
        'active_sse_streams': rec.activeSseStreams,
        'request_count': rec.requestCount,
        'tool_call_count': rec.toolCallCount,
        'error_count': rec.errorCount,
        'last_method': rec.lastMethod,
        'last_tool': rec.lastTool,
        'recent_tools': rec.recentTools.toList().reversed.toList(),
        'force_read_only': rec.forceReadOnly,
        'blocked': blockedReason != null,
        if (blockedReason != null) 'blocked_reason': blockedReason,
        'active_access_tokens': oauthInfo?['access_tokens'] ?? 0,
        'active_refresh_tokens': oauthInfo?['refresh_tokens'] ?? 0,
        'status': blockedReason != null
            ? 'blocked'
            : (online ? 'online' : 'idle'),
      });
    }

    // Append OAuth clients that have persisted tokens in oauth_state.json even
    // if they have not sent a request since the last server restart.
    for (final e in oauthMap.entries) {
      if (seenOAuthCids.contains(e.key)) continue;
      final info = e.value;
      final atCount = int.tryParse('${info['access_tokens'] ?? 0}') ?? 0;
      final rtCount = int.tryParse('${info['refresh_tokens'] ?? 0}') ?? 0;
      if (atCount == 0 && rtCount == 0) continue;
      final id = 'oauth:${e.key}';
      final blockedReason = checkBlocked(recordId: id, oauthClientId: e.key);
      items.add({
        'id': id,
        'client_name': (info['client_name'] ?? e.key).toString(),
        'client_version': '',
        'protocol_version': '',
        'transport': 'streamable-http',
        'auth_type': 'oauth-local',
        'oauth_client_id': e.key,
        'profile_id': (info['profile_id'] ?? 'default').toString(),
        'profile_name': (info['profile_id'] ?? 'OAuth 客户端').toString(),
        'remote_ip': '',
        'host': '',
        'user_agent': '',
        'connected_at_ms':
            (int.tryParse('${info['issued_at'] ?? 0}') ?? 0) * 1000,
        'last_seen_at_ms': 0,
        'online': false,
        'active_sse_streams': 0,
        'request_count': 0,
        'tool_call_count': 0,
        'error_count': 0,
        'last_method': '',
        'last_tool': '',
        'recent_tools': const <Map<String, dynamic>>[],
        'force_read_only': false,
        'blocked': blockedReason != null,
        if (blockedReason != null) 'blocked_reason': blockedReason,
        'active_access_tokens': atCount,
        'active_refresh_tokens': rtCount,
        'status': blockedReason != null ? 'blocked' : 'authorized',
      });
    }

    items.sort((a, b) {
      final ao = a['online'] == true ? 0 : 1;
      final bo = b['online'] == true ? 0 : 1;
      if (ao != bo) return ao.compareTo(bo);
      final at = int.tryParse('${a['last_seen_at_ms'] ?? 0}') ?? 0;
      final bt = int.tryParse('${b['last_seen_at_ms'] ?? 0}') ?? 0;
      return bt.compareTo(at);
    });

    final activeCount = items.where((i) => i['online'] == true).length;
    final readonlyCount =
        items.where((i) => i['force_read_only'] == true).length;

    return {
      'active_count': activeCount,
      'total_count': items.length,
      'blocked_count': _blockedClients.length + _blockedIps.length,
      'readonly_locked_count': readonlyCount,
      'clients': items,
      'blocklist': {
        'clients': _blockedClients.values.toList(),
        'ips': _blockedIps.values.toList(),
      },
    };
  }

  void _evictIfNeeded() {
    if (_clients.length < _maxTrackedClients) return;
    final removable = _clients.values
        .where((c) => c.activeSseStreams == 0 && !c.forceReadOnly)
        .toList()
      ..sort((a, b) => a.lastSeenAtMs.compareTo(b.lastSeenAtMs));
    if (removable.isNotEmpty) {
      _clients.remove(removable.first.id);
    }
  }
}
