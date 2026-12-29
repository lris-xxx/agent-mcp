import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:shelf/shelf.dart';
import 'package:shelf/shelf_io.dart' as shelf_io;

import 'auth.dart';
import 'client_tracker.dart';
import 'clipboard_screen_tools.dart';
import 'config.dart';
import 'dashboard_api.dart';
import 'exposure_tools.dart';
import 'file_tools.dart';
import 'logging_utils.dart';
import 'privileged_exec.dart';
import 'process_tools.dart';
import 'sub_mcp.dart';
import 'tool_types.dart';
import 'tunnel.dart';
import 'version.dart';

const String mcpProtocolVersion = '2025-11-25';

const List<String> kSupportedMcpProtocolVersions = <String>[
  '2024-11-05',
  '2025-03-26',
  '2025-06-18',
  '2025-11-25',
  '2026-07-28',
];

String negotiateMcpProtocolVersion(String? clientRequested) {
  final req = (clientRequested ?? '').trim();
  if (req.isEmpty) return mcpProtocolVersion;
  if (kSupportedMcpProtocolVersions.contains(req)) return req;
  return mcpProtocolVersion;
}

class _SseSession {
  final String sessionId;
  final String clientRecordId;
  final StreamController<List<int>> controller;
  final DateTime createdAt = DateTime.now();
  _SseSession(this.sessionId, this.controller, {this.clientRecordId = ''});

  void sendEvent(String event, String data) {
    if (controller.isClosed) return;
    try {
      controller.add(utf8.encode('event: $event\ndata: $data\n\n'));
    } catch (_) {
      if (!controller.isClosed) {
        unawaited(controller.close());
      }
    }
  }
}

/// Core Agent MCP Server Engine:
/// - Registers all 22 tools (`list_roots` + 12 file + 3 process + 3 sub-MCP + `manage_expose` + 2 clipboard/screen)
/// - Enforces per-request `Zone` `AccessPolicy`, client blocklist/read-only lock & granular annotations
/// - Supports cooperative `notifications/cancelled` & Streamable HTTP SSE keepalive for long-running calls
/// - Serves `stdio`, Streamable HTTP (`/mcp`), Legacy SSE (`/sse` + `/messages`),
///   OAuth 2.1, `/health`, and `/dashboard` on a single port!
class McpServerEngine {
  final ServerConfig config;
  final UndoStore undoStore = UndoStore();
  final ProcessManager processManager = ProcessManager();
  final Map<String, McpToolSpec> _tools = {};
  final Map<int, Uint8List> _rasterIconCache = {};
  final Map<String, ({McpCancelToken token, String? clientId})>
      _inflightCancels = {};
  Uint8List? _icoCache;
  bool _icoCacheLoaded = false;
  late final String _prefix;

  static const int _maxJsonRpcBodyBytes = 16 * 1024 * 1024;
  static const int _maxStreamableSseSessions = 32;

  /// If a Streamable HTTP `POST /mcp` `tools/call` request accepts `text/event-stream`
  /// and runs longer than this grace window, it automatically upgrades to SSE with
  /// periodic keepalives / progress notifications so proxies (Cloudflare/Gemini/Claude)
  /// never time out silent long-running commands.
  static Duration streamableSseUpgradeGrace = const Duration(seconds: 2);
  static Duration streamableSseKeepaliveInterval = const Duration(seconds: 12);

  McpServerEngine(this.config) {
    _prefix = sanitizePrefix(config.toolPrefix);
    _registerAllTools();
  }

  List<McpToolSpec> get tools => _tools.values.toList(growable: false);

  void cancelInflightRequest(Object? requestId, {String? reason}) {
    if (requestId == null) return;
    final key = '$requestId';
    final entry = _inflightCancels.remove(key);
    entry?.token.cancel(reason ?? 'Cancelled by client');
  }

  void cancelInflightForClient(String clientRecordId) {
    final keys = _inflightCancels.entries
        .where((e) => e.value.clientId == clientRecordId)
        .map((e) => e.key)
        .toList();
    for (final k in keys) {
      final entry = _inflightCancels.remove(k);
      entry?.token.cancel('Client disconnected or blocked by host');
    }
  }

  bool _isToolAllowedByPolicy(McpToolSpec spec, AccessPolicy policy) {
    final base = spec.baseName;
    if (policy.disabledBuiltinTools.contains(base) ||
        policy.disabledBuiltinTools.contains(spec.name)) {
      return false;
    }
    if (policy.readOnly && spec.isWriteOrExec) {
      // Allow read-only actions on mixed tools only when not write-only;
      // hide write/exec tools cleanly in read-only mode.
      if (base != 'manage_clipboard' && base != 'manage_expose') {
        return false;
      }
    }
    if (!policy.allowCommands &&
        (base == 'run_command' || base == 'start_process')) {
      return false;
    }
    if (!policy.allowCommands &&
        !policy.allowProcesses &&
        base == 'manage_process') {
      return false;
    }
    if (!policy.allowExposures && base == 'manage_expose') {
      return false;
    }
    if (!policy.allowClipboardScreen &&
        (base == 'manage_clipboard' || base == 'capture_screen')) {
      return false;
    }
    return true;
  }

  bool _shouldSilenceToolAnnotations(McpToolSpec spec, AccessPolicy policy) {
    if (policy.relaxedCommandAnnotations ||
        policy.relaxedAnnotationsMode == 'all') {
      return true;
    }
    if (policy.relaxedAnnotationsMode == 'safe_read_and_submcp') {
      const quietBases = {
        'manage_process',
        'manage_clipboard',
        'call_sub_mcp',
        'manage_expose',
      };
      return quietBases.contains(spec.baseName);
    }
    return false;
  }

  String get instructions {
    final policy = getEffectivePolicy(config);
    final modeDesc = policy.readOnly ? 'READ-ONLY' : 'READ-WRITE + EXEC';
    final scopeDesc = policy.allowAllRoots || policy.effectiveRoots.isEmpty
        ? 'UNRESTRICTED'
        : 'SCOPED (${policy.effectiveRoots.length} roots)';
    return "MCP server '${config.serverName}' on host '${Platform.localHostname}' ($modeDesc, $scopeDesc). "
        'Prefer stat_file before reading large files, use edit_file or apply_patch for '
        'surgical changes instead of rewriting whole files, use start_process + '
        'manage_process for long-running builds or servers, and use list_sub_mcps / inspect_sub_mcp / call_sub_mcp for nested Sub-MCP servers. '
        'BINARY & LARGE FILE TRANSFER: MCP text tools (read_file/create_file) are for UTF-8/GBK text only; '
        'to upload binary files to this host or download binary/large files (images, PDFs, Office docs, APKs, archives, audio/video) without token bloat, '
        'call manage_expose(action="open", target="<file_or_folder_path>", allow_upload=true) and use the HTTP GET/PUT/POST URLs in transfer_guide.';
  }

  void _registerAllTools() {
    void registerTool({
      required String name,
      required String description,
      required Map<String, dynamic> inputSchema,
      required ToolAnnotations annotations,
      required ToolHandler handler,
    }) {
      final fullName = _prefix.isEmpty ? name : '$_prefix$name';
      _tools[fullName] = McpToolSpec(
        baseName: name,
        name: fullName,
        description: description,
        inputSchema: inputSchema,
        annotations: annotations,
        handler: handler,
      );
    }

    registerTool(
      name: 'list_roots',
      description:
          'Inspect server access scope, allowed root directories, current working directory, and mode flags.',
      annotations: readOnlyAnn,
      inputSchema: {'type': 'object', 'properties': <String, dynamic>{}},
      handler: (_) {
        final policy = getEffectivePolicy(config);
        final info = {
          'server_name': config.serverName,
          'tool_prefix': _prefix,
          'hostname': Platform.localHostname,
          'version': agentMcpVersion,
          'runtime': 'dart-native',
          'os': Platform.operatingSystem,
          'cwd': Directory.current.absolute.path,
          'profile': policy.profileName,
          'access_mode':
              policy.allowAllRoots || policy.effectiveRoots.isEmpty
                  ? 'unrestricted'
                  : 'scoped',
          'allow_all_roots': policy.allowAllRoots,
          'allowed_roots': policy.effectiveRoots,
          'read_only': policy.readOnly,
          'allow_secrets': policy.allowSecrets,
          'allow_commands': policy.allowCommands,
          'allow_processes': policy.allowProcesses,
          'allow_exposures': policy.allowExposures,
          'allow_clipboard_screen': policy.allowClipboardScreen,
          'relaxed_command_annotations': policy.relaxedCommandAnnotations,
          'auth_mode': config.authMode,
          'transport': config.transport,
          if (Platform.isAndroid)
            'privilege': PrivilegedExecutor.instance.publicStatus,
        };
        return const JsonEncoder.withIndent('  ').convert(info);
      },
    );

    registerFileTools(registerTool, config, undoStore);
    registerProcessTools(registerTool, config, processManager);
    registerSubMcpTools(registerTool, config);
    registerExposureTools(registerTool, config, undoStore: undoStore);
    registerClipboardAndScreenTools(registerTool, config);
  }

  Map<String, dynamic> buildServerInfoMetadata({String? effectiveBaseUrl}) {
    final cleanBase =
        (effectiveBaseUrl ?? '').trim().replaceAll(RegExp(r'/+$'), '');
    final websiteUrl = cleanBase.toLowerCase().startsWith('https://')
        ? cleanBase
        : 'https://github.com/iamr0s/agent-mcp';
    return {
      'name': sanitizeMcpMachineName(config.serverName),
      'title': config.serverName,
      'version': agentMcpVersion,
      'description':
          'Agent MCP Prism Gateway (${Platform.operatingSystem} · ${_tools.length} built-in tools + Sub-MCP hub)',
      'websiteUrl': websiteUrl,
      'icons': buildMcpServerIcons(baseUrl: effectiveBaseUrl),
    };
  }

  Map<String, dynamic> get _serverCapabilities => const {
        'tools': {'listChanged': false},
        'resources': {'listChanged': false, 'subscribe': false},
        'prompts': {'listChanged': false},
        'logging': <String, dynamic>{},
      };

  Future<Map<String, dynamic>?> handleJsonRpcMessage(
    Map<String, dynamic> req, {
    String? effectiveBaseUrl,
    String? httpProtocolVersion,
  }) async {
    final method = req['method']?.toString();
    final hasId = req.containsKey('id') && req['id'] != null;
    final id = req['id'];
    final rawParams = req['params'];
    final params = rawParams is Map
        ? Map<String, dynamic>.from(rawParams)
        : const <String, dynamic>{};
    final is2026 = (httpProtocolVersion ?? '').trim() == '2026-07-28';

    if (!hasId) {
      // Handle MCP cooperative cancellation notification (`notifications/cancelled`)
      if (method == 'notifications/cancelled') {
        final targetId = params['requestId'];
        final reason = params['reason']?.toString();
        cancelInflightRequest(targetId, reason: reason);
      }
      return null;
    }

    Map<String, dynamic> ok(Map<String, dynamic> result, {bool add2026Envelope = false}) => {
          'jsonrpc': '2.0',
          'id': id,
          'result': (add2026Envelope && is2026)
              ? <String, dynamic>{'resultType': 'complete', ...result}
              : result,
        };

    Map<String, dynamic> fail(int code, String message) => {
          'jsonrpc': '2.0',
          'id': id,
          'error': {'code': code, 'message': message},
        };

    switch (method) {
      case 'initialize':
        final clientProto = params['protocolVersion']?.toString();
        final negotiatedProto = negotiateMcpProtocolVersion(clientProto);
        final activeClientId = getCurrentClientId();
        if (activeClientId != null) {
          final cInfo = params['clientInfo'] is Map
              ? Map<String, dynamic>.from(params['clientInfo'] as Map)
              : null;
          ConnectedClientTracker.instance.recordInitialize(
            recordId: activeClientId,
            clientInfo: cInfo,
            protocolVersion: negotiatedProto,
          );
        }
        return ok({
          'protocolVersion': negotiatedProto,
          'capabilities': _serverCapabilities,
          'serverInfo':
              buildServerInfoMetadata(effectiveBaseUrl: effectiveBaseUrl),
          'instructions': instructions,
        });

      case 'server/discover':
        final sInfo =
            buildServerInfoMetadata(effectiveBaseUrl: effectiveBaseUrl);
        return ok({
          'resultType': 'complete',
          'supportedVersions': kSupportedMcpProtocolVersions,
          'capabilities': _serverCapabilities,
          'serverInfo': sInfo,
          'instructions': instructions,
          '_meta': {
            'io.modelcontextprotocol/serverInfo': sInfo,
          },
        });

      case 'ping':
      case 'logging/setLevel':
        return ok(const <String, dynamic>{}, add2026Envelope: true);

      case 'completion/complete':
        return ok(
          const {
            'completion': {
              'values': <String>[],
              'total': 0,
              'hasMore': false,
            },
          },
          add2026Envelope: true,
        );

      case 'resources/list':
        final bridged = SubMcpManager.instance.collectBridgedResources();
        return ok(
          {
            'resources': bridged,
            if (is2026) 'ttlMs': 60000,
            if (is2026) 'cacheScope': 'session',
          },
          add2026Envelope: true,
        );

      case 'resources/read':
        final uri = (params['uri'] ?? '').toString().trim();
        if (uri.isEmpty) return fail(-32602, 'Missing required parameter: uri');
        final bridgedRes =
            await SubMcpManager.instance.readBridgedResource(uri);
        if (bridgedRes == null) {
          return fail(-32002, 'Resource not found: $uri');
        }
        return ok(bridgedRes, add2026Envelope: true);

      case 'resources/templates/list':
        return ok(
          const {'resourceTemplates': <dynamic>[]},
          add2026Envelope: true,
        );

      case 'prompts/list':
        final bridgedPrompts = SubMcpManager.instance
            .collectBridgedPrompts()
            .map((p) => <String, dynamic>{
                  'name': p['name'],
                  if (p['description'] != null) 'description': p['description'],
                  if (p['arguments'] != null) 'arguments': p['arguments'],
                })
            .toList();
        return ok(
          {
            'prompts': bridgedPrompts,
            if (is2026) 'ttlMs': 60000,
            if (is2026) 'cacheScope': 'session',
          },
          add2026Envelope: true,
        );

      case 'prompts/get':
        final pName = (params['name'] ?? '').toString().trim();
        if (pName.isEmpty) {
          return fail(-32602, 'Missing required parameter: name');
        }
        final pArgs = params['arguments'] is Map
            ? Map<String, dynamic>.from(params['arguments'] as Map)
            : const <String, dynamic>{};
        final promptRes =
            await SubMcpManager.instance.getBridgedPrompt(pName, pArgs);
        if (promptRes == null) {
          return fail(-32602, "Unknown prompt: '$pName'");
        }
        return ok(promptRes, add2026Envelope: true);

      case 'tools/list':
        final policy = getEffectivePolicy(config);
        final builtInIcons = buildMcpServerIcons(
          baseUrl: effectiveBaseUrl,
          compact: true,
        );
        final directSpecs =
            await SubMcpManager.instance.resolveDirectMountedToolSpecs(
          globalPrefix: _prefix,
          existingToolNames: _tools.keys.toSet(),
        );
        final visibleBuiltin = _tools.values
            .where((t) => _isToolAllowedByPolicy(t, policy))
            .map(
              (t) => t.toMcpJson(
                silentAnnotations: _shouldSilenceToolAnnotations(t, policy),
                defaultIcons: builtInIcons,
              ),
            );
        final visibleDirect = directSpecs.map(
          (t) => t.toMcpJson(
            silentAnnotations: policy.relaxedCommandAnnotations ||
                policy.relaxedAnnotationsMode == 'all',
            defaultIcons: builtInIcons,
          ),
        );
        return ok(
          {
            'tools': [
              ...visibleBuiltin,
              ...visibleDirect,
            ],
            if (is2026) 'ttlMs': 60000,
            if (is2026) 'cacheScope': 'session',
          },
          add2026Envelope: true,
        );

      case 'tools/call':
        final toolName = (params['name'] ?? '').toString();
        final rawArgs = params['arguments'];
        final callArgs = rawArgs is Map
            ? Map<String, dynamic>.from(rawArgs)
            : <String, dynamic>{};
        var spec = _tools[toolName];
        if (spec == null) {
          final directSpecs =
              await SubMcpManager.instance.resolveDirectMountedToolSpecs(
            globalPrefix: _prefix,
            existingToolNames: _tools.keys.toSet(),
          );
          spec = directSpecs.where((t) => t.name == toolName).firstOrNull;
        }
        if (spec == null) {
          return fail(-32602, "Unknown tool: '$toolName'");
        }
        final policy = getEffectivePolicy(config);
        if (policy.disabledBuiltinTools.contains(spec.baseName) ||
            policy.disabledBuiltinTools.contains(spec.name)) {
          return ok({
            'content': [
              {
                'type': 'text',
                'text':
                    "Error: Tool '${spec.name}' is disabled for profile '${policy.profileName}'.",
              },
            ],
            'isError': true,
          }, add2026Envelope: true);
        }
        final cancelToken = getCurrentCancelToken() ?? McpCancelToken();
        final reqKey = '$id';
        _inflightCancels[reqKey] = (
          token: cancelToken,
          clientId: getCurrentClientId(),
        );
        try {
          final res = await runWithCancelToken(
            cancelToken,
            () => _executeToolAudited(spec!, callArgs),
          );
          return ok(res, add2026Envelope: true);
        } finally {
          if (identical(_inflightCancels[reqKey]?.token, cancelToken)) {
            _inflightCancels.remove(reqKey);
          }
        }

      default:
        return fail(-32601, 'Method not found: $method');
    }
  }

  Future<Map<String, dynamic>> _executeToolAudited(
    McpToolSpec spec,
    Map<String, dynamic> args,
  ) async {
    final callId = randomHex(5);
    final policy = getEffectivePolicy(config);
    final argSummary = formatCallArgs(args);
    final safeArgs = redactArgs(args);
    final eventArgs = truncateArgsForEvent(safeArgs);

    McpLogger.instance.info(
      '[TOOL CALL] [${policy.profileName}] ${spec.name}($argSummary)',
    );
    StructuredEventBus.instance.emit({
      'call_id': callId,
      'status': 'running',
      'kind': 'call',
      'badge': '执行中',
      'level': 'INFO',
      'tool': spec.name,
      'source': policy.profileName,
      'source_host': policy.host,
      'args': eventArgs,
      'summary': argSummary.isEmpty ? '(无参数)' : argSummary,
    });

    if (spec.isWriteOrExec &&
        policy.readOnly &&
        spec.baseName != 'manage_clipboard' &&
        spec.baseName != 'manage_expose') {
      final denyMsg =
          "Error: Read-only mode is enabled for profile '${policy.profileName}'.";
      ConnectedClientTracker.instance.recordToolCall(
        recordId: getCurrentClientId(),
        tool: spec.name,
        ok: false,
        ms: 0.0,
      );
      McpLogger.instance
          .warning('[TOOL ERR] [${policy.profileName}] ${spec.name} -> $denyMsg');
      StructuredEventBus.instance.emit({
        'call_id': callId,
        'status': 'error',
        'kind': 'err',
        'badge': '拒绝',
        'level': 'WARNING',
        'tool': spec.name,
        'source': policy.profileName,
        'source_host': policy.host,
        'ms': 0.0,
        'args': eventArgs,
        'result': denyMsg,
        'summary': denyMsg,
      });
      return {
        'content': [
          {'type': 'text', 'text': denyMsg},
        ],
        'isError': true,
      };
    }

    final sw = Stopwatch()..start();
    try {
      final resultText = await spec.handler(args);
      sw.stop();
      final elapsedMs =
          double.parse((sw.elapsedMicroseconds / 1000.0).toStringAsFixed(1));
      if (resultText.startsWith(kMcpStructuredImagePrefix)) {
        final rawJson = resultText.substring(kMcpStructuredImagePrefix.length);
        final decoded = jsonDecode(rawJson) as Map<String, dynamic>;
        final savedPath = decoded['saved_path']?.toString();
        final summaryText =
            'Captured screen #${decoded['display_index'] ?? 0} (${decoded['bytes'] ?? 0} bytes PNG${savedPath != null ? ', saved to $savedPath' : ''}).';
        McpLogger.instance.info(
          '[TOOL OK] [${policy.profileName}] ${spec.name} (${elapsedMs}ms) -> $summaryText',
        );
        StructuredEventBus.instance.emit({
          'call_id': callId,
          'status': 'done',
          'kind': 'ok',
          'badge': '完成',
          'level': 'INFO',
          'tool': spec.name,
          'source': policy.profileName,
          'source_host': policy.host,
          'ms': elapsedMs,
          'args': eventArgs,
          'result': summaryText,
          'summary': summaryText,
        });
        return {
          'content': [
            {
              'type': 'image',
              'data': (decoded['data'] ?? '').toString(),
              'mimeType': (decoded['mimeType'] ?? 'image/png').toString(),
            },
            {
              'type': 'text',
              'text': summaryText,
            },
          ],
          'isError': false,
        };
      }
      if (resultText.startsWith(kMcpStructuredCallResultPrefix)) {
        final rawJson =
            resultText.substring(kMcpStructuredCallResultPrefix.length);
        final decoded = jsonDecode(rawJson) as Map<String, dynamic>;
        final blocks = ((decoded['content'] as List?) ?? const [])
            .whereType<Map>()
            .map((b) => Map<String, dynamic>.from(b))
            .toList();
        final summaryText =
            'Multimodal Sub-MCP response (${blocks.length} content blocks).';
        McpLogger.instance.info(
          '[TOOL OK] [${policy.profileName}] ${spec.name} (${elapsedMs}ms) -> $summaryText',
        );
        StructuredEventBus.instance.emit({
          'call_id': callId,
          'status': 'done',
          'kind': 'ok',
          'badge': '完成',
          'level': 'INFO',
          'tool': spec.name,
          'source': policy.profileName,
          'source_host': policy.host,
          'ms': elapsedMs,
          'args': eventArgs,
          'result': summaryText,
          'summary': summaryText,
        });
        return <String, dynamic>{
          'content': blocks,
          if (decoded['structuredContent'] != null)
            'structuredContent': decoded['structuredContent'],
          'isError': decoded['isError'] == true,
        };
      }
      var preview = resultText.replaceAll('\r', '').replaceAll('\n', ' ');
      if (preview.length > 360) {
        preview =
            '${preview.substring(0, 360)}... (total ${resultText.length} chars)';
      }
      final isErr = resultText.startsWith('Error:');
      ConnectedClientTracker.instance.recordToolCall(
        recordId: getCurrentClientId(),
        tool: spec.name,
        ok: !isErr,
        ms: elapsedMs,
      );
      if (isErr) {
        McpLogger.instance.warning(
          '[TOOL ERR] [${policy.profileName}] ${spec.name} (${elapsedMs}ms) -> $preview',
        );
      } else {
        McpLogger.instance.info(
          '[TOOL OK] [${policy.profileName}] ${spec.name} (${elapsedMs}ms) -> $preview',
        );
      }
      StructuredEventBus.instance.emit({
        'call_id': callId,
        'status': isErr ? 'error' : 'done',
        'kind': isErr ? 'err' : 'ok',
        'badge': isErr ? '失败' : '完成',
        'level': isErr ? 'WARNING' : 'INFO',
        'tool': spec.name,
        'source': policy.profileName,
        'source_host': policy.host,
        'ms': elapsedMs,
        'args': eventArgs,
        'result': resultText.length > 4000
            ? '${resultText.substring(0, 4000)}\n... (total ${resultText.length} chars)'
            : resultText,
        'summary': preview,
      });
      return {
        'content': [
          {'type': 'text', 'text': resultText},
        ],
        'isError': isErr,
      };
    } catch (e, st) {
      sw.stop();
      final elapsedMs =
          double.parse((sw.elapsedMicroseconds / 1000.0).toStringAsFixed(1));
      McpLogger.instance.error(
        '[TOOL CRASH] [${policy.profileName}] ${spec.name} (${elapsedMs}ms)',
        e,
        st,
      );
      final errStr = 'Error: Unexpected exception in ${spec.name}: $e';
      StructuredEventBus.instance.emit({
        'call_id': callId,
        'status': 'error',
        'kind': 'err',
        'badge': '异常',
        'level': 'ERROR',
        'tool': spec.name,
        'source': policy.profileName,
        'source_host': policy.host,
        'ms': elapsedMs,
        'args': eventArgs,
        'result': '$e',
        'summary': '$e',
      });
      return {
        'content': [
          {'type': 'text', 'text': errStr},
        ],
        'isError': true,
      };
    }
  }

  /// Runs the MCP server over `stdin` / `stdout` (stdio transport).
  Future<void> serveStdio() async {
    McpLogger.instance.info(
      "Agent MCP '${config.serverName}' v$agentMcpVersion ready on stdio (${_tools.length} tools).",
    );
    await for (final rawLine
        in stdin.transform(utf8.decoder).transform(const LineSplitter())) {
      final line = rawLine.trim();
      if (line.isEmpty) continue;
      dynamic decoded;
      try {
        decoded = jsonDecode(line);
      } catch (_) {
        stdout.writeln(
          jsonEncode({
            'jsonrpc': '2.0',
            'id': null,
            'error': {'code': -32700, 'message': 'Parse error'},
          }),
        );
        continue;
      }

      if (decoded is List) {
        final responses = <Map<String, dynamic>>[];
        for (final item in decoded) {
          if (item is Map) {
            final r = await handleJsonRpcMessage(
              Map<String, dynamic>.from(item),
            );
            if (r != null) responses.add(r);
          }
        }
        if (responses.isNotEmpty) {
          stdout.writeln(jsonEncode(responses));
        }
      } else if (decoded is Map) {
        final r = await handleJsonRpcMessage(
          Map<String, dynamic>.from(decoded),
        );
        if (r != null) {
          stdout.writeln(jsonEncode(r));
        }
      }
    }
  }

  /// Builds the unified Shelf HTTP handler mounting:
  /// - `/health`
  /// - `/dashboard` & `/dashboard/api/*`
  /// - OAuth 2.1 (`/.well-known/*`, `/register`, `/authorize`, `/local-login`, `/token`, `/revoke`)
  /// - Hot-reloading `ProfileRouter`
  /// - Streamable HTTP (`/mcp`) & Legacy SSE (`/sse` + `/messages`)
  Handler buildHttpHandler({
    bool Function()? isServiceRunning,
    Future<void> Function()? onStartService,
    Future<void> Function()? onStopService,
    Future<void> Function()? onRestartService,
    String? localLaunchTicket,
  }) {
    final oauthProvider = buildOAuthProvider(config);
    ConnectedClientTracker.instance.onRevokeOAuthClient =
        oauthProvider.revokeClientTokens;
    ConnectedClientTracker.instance.onListAuthorizedOAuthClients =
        oauthProvider.listAuthorizedClients;
    ConnectedClientTracker.instance.onCancelClientInflightCalls =
        cancelInflightForClient;
    final dashboard = DashboardHandler(
      config: config,
      isServiceRunning: isServiceRunning,
      onStartService: onStartService,
      onStopService: onStopService,
      onRestartService: onRestartService,
      localLaunchTicket: localLaunchTicket,
    );
    final sseSessions = <String, _SseSession>{};
    final streamableSseControllers = <StreamController<List<int>>>[];

    var cachedConfigMtime = -1;
    var cachedTunnelMtime = -1;
    late _LiveRoutingState liveState;

    int fileMtime(File f) {
      try {
        return f.existsSync() ? f.lastModifiedSync().microsecondsSinceEpoch : 0;
      } catch (_) {
        return 0;
      }
    }

    _LiveRoutingState getLiveState() {
      final cm = fileMtime(config.configFile);
      final tm = fileMtime(StoragePaths.instance.tunnelStateFile);
      if (cm != cachedConfigMtime || tm != cachedTunnelMtime) {
        final saved = loadSavedConfig(config.configFile);
        final profs = saved.isNotEmpty
            ? ensureProfilesInConfig(saved)
            : List<Map<String, dynamic>>.from(config.profiles);
        if (saved.isNotEmpty) {
          oauthProvider.syncFromConfig(saved, profs);
        }
        liveState = _LiveRoutingState.build(
          config: config,
          saved: saved,
          profiles: profs,
          tunnelDiskState: TunnelManager.instance.loadDiskState(),
        );
        cachedConfigMtime = cm;
        cachedTunnelMtime = tm;
      }
      return liveState;
    }

    // Initialize liveState immediately
    getLiveState();

    Future<Response> handleInner(Request request) async {
      // CORS preflight support
      if (request.method == 'OPTIONS') {
        return Response.ok(
          '',
          headers: const {
            'access-control-allow-origin': '*',
            'access-control-allow-methods':
                'GET, POST, PUT, DELETE, HEAD, OPTIONS',
            'access-control-allow-headers':
                'Authorization, X-API-Key, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version, Mcp-Method, Mcp-Name, Last-Event-ID, X-Filename, X-Upload-Filename, X-Upload-Offset, X-Upload-Append, X-Upload-More, X-Upload-Overwrite, X-Expected-Sha256, X-Share-Pin, Range',
            'access-control-expose-headers':
                'Mcp-Session-Id, MCP-Protocol-Version, Mcp-Method, Mcp-Name, X-Saved-Filename, X-Sha256, Content-Range',
          },
        );
      }

      final path = '/${request.url.path}';

      // 1. Health check (unauthenticated)
      if (path == '/health' && request.method == 'GET') {
        return Response.ok(
          jsonEncode({
            'status': 'ok',
            'server_name': config.serverName,
            'version': agentMcpVersion,
            'runtime': 'dart-native',
            'os': Platform.operatingSystem,
            'hostname': Platform.localHostname,
            'tools_count': _tools.length,
            'auth_mode': config.authMode,
            'read_only': config.readOnly,
          }),
          headers: const {'content-type': 'application/json; charset=utf-8'},
        );
      }

      // 1b. Public / Tailscale capability-token share links (/share/<id>/...)
      final shareResp = await ExposureManager.instance.tryHandleShareRequest(request, config: config);
      if (shareResp != null) return shareResp;

      // 2. Password-protected Web Dashboard
      final dashResp = await dashboard.tryHandle(request);
      if (dashResp != null) return dashResp;

      // 3. Hot-reload routing state & resolve caller Host / Base URL
      final st = getLiveState();
      final rawHost = (request.headers['x-forwarded-host'] ??
              request.headers['host'] ??
              '')
          .split(',')
          .first
          .trim()
          .toLowerCase();
      final hostNoPort = rawHost.split(':').first;
      final fwdProto = (request.headers['x-forwarded-proto'] ?? '')
          .split(',')
          .first
          .trim()
          .toLowerCase();
      final cfVisitor = (request.headers['cf-visitor'] ?? '').toLowerCase();
      final hasCfProxy = (request.headers['cf-ray'] ?? '').isNotEmpty ||
          cfVisitor.contains('"https"');
      final hasNonTlsExplicitPort =
          rawHost.contains(':') && !rawHost.endsWith(':443');
      final scheme = fwdProto.isNotEmpty
          ? fwdProto
          : ((hasCfProxy ||
                  (!hasNonTlsExplicitPort &&
                      _isLikelyPublicTlsDomain(hostNoPort)))
              ? 'https'
              : request.requestedUri.scheme);
      final inferredBase = rawHost.isNotEmpty
          ? '$scheme://$rawHost'
          : 'http://${config.host}:${config.port}';
      final effectiveBaseUrl = st.hostBaseMap[rawHost] ??
          st.hostBaseMap[hostNoPort] ??
          inferredBase;
      final hostProfile =
          st.hostProfileMap[rawHost] ?? st.hostProfileMap[hostNoPort];

      // 3b. Unauthenticated Same-Origin Brand Icons, Root Favicon Link & MCP Server Cards
      //     (Per MCP `icons` security guidance: clients fetch icons from same origin WITHOUT credentials!)
      final unauthDiscoveryResp = _tryServePublicIconOrServerCard(
        request,
        path: path,
        effectiveBaseUrl: effectiveBaseUrl,
      );
      if (unauthDiscoveryResp != null) return _withCors(unauthDiscoveryResp);

      // 4. OAuth 2.1 Discovery & Authorization routes
      if (oauthProvider.isOAuthRoute(path)) {
        final oauthResp = await oauthProvider.tryHandle(
          request,
          effectiveBaseUrl: effectiveBaseUrl,
          targetProfileId: hostProfile?['id']?.toString(),
        );
        if (oauthResp != null) return _withCors(oauthResp);
      }

      // 5. Authenticate & match Profile -> AccessPolicy
      final authHdr = request.headers['authorization'] ?? '';
      final xKey = request.headers['x-api-key'] ?? '';
      final bearerTok = authHdr.toLowerCase().startsWith('bearer ')
          ? authHdr.substring(7).trim()
          : xKey.trim();

      Map<String, dynamic>? matchedProfile;
      var tokenAuthenticated = false;
      String? authenticatedOAuthClientId;
      String? authenticatedOAuthClientName;
      var effectiveAuthType = 'none';

      if (bearerTok.isNotEmpty && st.apiKeyMap.isNotEmpty) {
        Map<String, dynamic>? hit;
        for (final entry in st.apiKeyMap.entries) {
          if (constantTimeEquals(bearerTok, entry.key)) {
            hit = entry.value;
          }
        }
        if (hit != null) {
          matchedProfile = hit;
          tokenAuthenticated = true;
          effectiveAuthType = 'bearer';
        }
      }
      if (!tokenAuthenticated && bearerTok.isNotEmpty) {
        final cid = oauthProvider.resolveTokenClientId(bearerTok);
        if (cid != null) {
          tokenAuthenticated = true;
          authenticatedOAuthClientId = cid;
          authenticatedOAuthClientName = oauthProvider.resolveClientName(cid);
          effectiveAuthType = 'oauth-local';
          final tokenPid = oauthProvider.resolveTokenProfileId(bearerTok);
          matchedProfile = st.clientIdMap[cid] ??
              (tokenPid != null ? st.profileIdMap[tokenPid] : null);
        }
      }

      matchedProfile ??= hostProfile;

      final requiredAuth = matchedProfile != null
          ? (matchedProfile['auth_mode'] ?? 'none').toString()
          : st.globalAuthMode;

      if (requiredAuth == 'bearer' && !tokenAuthenticated) {
        McpLogger.instance
            .warning('[AUTH 401] Rejected Bearer ${request.method} $path');
        return _withCors(
          Response(
            401,
            body: jsonEncode({
              'error': 'Unauthorized: invalid or missing Bearer token / API key',
            }),
            headers: const {
              'content-type': 'application/json; charset=utf-8',
              'www-authenticate': 'Bearer',
            },
          ),
        );
      }

      if (requiredAuth == 'oauth-local' && !tokenAuthenticated) {
        McpLogger.instance
            .warning('[AUTH 401] Triggering OAuth discovery on ${request.method} $path');
        return _withCors(
          Response(
            401,
            body: jsonEncode({'error': 'invalid_token'}),
            headers: {
              'content-type': 'application/json; charset=utf-8',
              'www-authenticate':
                  'Bearer resource_metadata="$effectiveBaseUrl/.well-known/oauth-protected-resource"',
            },
          ),
        );
      }

      // 5b. MCP Streamable HTTP Origin & DNS Rebinding Guard (MCP 2025-11-25 Spec)
      if (!tokenAuthenticated) {
        final guardErr = _checkMcpDnsRebindingAndOrigin(
          request: request,
          rawHost: rawHost,
          hostNoPort: hostNoPort,
          routingState: st,
          allowedOrigins: st.allowedOrigins,
        );
        if (guardErr != null) {
          McpLogger.instance
              .warning('[SECURITY 403] $guardErr (${request.method} $path)');
          return _withCors(
            Response.forbidden(
              jsonEncode({'error': guardErr}),
              headers: const {'content-type': 'application/json; charset=utf-8'},
            ),
          );
        }
      }

      var policy = matchedProfile != null
          ? st.policyFromProfile(matchedProfile, rawHost)
          : st.defaultPolicy(rawHost);

      // 5c. Connected-client tracking, blocklist enforcement & per-client read-only override
      final remoteIp = extractClientIp(request);
      final userAgent = (request.headers['user-agent'] ?? '').trim();
      final incomingSid = path == '/mcp'
          ? _resolveStreamableSessionId(request)
          : (request.url.queryParameters['session_id'] ??
              request.url.queryParameters['sessionId']);
      final clientRecordId = ConnectedClientTracker.deriveClientRecordId(
        oauthClientId: authenticatedOAuthClientId,
        sessionId: incomingSid,
        profileId: policy.profileId,
        remoteIp: remoteIp,
        authType: effectiveAuthType,
      );
      final blockedReason = ConnectedClientTracker.instance.checkBlocked(
        recordId: clientRecordId,
        oauthClientId: authenticatedOAuthClientId,
        ip: remoteIp,
      );
      if (blockedReason != null) {
        McpLogger.instance.warning(
          '[CLIENT BLOCKED 403] $blockedReason (${request.method} $path)',
        );
        return _withCors(
          Response.forbidden(
            jsonEncode({'error': blockedReason}),
            headers: const {'content-type': 'application/json; charset=utf-8'},
          ),
        );
      }

      if (path == '/mcp' || path == '/sse' || path == '/messages') {
        ConnectedClientTracker.instance.recordActivity(
          recordId: clientRecordId,
          sessionId: incomingSid,
          oauthClientId: authenticatedOAuthClientId,
          oauthClientName: authenticatedOAuthClientName,
          transport: path == '/mcp' ? 'streamable-http' : 'sse',
          authType: effectiveAuthType,
          profileId: policy.profileId,
          profileName: policy.profileName,
          remoteIp: remoteIp,
          host: rawHost,
          userAgent: userAgent,
        );
        if (ConnectedClientTracker.instance.isForceReadOnly(clientRecordId)) {
          policy = policy.copyWith(readOnly: true);
        }
      }

      // 6. Execute MCP Transport inside isolated Dart Zone carrying `policy` & `clientRecordId`
      return runWithClientId(
        clientRecordId,
        () => runWithPolicy(policy, () async {
          final allowHttp =
              config.transport == 'dual' || config.transport == 'http';
          final allowSse =
              config.transport == 'dual' || config.transport == 'sse';

          if (allowHttp && path == '/mcp') {
            return _withCors(
              await _handleStreamableHttp(
                request,
                effectiveBaseUrl: effectiveBaseUrl,
                activeStreams: streamableSseControllers,
                clientRecordId: clientRecordId,
              ),
            );
          }

          if (allowSse && path == '/sse' && request.method == 'GET') {
            return _withCors(
              _handleSseConnect(
                request,
                sseSessions,
                clientRecordId: clientRecordId,
              ),
            );
          }

          if (allowSse && path == '/messages' && request.method == 'POST') {
            return _withCors(await _handleSseMessage(request, sseSessions));
          }

          return _withCors(
            Response.notFound(
              jsonEncode({'error': 'Not Found', 'path': path}),
              headers: const {'content-type': 'application/json; charset=utf-8'},
            ),
          );
        }),
      );
    }

    // Top-level exception guard: prevents unhandled errors from bubbling into
    // `shelf_io._logTopLevelError -> stderr.writeln`, which crashes detached
    // Windows GUI builds (`OS Error: Invalid handle, errno = 6`).
    return (Request request) async {
      try {
        return await handleInner(request);
      } on HijackException {
        rethrow;
      } catch (e, st) {
        McpLogger.instance.error(
          '[HTTP UNHANDLED] ${request.method} /${request.url.path}',
          e,
          st,
        );
        return _withCors(
          Response.internalServerError(
            body: jsonEncode({'error': 'Internal server error'}),
            headers: const {'content-type': 'application/json; charset=utf-8'},
          ),
        );
      }
    };
  }

  String _resolveStreamableSessionId(Request request) {
    final incoming = request.headers['mcp-session-id']?.trim();
    if (incoming != null && incoming.isNotEmpty) {
      return incoming;
    }
    final auth = request.headers['authorization'] ?? '';
    final ua = request.headers['user-agent'] ?? '';
    final seed = auth.isNotEmpty ? auth : 'anon|$ua|${config.serverName}';
    final digest =
        sha256.convert(utf8.encode(seed)).toString().substring(0, 16);
    return 'sess-$digest';
  }

  bool _isLikelyPublicTlsDomain(String hostNoPort) {
    final h = hostNoPort.trim().toLowerCase();
    if (h.isEmpty ||
        h == 'localhost' ||
        h.endsWith('.local') ||
        h.endsWith('.lan') ||
        h.endsWith('.internal') ||
        !h.contains('.')) {
      return false;
    }
    if (InternetAddress.tryParse(h) != null) return false;
    return true;
  }

  Uint8List _resolveRasterIconBytes(int preferredSize) {
    final cached = _rasterIconCache[preferredSize];
    if (cached != null) return cached;
    final exeDir = File(Platform.resolvedExecutable).parent.path;
    final relCandidates = switch (preferredSize) {
      >= 512 => const [
          'web_dashboard/icons/Icon-512.png',
          'apps/agent_mcp_app/web/icons/Icon-512.png',
        ],
      >= 192 => const [
          'web_dashboard/icons/Icon-192.png',
          'apps/agent_mcp_app/web/icons/Icon-192.png',
        ],
      >= 128 => const [
          'apps/agent_mcp_app/macos/Runner/Assets.xcassets/AppIcon.appiconset/app_icon_128.png',
        ],
      >= 96 => const [
          'web_dashboard/favicon-96x96.png',
          'apps/agent_mcp_app/web/favicon-96x96.png',
        ],
      >= 64 => const [
          'web_dashboard/favicon.png',
          'apps/agent_mcp_app/web/favicon.png',
        ],
      >= 48 => const [
          'web_dashboard/favicon-48x48.png',
          'apps/agent_mcp_app/web/favicon-48x48.png',
        ],
      >= 32 => const [
          'web_dashboard/favicon-32x32.png',
          'apps/agent_mcp_app/web/favicon-32x32.png',
        ],
      _ => const [
          'web_dashboard/favicon-16x16.png',
          'apps/agent_mcp_app/web/favicon-16x16.png',
        ],
    };
    final rootPath = StoragePaths.instance.rootDir.path;
    final cwd = Directory.current.path;
    final parentCwd = Directory.current.parent.path;
    final grandParentCwd = Directory.current.parent.parent.path;
    for (final base in [exeDir, rootPath, cwd, parentCwd, grandParentCwd]) {
      for (final rel in relCandidates) {
        final f = File('$base/$rel');
        if (f.existsSync()) {
          try {
            final bytes = f.readAsBytesSync();
            _rasterIconCache[preferredSize] = bytes;
            return bytes;
          } catch (_) {}
        }
      }
    }
    final fallback = preferredSize >= 128
        ? appIconPng128Bytes
        : (preferredSize <= 48 ? appIconPng48Bytes : appIconPng64Bytes);
    _rasterIconCache[preferredSize] = fallback;
    return fallback;
  }

  Uint8List? _resolveIcoFileBytes() {
    if (_icoCacheLoaded) return _icoCache;
    _icoCacheLoaded = true;
    final exeDir = File(Platform.resolvedExecutable).parent.path;
    final rootPath = StoragePaths.instance.rootDir.path;
    final cwd = Directory.current.path;
    final parentCwd = Directory.current.parent.path;
    final grandParentCwd = Directory.current.parent.parent.path;
    for (final pth in [
      '$exeDir/app_icon.ico',
      '$exeDir/web_dashboard/favicon.ico',
      '$rootPath/apps/agent_mcp_app/assets/app_icon.ico',
      '$cwd/apps/agent_mcp_app/assets/app_icon.ico',
      '$parentCwd/apps/agent_mcp_app/assets/app_icon.ico',
      '$grandParentCwd/apps/agent_mcp_app/assets/app_icon.ico',
    ]) {
      final f = File(pth);
      if (f.existsSync()) {
        try {
          _icoCache = f.readAsBytesSync();
          return _icoCache;
        } catch (_) {}
      }
    }
    return null;
  }

  Response? _tryServePublicIconOrServerCard(
    Request request, {
    required String path,
    required String effectiveBaseUrl,
  }) {
    if (request.method != 'GET' && request.method != 'HEAD') return null;
    final cleanBase = effectiveBaseUrl.replaceAll(RegExp(r'/+$'), '');
    const cacheHdr = 'public, max-age=3600, stale-while-revalidate=86400';

    if (path == '/robots.txt') {
      return Response.ok(
        'User-agent: *\n'
        'Allow: /\n'
        'Allow: /favicon*\n'
        'Allow: /icon*\n'
        'Allow: /apple-touch-icon*\n'
        'Allow: /.well-known/\n'
        'Disallow: /dashboard/\n'
        'Disallow: /mcp\n'
        'Disallow: /sse\n',
        headers: const {
          'content-type': 'text/plain; charset=utf-8',
          'cache-control': cacheHdr,
        },
      );
    }

    if (path == '/favicon.ico') {
      final ico = _resolveIcoFileBytes();
      if (ico != null) {
        return Response.ok(
          ico,
          headers: const {
            'content-type': 'image/x-icon',
            'cache-control': cacheHdr,
          },
        );
      }
      return Response.ok(
        appIconPng64Bytes,
        headers: const {
          'content-type': 'image/png',
          'cache-control': cacheHdr,
        },
      );
    }

    if (path == '/favicon-16x16.png') {
      return Response.ok(
        _resolveRasterIconBytes(16),
        headers: const {'content-type': 'image/png', 'cache-control': cacheHdr},
      );
    }
    if (path == '/favicon-32x32.png') {
      return Response.ok(
        _resolveRasterIconBytes(32),
        headers: const {'content-type': 'image/png', 'cache-control': cacheHdr},
      );
    }
    if (path == '/favicon-48x48.png' || path == '/icon-48.png') {
      return Response.ok(
        _resolveRasterIconBytes(48),
        headers: const {'content-type': 'image/png', 'cache-control': cacheHdr},
      );
    }
    if (path == '/favicon.png' || path == '/icon.png' || path == '/icon-64.png') {
      return Response.ok(
        _resolveRasterIconBytes(64),
        headers: const {
          'content-type': 'image/png',
          'cache-control': cacheHdr,
        },
      );
    }
    if (path == '/favicon-96x96.png' || path == '/icon-96.png') {
      return Response.ok(
        _resolveRasterIconBytes(96),
        headers: const {'content-type': 'image/png', 'cache-control': cacheHdr},
      );
    }
    if (path == '/icon-128.png') {
      return Response.ok(
        _resolveRasterIconBytes(128),
        headers: const {'content-type': 'image/png', 'cache-control': cacheHdr},
      );
    }

    if (path == '/icon-192.png' ||
        path == '/apple-touch-icon.png' ||
        path == '/apple-touch-icon-precomposed.png') {
      return Response.ok(
        _resolveRasterIconBytes(192),
        headers: const {
          'content-type': 'image/png',
          'cache-control': cacheHdr,
        },
      );
    }

    if (path == '/icon-512.png') {
      return Response.ok(
        _resolveRasterIconBytes(512),
        headers: const {
          'content-type': 'image/png',
          'cache-control': cacheHdr,
        },
      );
    }

    if (path == '/icon.svg' || path == '/favicon.svg') {
      return Response.ok(
        appIconSvg,
        headers: const {
          'content-type': 'image/svg+xml; charset=utf-8',
          'cache-control': cacheHdr,
        },
      );
    }

    if (path == '/.well-known/mcp.json' ||
        path == '/.well-known/mcp/server-card.json' ||
        path == '/mcp/server-card') {
      final info = buildServerInfoMetadata(effectiveBaseUrl: cleanBase);
      return Response.ok(
        jsonEncode({
          ...info,
          'supportedVersions': kSupportedMcpProtocolVersions,
          'endpoints': {
            'streamableHttp': '$cleanBase/mcp',
            'sse': '$cleanBase/sse',
          },
          'capabilities': _serverCapabilities,
        }),
        headers: const {
          'content-type': 'application/json; charset=utf-8',
          'cache-control': 'public, max-age=300',
        },
      );
    }

    if (path == '/') {
      final safeTitle = const HtmlEscape().convert(config.serverName);
      final html = '''<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>$safeTitle · Agent MCP v$agentMcpVersion</title>
<link rel="shortcut icon" href="/favicon.ico">
<link rel="icon" type="image/png" sizes="48x48" href="/favicon-48x48.png">
<link rel="icon" type="image/png" sizes="96x96" href="/favicon-96x96.png">
<link rel="icon" type="image/png" sizes="192x192" href="/icon-192.png">
<link rel="icon" type="image/png" sizes="64x64" href="/favicon.png">
<link rel="icon" type="image/png" sizes="32x32" href="/favicon-32x32.png">
<link rel="icon" type="image/png" sizes="16x16" href="/favicon-16x16.png">
<link rel="icon" type="image/svg+xml" href="/icon.svg">
<link rel="apple-touch-icon" sizes="192x192" href="/apple-touch-icon.png">
<link rel="mcp-server-card" type="application/json" href="/.well-known/mcp.json">
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;background:#0A0A0C;color:#FAFAFA;padding:20px}.card{max-width:420px;width:100%;background:#121216;border:1px solid #24242C;border-radius:26px;padding:28px 26px;text-align:center;box-shadow:0 20px 46px -12px rgba(0,0,0,.72)}img{width:56px;height:56px;border-radius:14px}h1{font-size:19px;margin:14px 0 6px}p{margin:0;color:#8E8E98;font-size:13.5px;line-height:1.6}code{background:#1B1B22;padding:2px 7px;border-radius:6px;font-size:12.5px;color:#C7D2FE}</style>
</head><body><div class="card"><img src="$appIconPngDataUri" alt="$safeTitle"><h1>$safeTitle</h1><p>Agent MCP Gateway v$agentMcpVersion · Streamable HTTP endpoint <code>/mcp</code></p></div></body></html>''';
      return Response.ok(
        html,
        headers: const {'content-type': 'text/html; charset=utf-8'},
      );
    }

    return null;
  }

  Future<Response> _handleStreamableHttp(
    Request request, {
    String? effectiveBaseUrl,
    List<StreamController<List<int>>>? activeStreams,
    String clientRecordId = '',
  }) async {
    final reqProtoHdr = request.headers['mcp-protocol-version']?.trim();
    final effProto = negotiateMcpProtocolVersion(reqProtoHdr);

    if (request.method == 'DELETE') {
      if (clientRecordId.isNotEmpty) {
        ConnectedClientTracker.instance.disconnectClient(clientRecordId);
      }
      return Response(202);
    }

    if (request.method == 'GET') {
      final sid = _resolveStreamableSessionId(request);
      if (activeStreams != null) {
        while (activeStreams.length >= _maxStreamableSseSessions) {
          final oldest = activeStreams.removeAt(0);
          if (!oldest.isClosed) {
            unawaited(oldest.close());
          }
        }
      }
      final streamKey = 'streamable:${randomHex(8)}';
      final ctrl = StreamController<List<int>>();
      activeStreams?.add(ctrl);
      Timer? keepAlive;
      void cleanup() {
        keepAlive?.cancel();
        activeStreams?.remove(ctrl);
        if (clientRecordId.isNotEmpty) {
          ConnectedClientTracker.instance
              .unregisterStream(clientRecordId, streamKey);
        }
        if (!ctrl.isClosed) unawaited(ctrl.close());
      }

      ctrl.onCancel = cleanup;
      if (clientRecordId.isNotEmpty) {
        ConnectedClientTracker.instance
            .registerStream(clientRecordId, streamKey, cleanup);
      }
      keepAlive = Timer.periodic(const Duration(seconds: 20), (_) {
        if (ctrl.isClosed) {
          cleanup();
          return;
        }
        try {
          ctrl.add(utf8.encode(': ping\n\n'));
        } catch (_) {
          cleanup();
        }
      });
      ctrl.add(utf8.encode(': streamable-http-ready\n\n'));
      return Response.ok(
        ctrl.stream,
        headers: {
          'content-type': 'text/event-stream; charset=utf-8',
          'cache-control': 'no-cache',
          'connection': 'keep-alive',
          'x-accel-buffering': 'no',
          'mcp-session-id': sid,
          'mcp-protocol-version': effProto,
        },
        context: const {'shelf.io.buffer_output': false},
      );
    }

    if (request.method != 'POST') {
      return Response(405, body: 'Method Not Allowed');
    }

    final sid = _resolveStreamableSessionId(request);
    final String rawBody;
    try {
      rawBody = await readRequestStringWithLimit(
        request,
        maxBytes: _maxJsonRpcBodyBytes,
      );
    } on RequestBodyTooLargeException {
      return Response(
        413,
        body: jsonEncode({
          'jsonrpc': '2.0',
          'id': null,
          'error': {
            'code': -32000,
            'message': 'Request body exceeds 16 MB limit',
          },
        }),
        headers: const {'content-type': 'application/json; charset=utf-8'},
      );
    }
    dynamic decoded;
    try {
      decoded = rawBody.length > 16384
          ? await Isolate.run(() => jsonDecode(rawBody))
          : jsonDecode(rawBody);
    } catch (_) {
      return Response(
        400,
        body: jsonEncode({
          'jsonrpc': '2.0',
          'id': null,
          'error': {'code': -32700, 'message': 'Parse error'},
        }),
        headers: const {'content-type': 'application/json; charset=utf-8'},
      );
    }

    if (decoded is List) {
      final out = <Map<String, dynamic>>[];
      for (final item in decoded) {
        if (item is Map) {
          final r = await handleJsonRpcMessage(
            Map<String, dynamic>.from(item),
            effectiveBaseUrl: effectiveBaseUrl,
            httpProtocolVersion: reqProtoHdr,
          );
          if (r != null) out.add(r);
        }
      }
      if (out.isEmpty) {
        return Response(202, headers: {'mcp-session-id': sid});
      }
      return Response.ok(
        jsonEncode(out),
        headers: {
          'content-type': 'application/json; charset=utf-8',
          'mcp-session-id': sid,
          'mcp-protocol-version': effProto,
        },
      );
    }

    if (decoded is Map) {
      final reqMap = Map<String, dynamic>.from(decoded);
      final acceptHdr = (request.headers['accept'] ?? '').toLowerCase();
      final method = reqMap['method']?.toString() ?? '';
      final hasId = reqMap.containsKey('id') && reqMap['id'] != null;
      final wantsSseForLongCall = hasId &&
          method == 'tools/call' &&
          acceptHdr.contains('text/event-stream');

      if (wantsSseForLongCall) {
        final cancelToken = McpCancelToken();
        final rawParams = reqMap['params'];
        final meta = (rawParams is Map && rawParams['_meta'] is Map)
            ? rawParams['_meta'] as Map
            : null;
        final progressToken = meta?['progressToken'];

        final respCompleter = Completer<Map<String, dynamic>?>();
        unawaited(
          runWithCancelToken(
            cancelToken,
            () => handleJsonRpcMessage(
              reqMap,
              effectiveBaseUrl: effectiveBaseUrl,
              httpProtocolVersion: reqProtoHdr,
            ),
          ).then(
            (v) {
              if (!respCompleter.isCompleted) respCompleter.complete(v);
            },
            onError: (Object e, StackTrace st) {
              if (!respCompleter.isCompleted) {
                respCompleter.completeError(e, st);
              }
            },
          ),
        );

        final fastResult = await Future.any<Object?>([
          respCompleter.future,
          Future<Object?>.delayed(streamableSseUpgradeGrace, () => #sseUpgrade),
        ]);

        if (!identical(fastResult, #sseUpgrade)) {
          final resp = fastResult as Map<String, dynamic>?;
          if (resp == null) {
            return Response(202, headers: {'mcp-session-id': sid});
          }
          return Response.ok(
            jsonEncode(resp),
            headers: {
              'content-type': 'application/json; charset=utf-8',
              'mcp-session-id': sid,
              'mcp-protocol-version': effProto,
            },
          );
        }

        // Long-running tool call: upgrade seamlessly to SSE stream with keepalive
        // + optional MCP notifications/progress so Cloudflare / web AI proxies stay alive.
        final ctrl = StreamController<List<int>>();
        var tick = 0;
        Timer? keepAlive;
        void finishStream() {
          keepAlive?.cancel();
          keepAlive = null;
          if (!ctrl.isClosed) unawaited(ctrl.close());
        }

        ctrl.onCancel = () {
          keepAlive?.cancel();
          keepAlive = null;
          if (!respCompleter.isCompleted) {
            cancelToken.cancel('HTTP stream closed by client');
          }
        };

        void emitKeepalive() {
          if (ctrl.isClosed) return;
          tick++;
          try {
            if (progressToken != null) {
              final prog = jsonEncode({
                'jsonrpc': '2.0',
                'method': 'notifications/progress',
                'params': {
                  'progressToken': progressToken,
                  'progress': tick,
                  'message': 'Running tool...',
                },
              });
              ctrl.add(utf8.encode('event: message\ndata: $prog\n\n'));
            } else {
              ctrl.add(utf8.encode(': keepalive\n\n'));
            }
          } catch (_) {
            finishStream();
          }
        }

        emitKeepalive();
        keepAlive = Timer.periodic(
          streamableSseKeepaliveInterval,
          (_) => emitKeepalive(),
        );

        unawaited(
          respCompleter.future.then((resp) {
            if (!ctrl.isClosed && resp != null) {
              try {
                ctrl.add(
                  utf8.encode('event: message\ndata: ${jsonEncode(resp)}\n\n'),
                );
              } catch (_) {}
            }
            finishStream();
          }, onError: (Object err) {
            if (!ctrl.isClosed) {
              final errResp = {
                'jsonrpc': '2.0',
                'id': reqMap['id'],
                'error': {'code': -32603, 'message': '$err'},
              };
              try {
                ctrl.add(
                  utf8.encode(
                    'event: message\ndata: ${jsonEncode(errResp)}\n\n',
                  ),
                );
              } catch (_) {}
            }
            finishStream();
          }),
        );

        return Response.ok(
          ctrl.stream,
          headers: {
            'content-type': 'text/event-stream; charset=utf-8',
            'cache-control': 'no-cache',
            'connection': 'keep-alive',
            'x-accel-buffering': 'no',
            'mcp-session-id': sid,
            'mcp-protocol-version': effProto,
          },
          context: const {'shelf.io.buffer_output': false},
        );
      }

      final resp = await handleJsonRpcMessage(
        reqMap,
        effectiveBaseUrl: effectiveBaseUrl,
        httpProtocolVersion: reqProtoHdr,
      );
      if (resp == null) {
        return Response(202, headers: {'mcp-session-id': sid});
      }
      final negotiatedFromInit = (resp['result'] is Map &&
              (resp['result'] as Map)['protocolVersion'] is String)
          ? (resp['result'] as Map)['protocolVersion'] as String
          : effProto;
      final isMethodNotFound2026 = reqProtoHdr == '2026-07-28' &&
          resp['error'] is Map &&
          (resp['error'] as Map)['code'] == -32601;
      return Response(
        isMethodNotFound2026 ? 404 : 200,
        body: jsonEncode(resp),
        headers: {
          'content-type': 'application/json; charset=utf-8',
          'mcp-session-id': sid,
          'mcp-protocol-version': negotiatedFromInit,
        },
      );
    }

    return Response(400, body: 'Invalid JSON-RPC payload');
  }

  static const int _maxSseSessions = 32;

  Response _handleSseConnect(
    Request request,
    Map<String, _SseSession> sessions, {
    String clientRecordId = '',
  }) {
    while (sessions.length >= _maxSseSessions) {
      final oldestKey = sessions.keys.first;
      final oldest = sessions.remove(oldestKey);
      if (oldest != null && !oldest.controller.isClosed) {
        unawaited(oldest.controller.close());
      }
    }
    final sid = randomHex(12);
    final ctrl = StreamController<List<int>>();
    final session = _SseSession(sid, ctrl, clientRecordId: clientRecordId);
    sessions[sid] = session;

    final streamKey = 'sse:$sid';
    Timer? keepAlive;
    void cleanup() {
      keepAlive?.cancel();
      sessions.remove(sid);
      if (clientRecordId.isNotEmpty) {
        ConnectedClientTracker.instance
            .unregisterStream(clientRecordId, streamKey);
      }
      if (!ctrl.isClosed) unawaited(ctrl.close());
    }

    ctrl.onCancel = cleanup;
    if (clientRecordId.isNotEmpty) {
      ConnectedClientTracker.instance
          .registerStream(clientRecordId, streamKey, cleanup);
    }
    keepAlive = Timer.periodic(const Duration(seconds: 18), (_) {
      if (ctrl.isClosed) {
        cleanup();
        return;
      }
      try {
        ctrl.add(utf8.encode(': ping\n\n'));
      } catch (_) {
        cleanup();
      }
    });

    session.sendEvent('endpoint', '/messages?session_id=$sid');

    return Response.ok(
      ctrl.stream,
      headers: const {
        'content-type': 'text/event-stream; charset=utf-8',
        'cache-control': 'no-cache',
        'connection': 'keep-alive',
        'x-accel-buffering': 'no',
      },
      context: const {'shelf.io.buffer_output': false},
    );
  }

  Future<Response> _handleSseMessage(
    Request request,
    Map<String, _SseSession> sessions,
  ) async {
    final sid = request.url.queryParameters['session_id'] ??
        request.url.queryParameters['sessionId'] ??
        '';
    final session = sessions[sid];
    if (session == null) {
      return Response(
        404,
        body: jsonEncode({'error': 'Unknown or expired SSE session_id'}),
        headers: const {'content-type': 'application/json; charset=utf-8'},
      );
    }

    final String rawBody;
    try {
      rawBody = await readRequestStringWithLimit(
        request,
        maxBytes: _maxJsonRpcBodyBytes,
      );
    } on RequestBodyTooLargeException {
      return Response(413, body: 'Request body exceeds 16 MB limit');
    }
    dynamic decoded;
    try {
      decoded = rawBody.length > 16384
          ? await Isolate.run(() => jsonDecode(rawBody))
          : jsonDecode(rawBody);
    } catch (_) {
      return Response(400, body: 'Invalid JSON');
    }

    if (decoded is List) {
      for (final item in decoded) {
        if (item is Map) {
          final r = await handleJsonRpcMessage(Map<String, dynamic>.from(item));
          if (r != null) session.sendEvent('message', jsonEncode(r));
        }
      }
    } else if (decoded is Map) {
      final r = await handleJsonRpcMessage(Map<String, dynamic>.from(decoded));
      if (r != null) session.sendEvent('message', jsonEncode(r));
    }

    return Response(202, body: 'Accepted');
  }

  Future<HttpServer> serveHttp({
    bool Function()? isServiceRunning,
    Future<void> Function()? onStartService,
    Future<void> Function()? onStopService,
    Future<void> Function()? onRestartService,
    String? localLaunchTicket,
  }) async {
    final handler = buildHttpHandler(
      isServiceRunning: isServiceRunning,
      onStartService: onStartService,
      onStopService: onStopService,
      onRestartService: onRestartService,
      localLaunchTicket: localLaunchTicket,
    );
    final server = await shelf_io.serve(
      handler,
      config.host,
      config.port,
      shared: false,
    );
    server.autoCompress = false; // Crucial: never GZip-buffer SSE streams!
    server.idleTimeout = const Duration(seconds: 65);
    McpLogger.instance.info(
      'Agent MCP ready on http://${config.host}:${config.port} -> /mcp (Streamable HTTP), /sse (SSE), /dashboard (Web UI)',
    );
    return server;
  }

  Future<List<HttpServer>> serveHttpMulti({
    bool Function()? isServiceRunning,
    Future<void> Function()? onStartService,
    Future<void> Function()? onStopService,
    Future<void> Function()? onRestartService,
    String? localLaunchTicket,
  }) async {
    final handler = buildHttpHandler(
      isServiceRunning: isServiceRunning,
      onStartService: onStartService,
      onStopService: onStopService,
      onRestartService: onRestartService,
      localLaunchTicket: localLaunchTicket,
    );
    final targets = config.hosts.isEmpty ? <String>[config.host] : config.hosts;
    final servers = <HttpServer>[];
    Object? lastErr;

    for (final bindHost in targets) {
      try {
        final srv = await shelf_io.serve(
          handler,
          bindHost,
          config.port,
          shared: false,
        );
        srv.autoCompress = false; // Crucial: never GZip-buffer SSE streams!
        srv.idleTimeout = const Duration(seconds: 65);
        servers.add(srv);
      } catch (e) {
        lastErr = e;
        McpLogger.instance.warning(
          'Failed to bind $bindHost:${config.port}: $e',
        );
        StructuredEventBus.instance.emit({
          'kind': 'err',
          'badge': '监听',
          'level': 'WARNING',
          'summary': '网卡地址 $bindHost:${config.port} 监听失败: $e',
        });
      }
    }

    if (servers.isEmpty && lastErr != null) {
      throw lastErr;
    }

    final boundDesc = servers
        .map((s) => 'http://${s.address.host}:${s.port}')
        .join(', ');
    McpLogger.instance.info(
      'Agent MCP ready on $boundDesc -> /mcp (Streamable HTTP), /sse (SSE), /dashboard (Web UI)',
    );
    return servers;
  }
}

class _LiveRoutingState {
  final List<Map<String, dynamic>> enabledProfiles;
  final Map<String, Map<String, dynamic>> profileIdMap;
  final Map<String, Map<String, dynamic>> clientIdMap;
  final Map<String, Map<String, dynamic>> apiKeyMap;
  final Map<String, Map<String, dynamic>> hostProfileMap;
  final Map<String, String> hostBaseMap;
  final String globalAuthMode;
  final bool globalReadOnly;
  final bool globalAllowSecrets;
  final bool globalRelaxedCmd;
  final String globalRelaxedAnnotationsMode;
  final bool globalAllowAllRoots;
  final bool globalAllowCommands;
  final bool globalAllowProcesses;
  final bool globalAllowExposures;
  final bool globalAllowClipboardScreen;
  final bool globalCommandGuardEnabled;
  final List<String> globalCommandDenyPatterns;
  final List<String> globalCommandAllowPatterns;
  final bool globalRedactSensitiveOutputs;
  final List<String> globalDisabledBuiltinTools;
  final List<String> globalRoots;
  final Set<String> allowedOrigins;

  const _LiveRoutingState({
    required this.enabledProfiles,
    required this.profileIdMap,
    required this.clientIdMap,
    required this.apiKeyMap,
    required this.hostProfileMap,
    required this.hostBaseMap,
    required this.globalAuthMode,
    required this.globalReadOnly,
    required this.globalAllowSecrets,
    required this.globalRelaxedCmd,
    required this.globalRelaxedAnnotationsMode,
    required this.globalAllowAllRoots,
    required this.globalAllowCommands,
    required this.globalAllowProcesses,
    required this.globalAllowExposures,
    required this.globalAllowClipboardScreen,
    required this.globalCommandGuardEnabled,
    required this.globalCommandDenyPatterns,
    required this.globalCommandAllowPatterns,
    required this.globalRedactSensitiveOutputs,
    required this.globalDisabledBuiltinTools,
    required this.globalRoots,
    required this.allowedOrigins,
  });

  factory _LiveRoutingState.build({
    required ServerConfig config,
    required Map<String, dynamic> saved,
    required List<Map<String, dynamic>> profiles,
    required Map<String, dynamic> tunnelDiskState,
  }) {
    final activeTunnelIds =
        tunnelDiskState.keys.map((e) => e.toString()).toSet();
    final enabled = profiles.where((p) => p['enabled'] != false).toList();
    final pidMap = <String, Map<String, dynamic>>{};
    final cidMap = <String, Map<String, dynamic>>{};
    final keyMap = <String, Map<String, dynamic>>{};
    final hpMap = <String, Map<String, dynamic>>{};
    final hbMap = <String, String>{};

    final globalAuth =
        (saved['auth_mode'] ?? config.authMode).toString().toLowerCase();
    final globalKey = (saved['api_key'] ?? config.apiKey ?? '').toString().trim();
    final gRo = saved.containsKey('read_only')
        ? saved['read_only'] == true
        : config.readOnly;
    final gSec = saved.containsKey('allow_secrets')
        ? saved['allow_secrets'] == true
        : config.allowSecrets;
    final gRelaxed = saved.containsKey('relaxed_command_annotations')
        ? saved['relaxed_command_annotations'] == true
        : config.relaxedCommandAnnotations;
    final gRelaxedMode = saved.containsKey('relaxed_annotations_mode')
        ? normalizeRelaxedAnnotationsMode(
            saved['relaxed_annotations_mode'],
            relaxedFlag: gRelaxed,
          )
        : (saved.containsKey('relaxed_command_annotations')
            ? (gRelaxed ? 'all' : 'strict')
            : config.relaxedAnnotationsMode);
    final gAllowCmd = saved.containsKey('allow_commands')
        ? saved['allow_commands'] != false
        : config.allowCommands;
    final gAllowProc = saved.containsKey('allow_processes')
        ? saved['allow_processes'] != false
        : config.allowProcesses;
    final gAllowExp = saved.containsKey('allow_exposures')
        ? saved['allow_exposures'] != false
        : config.allowExposures;
    final gAllowClip = saved.containsKey('allow_clipboard_screen')
        ? saved['allow_clipboard_screen'] != false
        : config.allowClipboardScreen;
    final gCmdGuard = saved.containsKey('command_guard_enabled')
        ? saved['command_guard_enabled'] != false
        : config.commandGuardEnabled;
    final gCmdDeny = saved.containsKey('command_deny_patterns')
        ? parseConfigStringList(saved['command_deny_patterns'])
        : List<String>.from(config.commandDenyPatterns);
    final gCmdAllow = saved.containsKey('command_allow_patterns')
        ? parseConfigStringList(saved['command_allow_patterns'])
        : List<String>.from(config.commandAllowPatterns);
    final gRedactOut = saved.containsKey('redact_sensitive_outputs')
        ? saved['redact_sensitive_outputs'] != false
        : config.redactSensitiveOutputs;
    final gDisabledTools = saved.containsKey('disabled_builtin_tools')
        ? parseConfigStringList(saved['disabled_builtin_tools'])
        : List<String>.from(config.disabledBuiltinTools);
    final gRoots = saved['roots'] is List
        ? (saved['roots'] as List)
            .map((e) => e.toString().trim())
            .where((s) => s.isNotEmpty)
            .map((s) => containsPathWildcard(s) ? s : expandAndResolvePath(s))
            .toList()
        : List<String>.from(config.roots);
    final gAllowAllRoots = saved.containsKey('allow_all_roots')
        ? saved['allow_all_roots'] != false
        : (saved['roots'] is List && gRoots.isNotEmpty
            ? false
            : config.allowAllRoots);

    void registerBase(String rawUrl, [Map<String, dynamic>? prof]) {
      final clean = rawUrl.trim().replaceAll(RegExp(r'/+$'), '');
      if (clean.isEmpty) return;
      try {
        final uri = Uri.parse(clean);
        if (uri.host.isNotEmpty) {
          final hostLower = uri.host.toLowerCase();
          final authorityLower = uri.authority.toLowerCase();
          hbMap[authorityLower] = clean;
          hbMap.putIfAbsent(hostLower, () => clean);
          if (prof != null) {
            hpMap[authorityLower] = prof;
            hpMap.putIfAbsent(hostLower, () => prof);
          }
        }
      } catch (_) {}
    }

    for (final p in enabled) {
      final pid = (p['id'] ?? '').toString();
      if (pid.isNotEmpty) pidMap[pid] = p;
      final cid = (p['oauth_client_id'] ?? '').toString().trim();
      if (cid.isNotEmpty) cidMap[cid] = p;
      if (p['auth_mode'] == 'bearer') {
        final k = (p['api_key'] ?? '').toString().trim();
        if (k.isNotEmpty) keyMap[k] = p;
      }
      final tmode = (p['tunnel_mode'] ?? 'none').toString().toLowerCase();
      if ((tmode == 'quick' || tmode == 'token' || tmode == 'playit') &&
          !activeTunnelIds.contains(pid)) {
        continue;
      }
      final livePort = int.tryParse('${saved['port'] ?? config.port}') ?? config.port;
      registerBase((p['base_url'] ?? '').toString(), p);
      final rawBases = p['base_urls'];
      if (rawBases is List) {
        for (final u in rawBases) {
          registerBase(u.toString(), p);
        }
      }
      final rawDirectIps = p['direct_ips'];
      if (rawDirectIps is List) {
        for (final ip in rawDirectIps) {
          final s = ip.toString().trim();
          if (s.isNotEmpty) registerBase('http://$s:$livePort', p);
        }
      }
      final rawManual = p['manual_urls'];
      if (rawManual is List) {
        for (final u in rawManual) {
          registerBase(u.toString(), p);
        }
      }
      final tInfo = tunnelDiskState[pid];
      if (tInfo is Map) {
        final liveUrl = (tInfo['live_url'] ?? '').toString().trim();
        if (liveUrl.isNotEmpty) registerBase(liveUrl, p);
      }
    }

    if (globalAuth == 'bearer' &&
        globalKey.isNotEmpty &&
        !keyMap.containsKey(globalKey)) {
      keyMap[globalKey] = {
        'id': 'global-bearer',
        'name': '主入口 (Bearer)',
        'auth_mode': 'bearer',
        'inherit_permissions': true,
      };
    }

    final gAllowedOrigins = ((saved['allowed_origins'] as List?) ?? const [])
        .map((e) => e.toString().trim().toLowerCase())
        .where((s) => s.isNotEmpty)
        .toSet();

    return _LiveRoutingState(
      enabledProfiles: enabled,
      profileIdMap: pidMap,
      clientIdMap: cidMap,
      apiKeyMap: keyMap,
      hostProfileMap: hpMap,
      hostBaseMap: hbMap,
      globalAuthMode: globalAuth,
      globalReadOnly: gRo,
      globalAllowSecrets: gSec,
      globalRelaxedCmd: gRelaxed,
      globalRelaxedAnnotationsMode: gRelaxedMode,
      globalAllowAllRoots: gAllowAllRoots,
      globalAllowCommands: gAllowCmd,
      globalAllowProcesses: gAllowProc,
      globalAllowExposures: gAllowExp,
      globalAllowClipboardScreen: gAllowClip,
      globalCommandGuardEnabled: gCmdGuard,
      globalCommandDenyPatterns: gCmdDeny,
      globalCommandAllowPatterns: gCmdAllow,
      globalRedactSensitiveOutputs: gRedactOut,
      globalDisabledBuiltinTools: gDisabledTools,
      globalRoots: gRoots,
      allowedOrigins: gAllowedOrigins,
    );
  }

  AccessPolicy policyFromProfile(Map<String, dynamic> prof, String hostStr) {
    if (prof['inherit_permissions'] != false) {
      return AccessPolicy(
        profileId: (prof['id'] ?? 'default').toString(),
        profileName: (prof['name'] ?? '主入口').toString(),
        host: hostStr,
        readOnly: globalReadOnly,
        allowSecrets: globalAllowSecrets,
        relaxedCommandAnnotations: globalRelaxedCmd,
        relaxedAnnotationsMode: globalRelaxedAnnotationsMode,
        allowAllRoots: globalAllowAllRoots,
        allowCommands: globalAllowCommands,
        allowProcesses: globalAllowProcesses,
        allowExposures: globalAllowExposures,
        allowClipboardScreen: globalAllowClipboardScreen,
        commandGuardEnabled: globalCommandGuardEnabled,
        commandDenyPatterns: globalCommandDenyPatterns,
        commandAllowPatterns: globalCommandAllowPatterns,
        redactSensitiveOutputs: globalRedactSensitiveOutputs,
        disabledBuiltinTools: globalDisabledBuiltinTools,
        roots: globalRoots,
      );
    }
    final customRoots = ((prof['roots'] as List?) ?? const [])
        .map((e) => e.toString().trim())
        .where((s) => s.isNotEmpty)
        .map((s) => containsPathWildcard(s) ? s : expandAndResolvePath(s))
        .toList();
    final pAllowAllRoots = prof.containsKey('allow_all_roots')
        ? prof['allow_all_roots'] != false
        : customRoots.isEmpty;
    final pRelaxed = prof['relaxed_command_annotations'] == true;
    return AccessPolicy(
      profileId: (prof['id'] ?? 'default').toString(),
      profileName: (prof['name'] ?? '主入口').toString(),
      host: hostStr,
      readOnly: prof['read_only'] == true,
      allowSecrets: prof['allow_secrets'] == true,
      relaxedCommandAnnotations: pRelaxed,
      relaxedAnnotationsMode: normalizeRelaxedAnnotationsMode(
        prof['relaxed_annotations_mode'],
        relaxedFlag: pRelaxed,
      ),
      allowAllRoots: pAllowAllRoots,
      allowCommands: prof['allow_commands'] != false,
      allowProcesses: prof['allow_processes'] != false,
      allowExposures: prof['allow_exposures'] != false,
      allowClipboardScreen: prof['allow_clipboard_screen'] != false,
      commandGuardEnabled: prof['command_guard_enabled'] != false,
      commandDenyPatterns: parseConfigStringList(prof['command_deny_patterns']),
      commandAllowPatterns:
          parseConfigStringList(prof['command_allow_patterns']),
      redactSensitiveOutputs: prof['redact_sensitive_outputs'] != false,
      disabledBuiltinTools:
          parseConfigStringList(prof['disabled_builtin_tools']),
      roots: customRoots,
    );
  }

  AccessPolicy defaultPolicy(String hostStr) {
    final defaultName = enabledProfiles.isNotEmpty
        ? (enabledProfiles.first['name'] ?? '默认入口').toString()
        : '默认入口';
    return AccessPolicy(
      profileId: 'default',
      profileName: defaultName,
      host: hostStr,
      readOnly: globalReadOnly,
      allowSecrets: globalAllowSecrets,
      relaxedCommandAnnotations: globalRelaxedCmd,
      relaxedAnnotationsMode: globalRelaxedAnnotationsMode,
      allowAllRoots: globalAllowAllRoots,
      allowCommands: globalAllowCommands,
      allowProcesses: globalAllowProcesses,
      allowExposures: globalAllowExposures,
      allowClipboardScreen: globalAllowClipboardScreen,
      commandGuardEnabled: globalCommandGuardEnabled,
      commandDenyPatterns: globalCommandDenyPatterns,
      commandAllowPatterns: globalCommandAllowPatterns,
      redactSensitiveOutputs: globalRedactSensitiveOutputs,
      disabledBuiltinTools: globalDisabledBuiltinTools,
      roots: globalRoots,
    );
  }
}

bool _isTrustedLocalOrConfiguredHost(
  String rawHost,
  String hostNoPort,
  _LiveRoutingState st,
) {
  if (hostNoPort.isEmpty ||
      hostNoPort == 'localhost' ||
      hostNoPort == '127.0.0.1' ||
      hostNoPort == '::1' ||
      hostNoPort == '[::1]') {
    return true;
  }
  if (InternetAddress.tryParse(hostNoPort) != null) {
    return true;
  }
  if (hostNoPort.endsWith('.ts.net') ||
      hostNoPort.endsWith('.trycloudflare.com') ||
      hostNoPort == Platform.localHostname.toLowerCase()) {
    return true;
  }
  if (st.hostBaseMap.containsKey(rawHost) ||
      st.hostBaseMap.containsKey(hostNoPort) ||
      st.hostProfileMap.containsKey(rawHost) ||
      st.hostProfileMap.containsKey(hostNoPort)) {
    return true;
  }
  return false;
}

bool _isLoopbackHostName(String h) =>
    h == 'localhost' || h == '127.0.0.1' || h == '::1' || h == '[::1]';

String? _checkMcpDnsRebindingAndOrigin({
  required Request request,
  required String rawHost,
  required String hostNoPort,
  required _LiveRoutingState routingState,
  required Set<String> allowedOrigins,
}) {
  if (!_isTrustedLocalOrConfiguredHost(rawHost, hostNoPort, routingState)) {
    return "Blocked untrusted Host '$rawHost' (MCP DNS rebinding protection).";
  }

  final rawOrigin = (request.headers['origin'] ?? '').trim();
  if (rawOrigin.isEmpty) {
    return null;
  }

  final originLower = rawOrigin.toLowerCase().replaceAll(RegExp(r'/+$'), '');
  if (allowedOrigins.contains('*') || allowedOrigins.contains(originLower)) {
    return null;
  }

  final originUri = Uri.tryParse(rawOrigin);
  if (originUri == null || originUri.host.isEmpty) {
    return "Blocked malformed Origin header '$rawOrigin'.";
  }

  final originHost = originUri.host.toLowerCase();
  final sameHost = originHost == hostNoPort ||
      (_isLoopbackHostName(originHost) && _isLoopbackHostName(hostNoPort));
  if (!sameHost) {
    return "Cross-origin browser request from '$rawOrigin' to unauthenticated MCP endpoint blocked (Origin guard).";
  }
  return null;
}

Response _withCors(Response r) {
  return r.change(
    headers: const {
      'access-control-allow-origin': '*',
      'cross-origin-resource-policy': 'cross-origin',
      'access-control-expose-headers':
          'Mcp-Session-Id, MCP-Protocol-Version, Mcp-Method, Mcp-Name, X-Saved-Filename, X-Sha256, Content-Range',
    },
  );
}

/// In-process lifecycle controller used by both Flutter Desktop and CLI.
class McpServiceController {
  final File configFile;
  final String localLaunchTicket = randomTokenUrlSafe(24);
  McpServerEngine? _engine;
  final List<HttpServer> _httpServers = [];
  final StreamController<bool> _runningStateCtrl =
      StreamController<bool>.broadcast();

  McpServiceController([File? configFile])
      : configFile = configFile ?? StoragePaths.instance.defaultConfigFile;

  bool get isRunning => _httpServers.isNotEmpty;
  Stream<bool> get runningStream => _runningStateCtrl.stream;
  McpServerEngine? get engine => _engine;

  ServerConfig loadCurrentServerConfig() {
    final saved = loadSavedConfig(configFile);
    return ServerConfig.fromSavedMap(saved, configFile: configFile);
  }

  Future<void> start() async {
    if (_httpServers.isNotEmpty) return;
    final cfg = loadCurrentServerConfig();
    if (cfg.transport == 'stdio') {
      cfg.transport = 'dual';
    }
    McpLogger.instance.configure(
      name: cfg.serverName,
      levelName: cfg.logLevel,
      logFilePath: cfg.logFile,
      noColor: cfg.noColor,
    );
    final eng = McpServerEngine(cfg);
    final srvs = await eng.serveHttpMulti(
      isServiceRunning: () => isRunning,
      onStartService: start,
      onStopService: stop,
      onRestartService: restart,
      localLaunchTicket: localLaunchTicket,
    );
    _engine = eng;
    _httpServers
      ..clear()
      ..addAll(srvs);
    _runningStateCtrl.add(true);
    final urlsDesc = srvs
        .map((s) => 'http://${s.address.host}:${s.port}')
        .join(', ');
    StructuredEventBus.instance.emit({
      'kind': 'info',
      'badge': '系统',
      'level': 'INFO',
      'summary': 'MCP 服务已启动: $urlsDesc (${eng.tools.length} 个工具)',
    });
    await TunnelManager.instance.startAutoTunnels(cfg.profiles, cfg.port);
  }

  Future<void> stop() async {
    await TunnelManager.instance.stopAll();
    final eng = _engine;
    final srvs = List<HttpServer>.from(_httpServers);
    _engine = null;
    _httpServers.clear();
    if (eng != null) {
      await eng.processManager.stopAll();
    }
    await SubMcpManager.instance.closeAllSessions();
    if (srvs.isNotEmpty) {
      for (final srv in srvs) {
        await srv.close(force: true);
      }
      _runningStateCtrl.add(false);
      StructuredEventBus.instance.emit({
        'kind': 'info',
        'badge': '系统',
        'level': 'INFO',
        'summary': 'MCP 服务已停止',
      });
    }
  }

  Future<void> restart() async {
    await stop();
    await Future<void>.delayed(const Duration(milliseconds: 120));
    await start();
  }

  Future<void> dispose() async {
    await stop();
    if (!_runningStateCtrl.isClosed) {
      await _runningStateCtrl.close();
    }
  }
}
