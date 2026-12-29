import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../services/console_backend.dart';
import '../theme/prism_theme.dart';

class ConnectedClientsPage extends StatefulWidget {
  final ConsoleBackend backend;
  final ValueChanged<String> onToast;
  final VoidCallback? onChanged;
  final double topPadding;
  final double extraBottomPadding;

  /// When true, renders in compact dialog-friendly mode (no outer editorial
  /// page margin, uses inline header close hook if provided).
  final bool embeddedInDialog;

  const ConnectedClientsPage({
    super.key,
    required this.backend,
    required this.onToast,
    this.onChanged,
    this.topPadding = 0.0,
    this.extraBottomPadding = 0.0,
    this.embeddedInDialog = false,
  });

  @override
  State<ConnectedClientsPage> createState() => _ConnectedClientsPageState();
}

class _ConnectedClientsPageState extends State<ConnectedClientsPage> {
  final TextEditingController _searchCtrl = TextEditingController();
  bool _loading = true;
  bool _busy = false;
  String _filter = 'all'; // all | online | blocked
  String? _selectedId;
  bool _showIdleGroup = true;
  Map<String, dynamic> _snapshot = const {};
  final ValueNotifier<int> _snapshotRev = ValueNotifier<int>(0);
  Timer? _pollTimer;

  @override
  void initState() {
    super.initState();
    unawaited(_refresh());
    _pollTimer = Timer.periodic(const Duration(seconds: 5), (_) {
      if (mounted && !_busy) unawaited(_refresh(silent: true));
    });
  }

  @override
  void dispose() {
    _pollTimer?.cancel();
    _searchCtrl.dispose();
    _snapshotRev.dispose();
    super.dispose();
  }

  Future<void> _refresh({bool silent = false}) async {
    if (!silent && mounted) setState(() => _loading = true);
    try {
      final data = await widget.backend.getConnectedClients();
      if (!mounted) return;
      setState(() {
        _snapshot = data;
        _loading = false;
      });
      _snapshotRev.value++;
    } catch (e) {
      if (!mounted) return;
      setState(() => _loading = false);
      if (!silent) widget.onToast('读取已连接客户端失败：$e');
    }
  }

  Future<void> _runAction(
    Future<Map<String, dynamic>> Function() fn,
    String successMsg,
  ) async {
    if (_busy) return;
    setState(() => _busy = true);
    _snapshotRev.value++;
    try {
      final res = await fn();
      if (!mounted) return;
      if (res['ok'] == true) {
        widget.onToast(successMsg);
        widget.onChanged?.call();
      } else {
        widget.onToast('操作失败：${res['error'] ?? '未知错误'}');
      }
      await _refresh(silent: true);
    } catch (e) {
      if (mounted) widget.onToast('操作异常：$e');
    } finally {
      if (mounted) {
        setState(() => _busy = false);
        _snapshotRev.value++;
      }
    }
  }

  Future<void> _confirmEmergencyDisconnectAll() async {
    final ok = await showPrismConfirmDialog(
      context,
      title: '紧急熔断：断开并吊销全部客户端',
      message:
          '将立即关闭全部活跃长连接、取消正在执行的命令，并吊销所有 OAuth 客户端令牌（已接入的 Gemini / Claude 等需重新授权才能连入）。确认执行吗？',
      confirmText: '立即全部断开',
      destructive: true,
    );
    if (!ok || !mounted) return;
    await _runAction(
      () => widget.backend.disconnectAllConnectedClients(revokeTokens: true),
      '已断开全部客户端并吊销 OAuth 令牌',
    );
  }

  Future<void> _confirmToggleBlockClient(Map<String, dynamic> item) async {
    final id = (item['id'] ?? '').toString();
    final name = (item['client_name'] ?? id).toString();
    final oauthCid = (item['oauth_client_id'] ?? '').toString();
    final blocked = item['blocked'] == true;
    if (!blocked) {
      final ok = await showPrismConfirmDialog(
        context,
        title: '拉黑客户端',
        message:
            '拉黑「$name」后将立即断开连接、吊销其 OAuth 令牌并拒绝后续接入（随时可解除）。确认拉黑吗？',
        confirmText: '确认拉黑',
        destructive: true,
      );
      if (!ok || !mounted) return;
    }
    await _runAction(
      () => widget.backend.setConnectedClientBlocked(
        id: id,
        clientId: oauthCid.isNotEmpty ? oauthCid : null,
        blocked: !blocked,
        reason: blocked ? null : '本地管理员手动拦截',
      ),
      blocked ? '已解封 $name' : '已拉黑并踢出 $name',
    );
  }

  Future<void> _confirmRevokeOAuth(String oauthCid, String name) async {
    final ok = await showPrismConfirmDialog(
      context,
      title: '吊销 OAuth 授权',
      message: '将吊销「$name」当前的全部访问与刷新令牌，该客户端下次连接需要重新授权。确认吊销吗？',
      confirmText: '确认吊销',
      destructive: true,
    );
    if (!ok || !mounted) return;
    await _runAction(
      () => widget.backend.revokeConnectedOAuthClient(oauthCid),
      '已吊销 $name 的 OAuth 令牌',
    );
  }

  Future<void> _confirmBlockIp(String ip) async {
    final ok = await showPrismConfirmDialog(
      context,
      title: '拦截来源 IP',
      message: '确认拦截来源 IP $ip 的所有 MCP 连接与 OAuth 请求吗？（可在黑名单中随时解除）',
      confirmText: '确认拦截',
      destructive: true,
    );
    if (!ok || !mounted) return;
    await _runAction(
      () => widget.backend.setConnectedClientBlocked(
        ip: ip,
        blocked: true,
        reason: '本地管理员拦截来源 IP',
      ),
      '已拦截来源 IP $ip',
    );
  }

  void _copyText(String text, String label) {
    Clipboard.setData(ClipboardData(text: text));
    widget.onToast('已复制$label：$text');
  }

  String _formatRelativeTime(int ms) {
    if (ms <= 0) return '尚未活跃';
    final dt = DateTime.fromMillisecondsSinceEpoch(ms);
    final diff = DateTime.now().difference(dt);
    if (diff.inSeconds < 15) return '刚刚';
    if (diff.inMinutes < 1) return '${diff.inSeconds}s 前';
    if (diff.inHours < 1) return '${diff.inMinutes}m 前';
    if (diff.inDays < 1) return '${diff.inHours}h 前';
    return '${diff.inDays}d 前';
  }

  String _formatTimestamp(int ms) {
    if (ms <= 0) return '—';
    final dt = DateTime.fromMillisecondsSinceEpoch(ms);
    final mm = dt.month.toString().padLeft(2, '0');
    final dd = dt.day.toString().padLeft(2, '0');
    final hh = dt.hour.toString().padLeft(2, '0');
    final min = dt.minute.toString().padLeft(2, '0');
    return '${dt.year}-$mm-$dd $hh:$min';
  }

  IconData _resolveClientIcon(String name, String ua) {
    final hay = '$name $ua'.toLowerCase();
    if (hay.contains('gemini') || hay.contains('google')) {
      return Icons.auto_awesome_rounded;
    }
    if (hay.contains('claude') || hay.contains('anthropic')) {
      return Icons.psychology_rounded;
    }
    if (hay.contains('cursor') || hay.contains('vscode')) {
      return Icons.code_rounded;
    }
    if (hay.contains('chatgpt') || hay.contains('openai')) {
      return Icons.chat_bubble_outline_rounded;
    }
    return Icons.devices_other_rounded;
  }

  bool _isRemoteIp(String ip) =>
      ip.isNotEmpty && ip != '127.0.0.1' && ip != '::1' && ip != 'local';

  bool _hasTraffic(Map<String, dynamic> item) {
    final req = int.tryParse('${item['request_count'] ?? 0}') ?? 0;
    final tools = int.tryParse('${item['tool_call_count'] ?? 0}') ?? 0;
    final lastSeen = int.tryParse('${item['last_seen_at_ms'] ?? 0}') ?? 0;
    return item['online'] == true || req > 0 || tools > 0 || lastSeen > 0;
  }

  List<Map<String, dynamic>> _parseMaps(dynamic raw) {
    if (raw is! List) return const [];
    return raw
        .whereType<Map>()
        .map((m) => Map<String, dynamic>.from(m))
        .toList();
  }

  void _openMobileDetailDialog(Map<String, dynamic> item) {
    final id = (item['id'] ?? '').toString();
    showPrismDialog<void>(
      context: context,
      builder: (ctx) {
        final c = PrismPalette.of(ctx);
        return SafeArea(
          child: Dialog(
            backgroundColor: c.paper,
            elevation: 0,
            insetPadding:
                const EdgeInsets.symmetric(horizontal: 14, vertical: 20),
            shape: prismSuperellipse(
              24,
              side: BorderSide(color: c.hairline.withValues(alpha: 0.72)),
            ),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 560, maxHeight: 720),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Padding(
                    padding: const EdgeInsets.fromLTRB(18, 14, 14, 12),
                    child: Row(
                      children: [
                        Expanded(
                          child: Text(
                            '客户端详情',
                            style: serifTitleStyle(c, size: 17),
                          ),
                        ),
                        PrismButton(
                          label: '关闭',
                          compact: true,
                          onPressed: () => Navigator.of(ctx).pop(),
                        ),
                      ],
                    ),
                  ),
                  Divider(color: c.hairline, height: 1),
                  Flexible(
                    child: SingleChildScrollView(
                      padding: const EdgeInsets.fromLTRB(16, 14, 16, 20),
                      child: ValueListenableBuilder<int>(
                        valueListenable: _snapshotRev,
                        builder: (_, __, ___) {
                          final latestClients = _parseMaps(_snapshot['clients']);
                          final latest = latestClients.firstWhere(
                            (m) => (m['id'] ?? '').toString() == id,
                            orElse: () => item,
                          );
                          return _buildInspectorPanel(c, latest);
                        },
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        );
      },
    );
  }

  @override
  Widget build(BuildContext context) {
    final c = PrismPalette.of(context);
    final allClients = _parseMaps(_snapshot['clients']);
    final blocklist = (_snapshot['blocklist'] as Map?) ?? const {};
    final blockedClients = _parseMaps(blocklist['clients']);
    final blockedIps = _parseMaps(blocklist['ips']);

    final activeCount =
        int.tryParse('${_snapshot['active_count'] ?? 0}') ?? 0;
    final blockedCount =
        int.tryParse('${_snapshot['blocked_count'] ?? 0}') ?? 0;
    final readonlyCount =
        int.tryParse('${_snapshot['readonly_locked_count'] ?? 0}') ?? 0;

    final q = _searchCtrl.text.trim().toLowerCase();
    final filtered = allClients.where((item) {
      if (_filter == 'online' && item['online'] != true) return false;
      if (_filter == 'blocked' && item['blocked'] != true) return false;
      if (q.isNotEmpty) {
        final hay = [
          item['client_name'],
          item['profile_name'],
          item['remote_ip'],
          item['host'],
          item['oauth_client_id'],
          item['auth_type'],
          item['transport'],
        ].map((e) => (e ?? '').toString().toLowerCase()).join(' ');
        if (!hay.contains(q)) return false;
      }
      return true;
    }).toList();

    // Sort active/recent traffic clients above idle OAuth registrations.
    filtered.sort((a, b) {
      final aOnline = a['online'] == true ? 0 : 1;
      final bOnline = b['online'] == true ? 0 : 1;
      if (aOnline != bOnline) return aOnline.compareTo(bOnline);

      final aActive = _hasTraffic(a) ? 0 : 1;
      final bActive = _hasTraffic(b) ? 0 : 1;
      if (aActive != bActive) return aActive.compareTo(bActive);

      final aLast = int.tryParse('${a['last_seen_at_ms'] ?? 0}') ?? 0;
      final bLast = int.tryParse('${b['last_seen_at_ms'] ?? 0}') ?? 0;
      if (aLast != bLast) return bLast.compareTo(aLast);

      final aName = (a['client_name'] ?? '').toString().toLowerCase();
      final bName = (b['client_name'] ?? '').toString().toLowerCase();
      return aName.compareTo(bName);
    });

    final usedClients = filtered.where(_hasTraffic).toList();
    final idleClients = filtered.where((e) => !_hasTraffic(e)).toList();

    Map<String, dynamic>? selectedItem;
    if (filtered.isNotEmpty && _filter != 'blocked') {
      selectedItem = filtered.firstWhere(
        (m) => (m['id'] ?? '').toString() == _selectedId,
        orElse: () => filtered.first,
      );
      _selectedId = (selectedItem['id'] ?? '').toString();
    }

    final header = PrismEditorialPageHeader(
      eyebrow: 'ACCESS CONTROL',
      leadingDot: PrismStatusDot(
        color: blockedCount > 0
            ? c.danger
            : (activeCount > 0 ? c.sage : c.meta),
        pulsing: activeCount > 0 && blockedCount == 0,
        size: 6.0,
      ),
      title: '客户端管理',
      titleBadge: Wrap(
        spacing: 6,
        runSpacing: 4,
        children: [
          PrismPill(
            text: '$activeCount 在线',
            fg: activeCount > 0 ? c.sage : c.muted,
            bg: activeCount > 0 ? c.sageBg : c.paper2,
          ),
          PrismPill(
            text: '共 ${allClients.length}',
            fg: c.inkSoft,
            bg: c.paper2,
          ),
          if (readonlyCount > 0)
            PrismPill(
              text: '$readonlyCount 只读',
              fg: c.clay,
              bg: c.clay.withValues(alpha: 0.12),
            ),
          if (blockedCount > 0)
            PrismPill(
              text: '$blockedCount 已拦截',
              fg: c.danger,
              bg: c.dangerBg,
            ),
        ],
      ),
      subtitle: '管理接入本机 MCP 的 AI 客户端，控制只读权限、连接会话与黑名单',
      trailing: Wrap(
        spacing: 8,
        runSpacing: 6,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          PrismButton(
            label: '刷新',
            compact: true,
            loading: _loading,
            leading: const Icon(Icons.refresh_rounded, size: 15),
            onPressed: _loading ? null : () => _refresh(),
          ),
          if (allClients.isNotEmpty)
            PrismButton(
              label: '全部断开',
              compact: true,
              variant: PrismBtnVariant.neutral,
              leading: Icon(Icons.gpp_bad_outlined, size: 15, color: c.danger),
              onPressed: _busy ? null : _confirmEmergencyDisconnectAll,
            ),
        ],
      ),
    );

    final toolbar = Wrap(
      spacing: 12,
      runSpacing: 10,
      crossAxisAlignment: WrapCrossAlignment.center,
      alignment: WrapAlignment.spaceBetween,
      children: [
        PrismSegmented<String>(
          value: _filter,
          items: [
            ('all', '全部 (${allClients.length})'),
            ('online', '在线 ($activeCount)'),
            ('blocked', '黑名单 ($blockedCount)'),
          ],
          onChanged: (v) => setState(() => _filter = v),
        ),
        if (_filter != 'blocked')
          ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 280),
            child: _CompactSearchBox(
              controller: _searchCtrl,
              hint: '搜索客户端、入口或 IP…',
              onChanged: (_) => setState(() {}),
            ),
          ),
      ],
    );

    return LayoutBuilder(
      builder: (context, pageBox) {
        final canSplit = !widget.embeddedInDialog && pageBox.maxWidth >= 860;
        final hPad = widget.embeddedInDialog ? 16.0 : (canSplit ? 28.0 : 18.0);
        final topPad = widget.embeddedInDialog
            ? 12.0
            : (widget.topPadding > 0 ? widget.topPadding : 24.0);
        final bottomPad = 24.0 + widget.extraBottomPadding;

        Widget bodyContent;
        if (_loading && allClients.isEmpty && blockedClients.isEmpty) {
          bodyContent = Center(
            child: Padding(
              padding: const EdgeInsets.all(48),
              child: CircularProgressIndicator(strokeWidth: 2, color: c.clay),
            ),
          );
        } else if (_filter == 'blocked') {
          bodyContent = _buildBlocklistView(c, blockedClients, blockedIps);
        } else if (filtered.isEmpty) {
          bodyContent = _buildEmptyState(c);
        } else if (canSplit && selectedItem != null) {
          final leftWidth = (pageBox.maxWidth * 0.36).clamp(300.0, 380.0);
          bodyContent = Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              SizedBox(
                width: leftWidth,
                child: SingleChildScrollView(
                  padding: EdgeInsets.only(bottom: bottomPad),
                  child: _buildClientListPane(
                    c,
                    usedClients: usedClients,
                    idleClients: idleClients,
                    selectedId: (selectedItem['id'] ?? '').toString(),
                    useSplit: true,
                  ),
                ),
              ),
              const SizedBox(width: 20),
              Expanded(
                child: SingleChildScrollView(
                  padding: EdgeInsets.only(bottom: bottomPad),
                  child: _buildInspectorPanel(c, selectedItem),
                ),
              ),
            ],
          );
        } else {
          bodyContent = SingleChildScrollView(
            padding: EdgeInsets.only(bottom: bottomPad),
            child: _buildClientListPane(
              c,
              usedClients: usedClients,
              idleClients: idleClients,
              selectedId: '',
              useSplit: false,
            ),
          );
        }

        return Padding(
          padding: EdgeInsets.fromLTRB(hPad, topPad, hPad, 0),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (!widget.embeddedInDialog) ...[
                header,
                const SizedBox(height: 14),
              ],
              toolbar,
              const SizedBox(height: 14),
              Expanded(child: bodyContent),
            ],
          ),
        );
      },
    );
  }

  Widget _buildEmptyState(PrismPalette c) {
    final isFiltered = _searchCtrl.text.trim().isNotEmpty;
    return Align(
      alignment: Alignment.topCenter,
      child: Padding(
        padding: const EdgeInsets.only(top: 12),
        child: Container(
          width: double.infinity,
          padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 38),
          decoration: ShapeDecoration(
            color: c.paper2,
            shape: prismSuperellipse(
              22,
              side: BorderSide(color: c.hairline.withValues(alpha: 0.65)),
            ),
          ),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(
                isFiltered ? Icons.search_off_rounded : Icons.devices_outlined,
                size: 30,
                color: c.meta,
              ),
              const SizedBox(height: 10),
              Text(
                isFiltered
                    ? '没有匹配的客户端'
                    : (_filter == 'online'
                        ? '当前没有在线活跃的 MCP 客户端'
                        : '暂无客户端接入记录'),
                style: sansStyle(
                  c,
                  size: 14,
                  weight: FontWeight.w600,
                  color: c.inkSoft,
                ),
              ),
              const SizedBox(height: 5),
              Text(
                isFiltered
                    ? '尝试清空搜索关键词或切换筛选标签。'
                    : '当 Gemini、Claude 或本地 Agent 连接 /mcp 或完成 OAuth 授权后，会实时显示在这里。',
                textAlign: TextAlign.center,
                style: sansStyle(c, size: 12.2, color: c.muted),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildClientListPane(
    PrismPalette c, {
    required List<Map<String, dynamic>> usedClients,
    required List<Map<String, dynamic>> idleClients,
    required String selectedId,
    required bool useSplit,
  }) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (usedClients.isNotEmpty) ...[
          _sectionLabel(c, '活跃与近期调用 (${usedClients.length})'),
          const SizedBox(height: 8),
          PrismListGroup(
            dividerIndent: 58,
            children: [
              for (final item in usedClients)
                _buildCompactClientRow(
                  c,
                  item,
                  selected:
                      useSplit && (item['id'] ?? '').toString() == selectedId,
                  onTap: () {
                    if (useSplit) {
                      setState(
                        () => _selectedId = (item['id'] ?? '').toString(),
                      );
                    } else {
                      _openMobileDetailDialog(item);
                    }
                  },
                ),
            ],
          ),
        ],
        if (idleClients.isNotEmpty) ...[
          if (usedClients.isNotEmpty) const SizedBox(height: 16),
          InkWell(
            onTap: () => setState(() => _showIdleGroup = !_showIdleGroup),
            borderRadius: BorderRadius.circular(8),
            child: Padding(
              padding: const EdgeInsets.symmetric(vertical: 2),
              child: Row(
                children: [
                  _sectionLabel(c, '仅授权 · 暂无调用 (${idleClients.length})'),
                  const Spacer(),
                  Icon(
                    _showIdleGroup
                        ? Icons.expand_less_rounded
                        : Icons.expand_more_rounded,
                    size: 16,
                    color: c.meta,
                  ),
                ],
              ),
            ),
          ),
          if (_showIdleGroup) ...[
            const SizedBox(height: 8),
            PrismListGroup(
              dividerIndent: 58,
              children: [
                for (final item in idleClients)
                  _buildCompactClientRow(
                    c,
                    item,
                    selected:
                        useSplit && (item['id'] ?? '').toString() == selectedId,
                    muted: true,
                    onTap: () {
                      if (useSplit) {
                        setState(
                          () => _selectedId = (item['id'] ?? '').toString(),
                        );
                      } else {
                        _openMobileDetailDialog(item);
                      }
                    },
                  ),
              ],
            ),
          ],
        ],
      ],
    );
  }

  Widget _buildCompactClientRow(
    PrismPalette c,
    Map<String, dynamic> item, {
    required bool selected,
    required VoidCallback onTap,
    bool muted = false,
  }) {
    final id = (item['id'] ?? '').toString();
    final name = (item['client_name'] ?? id).toString();
    final version = (item['client_version'] ?? '').toString();
    final profileName = (item['profile_name'] ?? '').toString();
    final ua = (item['user_agent'] ?? '').toString();
    final online = item['online'] == true;
    final blocked = item['blocked'] == true;
    final forceRo = item['force_read_only'] == true;
    final toolCnt = int.tryParse('${item['tool_call_count'] ?? 0}') ?? 0;
    final reqCnt = int.tryParse('${item['request_count'] ?? 0}') ?? 0;
    final lastSeenMs = int.tryParse('${item['last_seen_at_ms'] ?? 0}') ?? 0;
    final accessTokens =
        int.tryParse('${item['active_access_tokens'] ?? 0}') ?? 0;
    final refreshTokens =
        int.tryParse('${item['active_refresh_tokens'] ?? 0}') ?? 0;

    final statusColor =
        blocked ? c.danger : (online ? c.sage : (forceRo ? c.clay : c.meta));
    final statusWord = blocked
        ? '已拉黑'
        : (online
            ? '在线'
            : ((accessTokens + refreshTokens) > 0 ? '已授权' : '离线'));

    final summaryParts = <String>[
      if (profileName.isNotEmpty) profileName,
      if (reqCnt > 0 || toolCnt > 0)
        '$toolCnt 次调用'
      else
        '暂无调用',
      if (lastSeenMs > 0) _formatRelativeTime(lastSeenMs),
    ];

    return Material(
      color: selected
          ? c.clay.withValues(alpha: c.isDark ? 0.14 : 0.08)
          : Colors.transparent,
      child: InkWell(
        onTap: onTap,
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
          child: Row(
            children: [
              Container(
                width: 34,
                height: 34,
                decoration: ShapeDecoration(
                  color: blocked
                      ? c.dangerBg
                      : (online
                          ? c.sageBg
                          : (selected ? c.paper : c.paper2)),
                  shape: prismSuperellipse(11),
                ),
                alignment: Alignment.center,
                child: Icon(
                  _resolveClientIcon(name, ua),
                  size: 16.5,
                  color: blocked
                      ? c.danger
                      : (online ? c.sage : (muted ? c.meta : c.inkSoft)),
                ),
              ),
              const SizedBox(width: 11),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Flexible(
                          child: Text(
                            version.isNotEmpty ? '$name v$version' : name,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: sansStyle(
                              c,
                              size: 13.5,
                              weight:
                                  selected ? FontWeight.w600 : FontWeight.w500,
                              color: muted && !selected ? c.inkSoft : c.ink,
                            ),
                          ),
                        ),
                        if (forceRo) ...[
                          const SizedBox(width: 5),
                          Icon(
                            Icons.lock_outline_rounded,
                            size: 13,
                            color: c.clay,
                          ),
                        ],
                      ],
                    ),
                    const SizedBox(height: 2.5),
                    Text(
                      summaryParts.join(' · '),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: sansStyle(c, size: 11.6, color: c.muted),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 8),
              Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  PrismStatusDot(
                    color: statusColor,
                    pulsing: online && !blocked,
                    size: 5.5,
                  ),
                  const SizedBox(width: 5),
                  Text(
                    statusWord,
                    style: sansStyle(
                      c,
                      size: 11.2,
                      weight: FontWeight.w500,
                      color: statusColor,
                    ),
                  ),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildInspectorPanel(PrismPalette c, Map<String, dynamic> item) {
    final id = (item['id'] ?? '').toString();
    final name = (item['client_name'] ?? id).toString();
    final version = (item['client_version'] ?? '').toString();
    final proto = (item['protocol_version'] ?? '').toString();
    final transport = (item['transport'] ?? '').toString();
    final authType = (item['auth_type'] ?? 'none').toString();
    final oauthCid = (item['oauth_client_id'] ?? '').toString();
    final profileName = (item['profile_name'] ?? '').toString();
    final ip = (item['remote_ip'] ?? '').toString();
    final host = (item['host'] ?? '').toString();
    final ua = (item['user_agent'] ?? '').toString();
    final online = item['online'] == true;
    final blocked = item['blocked'] == true;
    final blockedReason = (item['blocked_reason'] ?? '').toString();
    final forceRo = item['force_read_only'] == true;
    final sseStreams = int.tryParse('${item['active_sse_streams'] ?? 0}') ?? 0;
    final reqCnt = int.tryParse('${item['request_count'] ?? 0}') ?? 0;
    final toolCnt = int.tryParse('${item['tool_call_count'] ?? 0}') ?? 0;
    final errCnt = int.tryParse('${item['error_count'] ?? 0}') ?? 0;
    final lastSeenMs = int.tryParse('${item['last_seen_at_ms'] ?? 0}') ?? 0;
    final connectedMs = int.tryParse('${item['connected_at_ms'] ?? 0}') ?? 0;
    final lastTool = (item['last_tool'] ?? '').toString();
    final accessTokens =
        int.tryParse('${item['active_access_tokens'] ?? 0}') ?? 0;
    final refreshTokens =
        int.tryParse('${item['active_refresh_tokens'] ?? 0}') ?? 0;
    final recentTools = _parseMaps(item['recent_tools']);

    final statusColor = blocked ? c.danger : (online ? c.sage : c.meta);
    final statusLabel = blocked
        ? '已拉黑'
        : (online
            ? (sseStreams > 0 ? '在线 · $sseStreams 条长连接' : '在线活跃')
            : (accessTokens > 0 || refreshTokens > 0 ? '已授权 · 离线' : '离线'));

    final subtitleParts = <String>[
      if (profileName.isNotEmpty) '入口 $profileName',
      if (transport.isNotEmpty) transport,
      if (proto.isNotEmpty) 'MCP $proto',
    ];

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        // 1. Identity Header Card
        PrismCard(
          padding: const EdgeInsets.all(18),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Container(
                    width: 44,
                    height: 44,
                    decoration: ShapeDecoration(
                      color: blocked
                          ? c.dangerBg
                          : (online ? c.sageBg : c.paper2),
                      shape: prismSuperellipse(14),
                    ),
                    alignment: Alignment.center,
                    child: Icon(
                      _resolveClientIcon(name, ua),
                      size: 21,
                      color: statusColor,
                    ),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Wrap(
                          spacing: 8,
                          runSpacing: 6,
                          crossAxisAlignment: WrapCrossAlignment.center,
                          children: [
                            Text(
                              version.isNotEmpty ? '$name v$version' : name,
                              style: serifTitleStyle(c, size: 19),
                            ),
                            PrismPill(
                              text: statusLabel,
                              leading: PrismStatusDot(
                                color: statusColor,
                                pulsing: online && !blocked,
                                size: 6,
                              ),
                              fg: statusColor,
                              bg: blocked
                                  ? c.dangerBg
                                  : (online ? c.sageBg : c.paper2),
                            ),
                            if (forceRo)
                              PrismPill(
                                text: '临时只读',
                                fg: c.clay,
                                bg: c.clay.withValues(alpha: 0.14),
                              ),
                          ],
                        ),
                        if (subtitleParts.isNotEmpty) ...[
                          const SizedBox(height: 5),
                          Text(
                            subtitleParts.join(' · '),
                            style: sansStyle(c, size: 12.2, color: c.muted),
                          ),
                        ],
                      ],
                    ),
                  ),
                ],
              ),
              if (blocked && blockedReason.isNotEmpty) ...[
                const SizedBox(height: 12),
                Container(
                  width: double.infinity,
                  padding:
                      const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                  decoration: ShapeDecoration(
                    color: c.dangerBg,
                    shape: prismSuperellipse(10),
                  ),
                  child: Text(
                    blockedReason,
                    style: sansStyle(c, size: 11.8, color: c.danger),
                  ),
                ),
              ],
              const SizedBox(height: 16),
              // 2. Clean 4-Metric Ribbon
              LayoutBuilder(
                builder: (_, box) {
                  final tiles = [
                    _metricTile(c, '总请求', '$reqCnt', c.ink),
                    _metricTile(c, '工具调用', '$toolCnt', c.ink),
                    _metricTile(
                      c,
                      '异常次数',
                      '$errCnt',
                      errCnt > 0 ? c.danger : c.inkSoft,
                    ),
                    _metricTile(
                      c,
                      '活跃令牌',
                      '${accessTokens + refreshTokens}',
                      (accessTokens + refreshTokens) > 0 ? c.sage : c.inkSoft,
                    ),
                  ];
                  if (box.maxWidth < 360) {
                    return Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      children: [
                        for (final t in tiles)
                          SizedBox(
                            width: (box.maxWidth - 8) / 2,
                            child: t,
                          ),
                      ],
                    );
                  }
                  return Row(
                    children: [
                      for (var i = 0; i < tiles.length; i++) ...[
                        if (i > 0) const SizedBox(width: 8),
                        Expanded(child: tiles[i]),
                      ],
                    ],
                  );
                },
              ),
            ],
          ),
        ),

        const SizedBox(height: 18),
        _sectionLabel(c, '权限与安全控制'),
        const SizedBox(height: 8),
        PrismListGroup(
          dividerIndent: 16,
          children: [
            if (!blocked)
              PrismSettingsRow(
                icon: forceRo
                    ? Icons.lock_rounded
                    : Icons.lock_open_rounded,
                iconColor: forceRo ? c.clay : null,
                title: '临时只读锁定',
                subtitle: forceRo
                    ? '已限制为只读模式，拦截写文件与命令执行'
                    : '开启后仅允许只读查询工具，不吊销 OAuth 令牌',
                trailing: PrismSwitch(
                  value: forceRo,
                  onChanged: _busy
                      ? null
                      : (v) => _runAction(
                            () => widget.backend
                                .setConnectedClientReadOnly(id, v),
                            v ? '已临时锁定客户端为只读模式' : '已恢复客户端读写权限',
                          ),
                ),
              ),
            if (online || sseStreams > 0)
              PrismSettingsRow(
                icon: Icons.link_off_rounded,
                title: '断开当前连接',
                subtitle: '关闭活跃 SSE 长连接并取消正在执行中的调用',
                trailing: PrismButton(
                  label: '断开',
                  compact: true,
                  onPressed: _busy
                      ? null
                      : () => _runAction(
                            () => widget.backend.disconnectConnectedClient(id),
                            '已断开客户端 $name',
                          ),
                ),
              ),
            if (oauthCid.isNotEmpty && (accessTokens + refreshTokens) > 0)
              PrismSettingsRow(
                icon: Icons.key_off_rounded,
                iconColor: c.danger,
                title: '吊销 OAuth 授权',
                subtitle: '当前持有 $accessTokens 个访问令牌 · $refreshTokens 个刷新令牌',
                trailing: PrismButton(
                  label: '吊销',
                  compact: true,
                  variant: PrismBtnVariant.neutral,
                  leading: Icon(
                    Icons.key_off_rounded,
                    size: 14,
                    color: c.danger,
                  ),
                  onPressed: _busy
                      ? null
                      : () => _confirmRevokeOAuth(oauthCid, name),
                ),
              ),
            PrismSettingsRow(
              icon: blocked
                  ? Icons.check_circle_outline_rounded
                  : Icons.block_rounded,
              iconColor: blocked ? c.sage : c.danger,
              title: blocked ? '解除拉黑' : '拉黑客户端',
              subtitle: blocked
                  ? '恢复该客户端的 MCP 与 OAuth 接入权限'
                  : '立即踢下线、吊销令牌并拒绝后续连接（可随时恢复）',
              trailing: PrismButton(
                label: blocked ? '解除' : '拉黑',
                compact: true,
                variant:
                    blocked ? PrismBtnVariant.neutral : PrismBtnVariant.danger,
                onPressed: _busy ? null : () => _confirmToggleBlockClient(item),
              ),
            ),
            if (_isRemoteIp(ip) && !blocked)
              PrismSettingsRow(
                icon: Icons.shield_outlined,
                title: '拦截来源 IP',
                subtitle: '封禁 $ip 发起的所有 MCP 与 OAuth 请求',
                trailing: PrismButton(
                  label: '拦截',
                  compact: true,
                  variant: PrismBtnVariant.ghost,
                  onPressed: _busy ? null : () => _confirmBlockIp(ip),
                ),
              ),
          ],
        ),

        const SizedBox(height: 18),
        _sectionLabel(c, '连接与身份详情'),
        const SizedBox(height: 8),
        PrismListGroup(
          dividerIndent: 16,
          children: [
            _kvRow(c, '认证方式', authType),
            if (host.isNotEmpty) _kvRow(c, '访问域名', host, mono: true),
            if (ip.isNotEmpty)
              _kvRow(
                c,
                '来源 IP',
                ip,
                mono: true,
                copyValue: ip,
                copyLabel: '来源 IP',
              ),
            _kvRow(
              c,
              '最近活跃',
              lastSeenMs > 0
                  ? '${_formatRelativeTime(lastSeenMs)} (${_formatTimestamp(lastSeenMs)})'
                  : '尚未发送请求',
            ),
            if (connectedMs > 0)
              _kvRow(c, '首次授权 / 连接', _formatTimestamp(connectedMs)),
            if (lastTool.isNotEmpty)
              _kvRow(c, '最近调用工具', lastTool, mono: true),
            _kvRow(
              c,
              oauthCid.isNotEmpty ? 'Client ID' : '会话 ID',
              oauthCid.isNotEmpty ? oauthCid : id,
              mono: true,
              copyValue: oauthCid.isNotEmpty ? oauthCid : id,
              copyLabel: '客户端标识',
            ),
            if (ua.isNotEmpty) _kvRow(c, 'User-Agent', ua, mono: true),
          ],
        ),

        if (recentTools.isNotEmpty) ...[
          const SizedBox(height: 18),
          _sectionLabel(c, '最近工具调用 (${recentTools.length})'),
          const SizedBox(height: 8),
          PrismListGroup(
            dividerIndent: 16,
            children: [
              for (final rt in recentTools.take(8))
                Padding(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 14,
                    vertical: 9.5,
                  ),
                  child: Row(
                    children: [
                      PrismStatusDot(
                        color: rt['ok'] == false ? c.danger : c.sage,
                        size: 5.5,
                      ),
                      const SizedBox(width: 9),
                      Expanded(
                        child: Text(
                          (rt['tool'] ?? '').toString(),
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: monoStyle(c, size: 12, color: c.ink),
                        ),
                      ),
                      const SizedBox(width: 8),
                      if (rt['ms'] is num)
                        Text(
                          '${(rt['ms'] as num).round()} ms',
                          style: monoStyle(c, size: 11.2, color: c.muted),
                        ),
                      const SizedBox(width: 10),
                      Text(
                        _formatRelativeTime(
                          int.tryParse('${rt['ts'] ?? 0}') ?? 0,
                        ),
                        style: sansStyle(c, size: 11.2, color: c.meta),
                      ),
                    ],
                  ),
                ),
            ],
          ),
        ],
      ],
    );
  }

  Widget _buildBlocklistView(
    PrismPalette c,
    List<Map<String, dynamic>> blockedClients,
    List<Map<String, dynamic>> blockedIps,
  ) {
    if (blockedClients.isEmpty && blockedIps.isEmpty) {
      return Align(
        alignment: Alignment.topCenter,
        child: Padding(
          padding: const EdgeInsets.only(top: 12),
          child: Container(
            width: double.infinity,
            padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 38),
            decoration: ShapeDecoration(
              color: c.paper2,
              shape: prismSuperellipse(
                22,
                side: BorderSide(color: c.hairline.withValues(alpha: 0.65)),
              ),
            ),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                Icon(Icons.verified_user_outlined, size: 30, color: c.sage),
                const SizedBox(height: 10),
                Text(
                  '黑名单为空',
                  style: sansStyle(
                    c,
                    size: 14,
                    weight: FontWeight.w600,
                    color: c.inkSoft,
                  ),
                ),
                const SizedBox(height: 4),
                Text(
                  '被拉黑的客户端或拦截的来源 IP 会统一集中管理在这里。',
                  style: sansStyle(c, size: 12.2, color: c.muted),
                ),
              ],
            ),
          ),
        ),
      );
    }

    return SingleChildScrollView(
      padding: EdgeInsets.only(bottom: 24 + widget.extraBottomPadding),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (blockedClients.isNotEmpty) ...[
            _sectionLabel(c, '已拉黑客户端 (${blockedClients.length})'),
            const SizedBox(height: 8),
            PrismListGroup(
              dividerIndent: 16,
              children: [
                for (final bc in blockedClients)
                  PrismSettingsRow(
                    icon: Icons.block_rounded,
                    iconColor: c.danger,
                    title: (bc['label'] ?? bc['id'] ?? '').toString(),
                    subtitle: (bc['reason'] ?? '本地管理员手动拦截').toString(),
                    trailing: PrismButton(
                      label: '解除拉黑',
                      compact: true,
                      onPressed: _busy
                          ? null
                          : () => _runAction(
                                () => widget.backend.setConnectedClientBlocked(
                                  id: bc['id']?.toString(),
                                  clientId: bc['oauth_client_id']?.toString(),
                                  blocked: false,
                                ),
                                '已解封客户端 ${bc['label'] ?? bc['id']}',
                              ),
                    ),
                  ),
              ],
            ),
          ],
          if (blockedIps.isNotEmpty) ...[
            if (blockedClients.isNotEmpty) const SizedBox(height: 18),
            _sectionLabel(c, '已拦截来源 IP (${blockedIps.length})'),
            const SizedBox(height: 8),
            PrismListGroup(
              dividerIndent: 16,
              children: [
                for (final bi in blockedIps)
                  PrismSettingsRow(
                    icon: Icons.shield_outlined,
                    iconColor: c.danger,
                    title: (bi['ip'] ?? '').toString(),
                    subtitle: (bi['reason'] ?? '本地管理员拦截来源 IP').toString(),
                    trailing: PrismButton(
                      label: '解除拦截',
                      compact: true,
                      onPressed: _busy
                          ? null
                          : () => _runAction(
                                () => widget.backend.setConnectedClientBlocked(
                                  ip: bi['ip']?.toString(),
                                  blocked: false,
                                ),
                                '已解封 IP ${bi['ip']}',
                              ),
                    ),
                  ),
              ],
            ),
          ],
        ],
      ),
    );
  }

  Widget _sectionLabel(PrismPalette c, String text) {
    return Padding(
      padding: const EdgeInsets.only(left: 4),
      child: Text(
        text,
        style: sansStyle(
          c,
          size: 12.0,
          weight: FontWeight.w600,
          color: c.muted,
        ),
      ),
    );
  }

  Widget _metricTile(PrismPalette c, String label, String value, Color color) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: ShapeDecoration(
        color: c.paper2,
        shape: prismSuperellipse(
          13,
          side: BorderSide(color: c.hairline.withValues(alpha: 0.5)),
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            value,
            style: monoStyle(
              c,
              size: 18,
              weight: FontWeight.w600,
              color: color,
            ),
          ),
          const SizedBox(height: 2),
          Text(
            label,
            style: sansStyle(c, size: 11.2, color: c.muted),
          ),
        ],
      ),
    );
  }

  Widget _kvRow(
    PrismPalette c,
    String keyLabel,
    String value, {
    bool mono = false,
    String? copyValue,
    String? copyLabel,
  }) {
    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.center,
        children: [
          SizedBox(
            width: 110,
            child: Text(
              keyLabel,
              style: sansStyle(c, size: 12.2, color: c.muted),
            ),
          ),
          Expanded(
            child: SelectableText(
              value,
              style: mono
                  ? monoStyle(c, size: 11.8, color: c.inkSoft)
                  : sansStyle(c, size: 12.5, color: c.ink),
            ),
          ),
          if (copyValue != null && copyValue.isNotEmpty) ...[
            const SizedBox(width: 8),
            PrismButton(
              label: '',
              compact: true,
              variant: PrismBtnVariant.ghost,
              tooltip: '复制${copyLabel ?? keyLabel}',
              leading: const Icon(Icons.copy_rounded, size: 14),
              onPressed: () => _copyText(copyValue, copyLabel ?? keyLabel),
            ),
          ],
        ],
      ),
    );
  }
}

class _CompactSearchBox extends StatelessWidget {
  final TextEditingController controller;
  final String hint;
  final ValueChanged<String> onChanged;

  const _CompactSearchBox({
    required this.controller,
    required this.hint,
    required this.onChanged,
  });

  @override
  Widget build(BuildContext context) {
    final c = PrismPalette.of(context);
    return SizedBox(
      height: 36,
      child: TextField(
        controller: controller,
        onChanged: onChanged,
        style: sansStyle(c, size: 12.5, color: c.ink),
        decoration: InputDecoration(
          isDense: true,
          hintText: hint,
          hintStyle: sansStyle(c, size: 12.2, color: c.meta),
          prefixIcon: Icon(Icons.search_rounded, size: 16, color: c.meta),
          suffixIcon: controller.text.isEmpty
              ? null
              : IconButton(
                  icon: Icon(Icons.close_rounded, size: 14, color: c.meta),
                  padding: EdgeInsets.zero,
                  constraints: const BoxConstraints(minWidth: 28, minHeight: 28),
                  onPressed: () {
                    controller.clear();
                    onChanged('');
                  },
                ),
          filled: true,
          fillColor: c.paper2,
          contentPadding:
              const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
          border: OutlineInputBorder(
            borderRadius: BorderRadius.circular(11),
            borderSide: BorderSide(color: c.hairline.withValues(alpha: 0.65)),
          ),
          enabledBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(11),
            borderSide: BorderSide(color: c.hairline.withValues(alpha: 0.65)),
          ),
          focusedBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(11),
            borderSide: BorderSide(color: c.clay.withValues(alpha: 0.7)),
          ),
        ),
      ),
    );
  }
}
