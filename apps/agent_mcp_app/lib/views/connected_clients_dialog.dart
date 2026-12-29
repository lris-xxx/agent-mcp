import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../services/console_backend.dart';
import '../theme/prism_theme.dart';

Future<void> showConnectedClientsDialog(
  BuildContext context, {
  required ConsoleBackend backend,
  required ValueChanged<String> onToast,
  VoidCallback? onChanged,
}) {
  return showPrismDialog<void>(
    context: context,
    builder: (ctx) => _ConnectedClientsDialog(
      backend: backend,
      onToast: onToast,
      onChanged: onChanged,
    ),
  );
}

class _ConnectedClientsDialog extends StatefulWidget {
  final ConsoleBackend backend;
  final ValueChanged<String> onToast;
  final VoidCallback? onChanged;

  const _ConnectedClientsDialog({
    required this.backend,
    required this.onToast,
    this.onChanged,
  });

  @override
  State<_ConnectedClientsDialog> createState() =>
      _ConnectedClientsDialogState();
}

class _ConnectedClientsDialogState extends State<_ConnectedClientsDialog> {
  bool _loading = true;
  bool _busy = false;
  String _filter = 'all'; // all | online | blocked
  Map<String, dynamic> _snapshot = const {};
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
      if (mounted) setState(() => _busy = false);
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

  @override
  Widget build(BuildContext context) {
    final c = PrismPalette.of(context);
    final rawClients = (_snapshot['clients'] as List?) ?? const [];
    final allClients = rawClients
        .whereType<Map>()
        .map((m) => Map<String, dynamic>.from(m))
        .toList();
    final blocklist = (_snapshot['blocklist'] as Map?) ?? const {};
    final blockedClients = ((blocklist['clients'] as List?) ?? const [])
        .whereType<Map>()
        .map((m) => Map<String, dynamic>.from(m))
        .toList();
    final blockedIps = ((blocklist['ips'] as List?) ?? const [])
        .whereType<Map>()
        .map((m) => Map<String, dynamic>.from(m))
        .toList();

    final activeCount =
        int.tryParse('${_snapshot['active_count'] ?? 0}') ?? 0;
    final blockedCount =
        int.tryParse('${_snapshot['blocked_count'] ?? 0}') ?? 0;
    final readonlyCount =
        int.tryParse('${_snapshot['readonly_locked_count'] ?? 0}') ?? 0;

    final filtered = allClients.where((item) {
      if (_filter == 'online') return item['online'] == true;
      if (_filter == 'blocked') return item['blocked'] == true;
      return true;
    }).toList();

    return SafeArea(
      child: Dialog(
        backgroundColor: c.paper,
        elevation: 0,
        insetPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 20),
        shape: prismSuperellipse(
          28,
          side: BorderSide(color: c.hairline.withValues(alpha: 0.72)),
        ),
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 680, maxHeight: 740),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Padding(
                padding: const EdgeInsets.fromLTRB(20, 16, 16, 14),
                child: Row(
                  children: [
                    Container(
                      width: 38,
                      height: 38,
                      decoration: ShapeDecoration(
                        color: c.sageBg,
                        shape: prismSuperellipse(13),
                      ),
                      alignment: Alignment.center,
                      child: Icon(
                        Icons.verified_user_outlined,
                        size: 19,
                        color: c.sage,
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            '已连接客户端与安全管控',
                            style: serifTitleStyle(c, size: 17),
                          ),
                          Text(
                            '实时查看接入本机 MCP 的 AI 客户端，支持一键只读锁定、踢下线、吊销 OAuth 与拉黑',
                            style: sansStyle(c, size: 11.8, color: c.muted),
                          ),
                        ],
                      ),
                    ),
                    PrismButton(
                      label: '',
                      compact: true,
                      loading: _loading,
                      tooltip: '刷新客户端列表',
                      variant: PrismBtnVariant.ghost,
                      leading: const Icon(Icons.refresh_rounded, size: 17),
                      onPressed: _loading ? null : () => _refresh(),
                    ),
                    PrismButton(
                      label: '',
                      compact: true,
                      variant: PrismBtnVariant.ghost,
                      leading: const Icon(Icons.close_rounded, size: 18),
                      onPressed: () => Navigator.of(context).pop(),
                    ),
                  ],
                ),
              ),
              Divider(color: c.hairline, height: 1),
              Padding(
                padding: const EdgeInsets.fromLTRB(20, 12, 20, 10),
                child: Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    PrismPill(
                      text: '在线 $activeCount',
                      fg: activeCount > 0 ? c.sage : c.meta,
                      bg: activeCount > 0 ? c.sageBg : c.paper2,
                    ),
                    PrismPill(
                      text: '总计 ${allClients.length}',
                      fg: c.inkSoft,
                      bg: c.paper2,
                    ),
                    if (readonlyCount > 0)
                      PrismPill(
                        text: '只读锁定 $readonlyCount',
                        fg: c.clay,
                        bg: c.clay.withValues(alpha: 0.12),
                      ),
                    if (blockedCount > 0)
                      PrismPill(
                        text: '已拦截 $blockedCount',
                        fg: c.danger,
                        bg: c.dangerBg,
                      ),
                    const SizedBox(width: 4),
                    for (final tab in const [
                      ('all', '全部'),
                      ('online', '仅在线'),
                      ('blocked', '已拉黑'),
                    ])
                      PrismButton(
                        label: tab.$2,
                        compact: true,
                        variant: _filter == tab.$1
                            ? PrismBtnVariant.clay
                            : PrismBtnVariant.ghost,
                        onPressed: () => setState(() => _filter = tab.$1),
                      ),
                    if (allClients.isNotEmpty)
                      PrismButton(
                        label: '紧急全部断开',
                        compact: true,
                        variant: PrismBtnVariant.danger,
                        leading: const Icon(Icons.gpp_bad_outlined, size: 15),
                        onPressed:
                            _busy ? null : _confirmEmergencyDisconnectAll,
                      ),
                  ],
                ),
              ),
              Divider(color: c.hairline, height: 1),
              Flexible(
                child: _loading && allClients.isEmpty
                    ? Center(
                        child: Padding(
                          padding: const EdgeInsets.all(36),
                          child: CircularProgressIndicator(
                            strokeWidth: 2,
                            color: c.clay,
                          ),
                        ),
                      )
                    : SingleChildScrollView(
                        padding: const EdgeInsets.fromLTRB(20, 14, 20, 18),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.stretch,
                          children: [
                            if (filtered.isEmpty)
                              Container(
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 18,
                                  vertical: 28,
                                ),
                                decoration: ShapeDecoration(
                                  color: c.paper2,
                                  shape: prismSuperellipse(
                                    18,
                                    side: BorderSide(
                                      color: c.hairline.withValues(alpha: 0.6),
                                    ),
                                  ),
                                ),
                                child: Column(
                                  children: [
                                    Icon(
                                      Icons.devices_outlined,
                                      size: 28,
                                      color: c.meta,
                                    ),
                                    const SizedBox(height: 8),
                                    Text(
                                      _filter == 'online'
                                          ? '当前没有在线活跃的 MCP 客户端'
                                          : '暂无客户端接入记录',
                                      style: sansStyle(
                                        c,
                                        size: 13.5,
                                        weight: FontWeight.w600,
                                        color: c.inkSoft,
                                      ),
                                    ),
                                    const SizedBox(height: 4),
                                    Text(
                                      '当 Gemini、Claude 或本地 Agent 连接 /mcp 或完成 OAuth 授权后，会实时显示在这里。',
                                      textAlign: TextAlign.center,
                                      style: sansStyle(
                                        c,
                                        size: 12,
                                        color: c.muted,
                                      ),
                                    ),
                                  ],
                                ),
                              )
                            else
                              PrismListGroup(
                                dividerIndent: 16,
                                children: [
                                  for (final item in filtered)
                                    _buildClientTile(c, item),
                                ],
                              ),
                            if (blockedClients.isNotEmpty ||
                                blockedIps.isNotEmpty) ...[
                              const SizedBox(height: 16),
                              Text(
                                '黑名单（拦截接入，点击可解封）',
                                style: sansStyle(
                                  c,
                                  size: 12.2,
                                  weight: FontWeight.w600,
                                  color: c.muted,
                                ),
                              ),
                              const SizedBox(height: 8),
                              Wrap(
                                spacing: 8,
                                runSpacing: 8,
                                children: [
                                  for (final bc in blockedClients)
                                    PrismButton(
                                      label:
                                          '解封 ${bc['label'] ?? bc['id']}',
                                      compact: true,
                                      variant: PrismBtnVariant.neutral,
                                      leading: Icon(
                                        Icons.lock_open_rounded,
                                        size: 14,
                                        color: c.danger,
                                      ),
                                      onPressed: _busy
                                          ? null
                                          : () => _runAction(
                                                () => widget.backend
                                                    .setConnectedClientBlocked(
                                                  id: bc['id']?.toString(),
                                                  clientId:
                                                      bc['oauth_client_id']
                                                          ?.toString(),
                                                  blocked: false,
                                                ),
                                                '已解封客户端 ${bc['label'] ?? bc['id']}',
                                              ),
                                    ),
                                  for (final bi in blockedIps)
                                    PrismButton(
                                      label: '解封 IP ${bi['ip']}',
                                      compact: true,
                                      variant: PrismBtnVariant.neutral,
                                      leading: Icon(
                                        Icons.lock_open_rounded,
                                        size: 14,
                                        color: c.danger,
                                      ),
                                      onPressed: _busy
                                          ? null
                                          : () => _runAction(
                                                () => widget.backend
                                                    .setConnectedClientBlocked(
                                                  ip: bi['ip']?.toString(),
                                                  blocked: false,
                                                ),
                                                '已解封 IP ${bi['ip']}',
                                              ),
                                    ),
                                ],
                              ),
                            ],
                          ],
                        ),
                      ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildClientTile(PrismPalette c, Map<String, dynamic> item) {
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
    final forceRo = item['force_read_only'] == true;
    final sseStreams = int.tryParse('${item['active_sse_streams'] ?? 0}') ?? 0;
    final reqCnt = int.tryParse('${item['request_count'] ?? 0}') ?? 0;
    final toolCnt = int.tryParse('${item['tool_call_count'] ?? 0}') ?? 0;
    final errCnt = int.tryParse('${item['error_count'] ?? 0}') ?? 0;
    final lastSeenMs = int.tryParse('${item['last_seen_at_ms'] ?? 0}') ?? 0;
    final lastTool = (item['last_tool'] ?? '').toString();
    final accessTokens =
        int.tryParse('${item['active_access_tokens'] ?? 0}') ?? 0;
    final refreshTokens =
        int.tryParse('${item['active_refresh_tokens'] ?? 0}') ?? 0;

    final statusColor = blocked
        ? c.danger
        : (online ? c.sage : c.meta);
    final statusLabel = blocked
        ? '已拉黑'
        : (online
            ? (sseStreams > 0 ? '在线 · $sseStreams 流' : '在线')
            : (accessTokens > 0 || refreshTokens > 0 ? '已授权' : '离线'));

    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Container(
                width: 34,
                height: 34,
                decoration: ShapeDecoration(
                  color: blocked
                      ? c.dangerBg
                      : (online ? c.sageBg : c.paper2),
                  shape: prismSuperellipse(11),
                ),
                alignment: Alignment.center,
                child: Icon(
                  _resolveClientIcon(name, ua),
                  size: 17,
                  color: statusColor,
                ),
              ),
              const SizedBox(width: 10),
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
                              weight: FontWeight.w600,
                              color: c.ink,
                            ),
                          ),
                        ),
                        const SizedBox(width: 8),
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
                        if (forceRo) ...[
                          const SizedBox(width: 6),
                          PrismPill(
                            text: '临时只读',
                            fg: c.clay,
                            bg: c.clay.withValues(alpha: 0.14),
                          ),
                        ],
                      ],
                    ),
                    const SizedBox(height: 3),
                    Wrap(
                      spacing: 6,
                      runSpacing: 4,
                      children: [
                        if (profileName.isNotEmpty)
                          PrismPill(text: profileName, bg: c.paper2),
                        PrismPill(text: authType, bg: c.paper2),
                        if (transport.isNotEmpty)
                          PrismPill(text: transport, bg: c.paper2),
                        if (proto.isNotEmpty)
                          PrismPill(text: 'MCP $proto', bg: c.paper2),
                        if (ip.isNotEmpty)
                          PrismPill(text: 'IP $ip', bg: c.paper2),
                      ],
                    ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          Text(
            '请求 $reqCnt · 工具调用 $toolCnt${errCnt > 0 ? ' · 异常 $errCnt' : ''}'
            '${lastTool.isNotEmpty ? ' · 最近工具: $lastTool' : ''}'
            '${lastSeenMs > 0 ? ' · 最近活跃: ${_formatRelativeTime(lastSeenMs)}' : ''}'
            '${(accessTokens + refreshTokens) > 0 ? ' · 令牌: $accessTokens 访问 / $refreshTokens 刷新' : ''}',
            style: monoStyle(c, size: 11.2, color: c.muted),
          ),
          if (host.isNotEmpty || oauthCid.isNotEmpty) ...[
            const SizedBox(height: 3),
            GestureDetector(
              onTap: () {
                final copyVal = oauthCid.isNotEmpty ? oauthCid : id;
                Clipboard.setData(ClipboardData(text: copyVal));
                widget.onToast('已复制客户端标识：$copyVal');
              },
              child: Text(
                '${host.isNotEmpty ? 'Host: $host  ' : ''}${oauthCid.isNotEmpty ? 'ClientID: $oauthCid' : 'ID: $id'}',
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: monoStyle(c, size: 10.8, color: c.meta),
              ),
            ),
          ],
          const SizedBox(height: 10),
          Wrap(
            spacing: 6,
            runSpacing: 6,
            children: [
              if (!blocked)
                PrismButton(
                  label: forceRo ? '恢复读写' : '只读锁定',
                  compact: true,
                  variant:
                      forceRo ? PrismBtnVariant.clay : PrismBtnVariant.neutral,
                  leading: Icon(
                    forceRo ? Icons.lock_open_rounded : Icons.lock_outline_rounded,
                    size: 14,
                  ),
                  onPressed: _busy
                      ? null
                      : () => _runAction(
                            () => widget.backend
                                .setConnectedClientReadOnly(id, !forceRo),
                            forceRo ? '已恢复客户端读写权限' : '已临时锁定客户端为只读模式',
                          ),
                ),
              if (online || sseStreams > 0)
                PrismButton(
                  label: '断开连接',
                  compact: true,
                  variant: PrismBtnVariant.neutral,
                  leading: const Icon(Icons.link_off_rounded, size: 14),
                  onPressed: _busy
                      ? null
                      : () => _runAction(
                            () => widget.backend.disconnectConnectedClient(id),
                            '已断开客户端 $name',
                          ),
                ),
              if (oauthCid.isNotEmpty && (accessTokens + refreshTokens) > 0)
                PrismButton(
                  label: '吊销授权',
                  compact: true,
                  variant: PrismBtnVariant.danger,
                  leading: const Icon(Icons.key_off_rounded, size: 14),
                  onPressed: _busy
                      ? null
                      : () => _runAction(
                            () => widget.backend
                                .revokeConnectedOAuthClient(oauthCid),
                            '已吊销 $name 的 OAuth 令牌',
                          ),
                ),
              PrismButton(
                label: blocked ? '解除拉黑' : '拉黑客户端',
                compact: true,
                variant:
                    blocked ? PrismBtnVariant.neutral : PrismBtnVariant.danger,
                leading: Icon(
                  blocked ? Icons.check_circle_outline_rounded : Icons.block_rounded,
                  size: 14,
                ),
                onPressed: _busy
                    ? null
                    : () async {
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
                      },
              ),
              if (ip.isNotEmpty &&
                  ip != '127.0.0.1' &&
                  ip != '::1' &&
                  ip != 'local' &&
                  !blocked)
                PrismButton(
                  label: '拦截 IP',
                  compact: true,
                  variant: PrismBtnVariant.ghost,
                  leading: const Icon(Icons.shield_outlined, size: 14),
                  onPressed: _busy
                      ? null
                      : () async {
                          final ok = await showPrismConfirmDialog(
                            context,
                            title: '按 IP 拉黑',
                            message: '确认拦截来源 IP $ip 的所有 MCP 连接与 OAuth 请求吗？',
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
                        },
                ),
            ],
          ),
        ],
      ),
    );
  }
}
