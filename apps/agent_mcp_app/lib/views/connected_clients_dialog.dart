import 'package:flutter/material.dart';

import '../services/console_backend.dart';
import '../theme/prism_theme.dart';
import 'connected_clients_page.dart';

Future<void> showConnectedClientsDialog(
  BuildContext context, {
  required ConsoleBackend backend,
  required ValueChanged<String> onToast,
  VoidCallback? onChanged,
}) {
  return showPrismDialog<void>(
    context: context,
    builder: (ctx) {
      final c = PrismPalette.of(ctx);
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
            constraints: const BoxConstraints(maxWidth: 960, maxHeight: 740),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Padding(
                  padding: const EdgeInsets.fromLTRB(20, 14, 16, 12),
                  child: Row(
                    children: [
                      Expanded(
                        child: Text(
                          '客户端管理',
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
                Expanded(
                  child: ConnectedClientsPage(
                    backend: backend,
                    onToast: onToast,
                    onChanged: onChanged,
                    embeddedInDialog: true,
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
