import 'dart:async';
import 'dart:math' as math;
import 'package:flutter/foundation.dart' show mapEquals;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

void main() => runApp(const RvpnApp());

const mint = Color(0xff89efc8);
const ink = Color(0xff0c191c);
const muted = Color(0xffa1b5b6);
const panel = Color(0xff17282c);

class RvpnApp extends StatelessWidget {
  const RvpnApp({super.key});
  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'rVPN',
    debugShowCheckedModeBanner: false,
    theme: ThemeData.dark().copyWith(
      scaffoldBackgroundColor: ink,
      colorScheme: const ColorScheme.dark(
        primary: mint,
        surface: panel,
        onPrimary: ink,
      ),
    ),
    home: const Dashboard(),
  );
}

class Dashboard extends StatefulWidget {
  const Dashboard({super.key});
  @override
  State<Dashboard> createState() => _DashboardState();
}

class _DashboardState extends State<Dashboard> with WidgetsBindingObserver {
  static const channel = MethodChannel('rvpn/control');
  Map<String, dynamic> data = {};
  Timer? timer;
  String error = '';
  String statusError = '';
  bool busy = false;
  bool polling = false;
  int revision = 0;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    didChangeAppLifecycleState(AppLifecycleState.resumed);
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    timer?.cancel();
    revision++;
    if (state == AppLifecycleState.resumed) {
      refresh();
      timer = Timer.periodic(const Duration(seconds: 1), (_) {
        if (!busy && !polling) refresh();
      });
    }
  }

  @override
  void dispose() {
    timer?.cancel();
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  Future<void> refresh() async {
    if (!mounted) return;
    final request = ++revision;
    polling = true;
    try {
      final status = await channel.invokeMapMethod<String, dynamic>('status');
      if (!mounted || request != revision || status == null) return;
      if (statusError.isNotEmpty || !mapEquals(data, status)) {
        setState(() {
          data = status;
          statusError = '';
        });
      }
    } on PlatformException catch (e) {
      if (mounted && request == revision) {
        setState(() => statusError = e.message ?? '无法读取 VPN 状态');
      }
    } finally {
      if (request == revision) polling = false;
    }
  }

  Future<void> command(String name, [String? link]) async {
    if (!mounted || busy) return;
    setState(() {
      busy = true;
      error = '';
    });
    try {
      await channel.invokeMethod<void>(name, link);
      await refresh();
    } on PlatformException catch (e) {
      if (mounted) setState(() => error = e.message ?? '操作失败');
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> importLink() async {
    final link = await showModalBottomSheet<String>(
      context: context,
      isScrollControlled: true,
      useSafeArea: true,
      builder: (_) => const ImportSheet(),
    );
    if (link != null && mounted) await command('import', link);
  }

  String amount(int bytes) {
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    double value = bytes.toDouble();
    int i = 0;
    while (value >= 1024 && i < units.length - 1) {
      value /= 1024;
      i++;
    }
    return '${value.toStringAsFixed(i == 0 ? 0 : 1)} ${units[i]}';
  }

  Widget traffic(IconData icon, String label, int bytes) => Expanded(
    child: Column(
      children: [
        Row(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            Icon(icon, size: 17, color: mint),
            const SizedBox(width: 5),
            Text(label, style: const TextStyle(color: muted)),
          ],
        ),
        const SizedBox(height: 5),
        Text(
          amount(bytes),
          style: const TextStyle(
            fontSize: 21,
            fontWeight: FontWeight.w600,
            fontFeatures: [FontFeature.tabularFigures()],
          ),
        ),
      ],
    ),
  );
  @override
  Widget build(BuildContext context) {
    final state = data['state'] ?? 'idle';
    final active = state != 'idle';
    final connected = state == 'connected';
    final address = data['address'] as String? ?? '';
    final ready = address.isNotEmpty;
    final server = Uri.parse(address);
    final message = statusError.isNotEmpty
        ? statusError
        : error.isEmpty
        ? data['message'] ?? ''
        : error;
    final waiting = const {
      'authorizing',
      'importing',
      'stopping',
    }.contains(state);
    final title = const {
      'idle': '未连接',
      'authorizing': '等待 VPN 授权',
      'starting': '正在启动',
      'importing': '正在导入',
      'connecting': '正在连接',
      'connected': '已连接',
      'reconnecting': '正在重连',
      'stopping': '正在断开',
    }[state];
    final action = waiting
        ? '请稍候'
        : active
        ? '断开连接'
        : ready
        ? '连接'
        : '导入服务器';
    return Scaffold(
      body: SafeArea(
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 520),
            child: ListView(
              padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 22),
              children: [
                Row(
                  children: [
                    const Icon(Icons.shield_outlined, color: mint, size: 30),
                    const SizedBox(width: 8),
                    const Text(
                      'rVPN',
                      style: TextStyle(
                        fontWeight: FontWeight.w800,
                        fontSize: 26,
                        letterSpacing: -1,
                      ),
                    ),
                    const Spacer(),
                    IconButton(
                      tooltip: '导入链接',
                      onPressed: active || busy ? null : importLink,
                      icon: const Icon(Icons.add_link_rounded),
                    ),
                  ],
                ),
                const SizedBox(height: 24),
                Center(
                  child: CustomPaint(
                    painter: Dial(connected),
                    child: SizedBox.square(
                      dimension: 228,
                      child: Center(
                        child: FilledButton(
                          style: FilledButton.styleFrom(
                            shape: const CircleBorder(),
                            fixedSize: const Size.square(142),
                            backgroundColor: connected ? mint : panel,
                            foregroundColor: connected ? ink : mint,
                            side: const BorderSide(color: mint),
                          ),
                          onPressed: busy || data.isEmpty || waiting
                              ? null
                              : () => active
                                    ? command('stop')
                                    : ready
                                    ? command('connect')
                                    : importLink(),
                          child: Column(
                            mainAxisSize: MainAxisSize.min,
                            children: [
                              Icon(
                                ready
                                    ? Icons.power_settings_new_rounded
                                    : Icons.add_rounded,
                                size: 43,
                              ),
                              const SizedBox(height: 6),
                              Text(
                                action,
                                style: const TextStyle(
                                  fontWeight: FontWeight.bold,
                                ),
                              ),
                            ],
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
                Text(
                  title ?? '',
                  textAlign: TextAlign.center,
                  style: const TextStyle(
                    fontSize: 26,
                    fontWeight: FontWeight.bold,
                  ),
                ),
                const SizedBox(height: 6),
                Text(
                  connected
                      ? '隧道 IP  ·  ${data['ip']}'
                      : ready
                      ? 'IPv4 全局隧道'
                      : '请从可信来源获取部署链接',
                  textAlign: TextAlign.center,
                  style: const TextStyle(color: muted),
                ),
                if (message != '')
                  Padding(
                    padding: const EdgeInsets.only(top: 14),
                    child: Text(
                      message,
                      style: const TextStyle(color: Color(0xffffad94)),
                      textAlign: TextAlign.center,
                    ),
                  ),
                const SizedBox(height: 30),
                Row(
                  children: [
                    traffic(Icons.south_rounded, '本次下载', data['down'] ?? 0),
                    const SizedBox(height: 36, child: VerticalDivider()),
                    traffic(Icons.north_rounded, '本次上传', data['up'] ?? 0),
                  ],
                ),
                const SizedBox(height: 32),
                Material(
                  color: panel,
                  borderRadius: BorderRadius.circular(20),
                  clipBehavior: Clip.antiAlias,
                  child: Column(
                    children: [
                      ListTile(
                        contentPadding: const EdgeInsets.symmetric(
                          horizontal: 20,
                          vertical: 6,
                        ),
                        leading: const Icon(Icons.dns_outlined, color: mint),
                        title: Text(
                          ready ? server.host : '未配置服务器',
                          overflow: TextOverflow.ellipsis,
                        ),
                        subtitle: Text(
                          ready
                              ? 'WSS  ·  ${server.hasPort ? server.port : 443}'
                              : '粘贴 rVPN:// 链接',
                          style: const TextStyle(color: muted),
                        ),
                        trailing: active
                            ? null
                            : const Icon(Icons.chevron_right),
                        onTap: active || busy ? null : importLink,
                      ),
                      if (ready) ...[
                        const Divider(height: 1, indent: 20, endIndent: 20),
                        ListTile(
                          contentPadding: const EdgeInsets.symmetric(
                            horizontal: 20,
                            vertical: 6,
                          ),
                          leading: const Icon(Icons.key_rounded, color: mint),
                          title: const Text('客户端公钥'),
                          subtitle: Text(
                            data['publicKey'],
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                          ),
                          trailing: const Icon(Icons.copy_outlined, size: 20),
                          onTap: () async {
                            await Clipboard.setData(
                              ClipboardData(text: data['publicKey']),
                            );
                            if (context.mounted) {
                              ScaffoldMessenger.of(context).showSnackBar(
                                const SnackBar(content: Text('已复制客户端公钥')),
                              );
                            }
                          },
                        ),
                      ],
                    ],
                  ),
                ),
                if (ready)
                  Padding(
                    padding: const EdgeInsets.only(top: 16),
                    child: SelectableText(
                      "服务器指纹\n${data['pin']}",
                      style: const TextStyle(
                        color: muted,
                        fontSize: 13,
                        height: 1.6,
                      ),
                    ),
                  ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class Dial extends CustomPainter {
  final bool active;
  Dial(this.active);
  @override
  void paint(Canvas canvas, Size size) {
    final center = size.center(Offset.zero);
    final paint = Paint()
      ..strokeWidth = 1.5
      ..strokeCap = StrokeCap.round;
    for (int i = 0; i < 80; i++) {
      final direction = Offset.fromDirection(i * math.pi / 40);
      paint.color = active || i % 10 == 0 ? mint : const Color(0xff375456);
      canvas.drawLine(
        center + direction * 86,
        center + direction * (i % 10 == 0 ? 101 : 92),
        paint,
      );
    }
  }

  @override
  bool shouldRepaint(Dial old) => old.active != active;
}

class ImportSheet extends StatefulWidget {
  const ImportSheet({super.key});
  @override
  State<ImportSheet> createState() => _ImportSheetState();
}

class _ImportSheetState extends State<ImportSheet> {
  String value = '';
  @override
  Widget build(BuildContext context) => SingleChildScrollView(
    padding: EdgeInsets.fromLTRB(
      24,
      28,
      24,
      32 + MediaQuery.viewInsetsOf(context).bottom,
    ),
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        const Text(
          '导入服务器',
          style: TextStyle(fontWeight: FontWeight.bold, fontSize: 22),
        ),
        const SizedBox(height: 8),
        const Text('新链接将替换当前服务器，保留本机身份。', style: TextStyle(color: muted)),
        const SizedBox(height: 20),
        TextField(
          autofocus: true,
          maxLines: 4,
          maxLength: 8199,
          autocorrect: false,
          enableSuggestions: false,
          decoration: const InputDecoration(
            hintText: 'rVPN://…',
            border: OutlineInputBorder(),
          ),
          onChanged: (s) => setState(() => value = s.trim()),
        ),
        const SizedBox(height: 12),
        FilledButton(
          onPressed: value.isEmpty ? null : () => Navigator.pop(context, value),
          child: const Text('校验并导入'),
        ),
      ],
    ),
  );
}
