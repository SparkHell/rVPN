import 'package:client/main.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  const channel = MethodChannel('rvpn/control');
  testWidgets('import, connect, restore service state and disconnect', (
    tester,
  ) async {
    final status = <String, dynamic>{'state': 'idle', 'address': ''};
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(channel, (call) async {
      switch (call.method) {
        case 'status':
          return status;
        case 'import':
          expect(call.arguments, 'rVPN://test');
          status.addAll({
            'address': 'wss://server.example/edge',
            'pin': 'ik:1:test',
            'publicKey': 'test',
          });
        case 'connect':
          status['state'] = 'connecting';
        case 'stop':
          status['state'] = 'idle';
        default:
          fail('Unexpected method');
      }
      return null;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    await tester.pumpWidget(const RvpnApp());
    await tester.pumpAndSettle();
    await tester.tap(find.text('导入服务器'));
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextField), 'rVPN://test');
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('校验并导入'));
    await tester.tap(find.text('校验并导入'));
    await tester.pumpAndSettle();
    expect(find.text('server.example'), findsOneWidget);
    await tester.tap(find.text('连接'));
    await tester.pumpAndSettle();
    expect(find.text('正在连接'), findsOneWidget);
    status.addAll({'state': 'connected', 'ip': '10.1.0.5', 'down': 2048});
    await tester.pump(const Duration(seconds: 1));
    await tester.pumpAndSettle();
    expect(find.text('已连接'), findsOneWidget);
    expect(find.text('2.0 KB'), findsOneWidget);
    await tester.tap(find.text('断开连接'));
    await tester.pumpAndSettle();
    expect(find.text('未连接'), findsOneWidget);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('failed import keeps previous server on a narrow phone', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(320, 640);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'import') {
        throw PlatformException(code: 'vpn', message: '无效的部署链接');
      }
      return {
        'state': 'idle',
        'address': 'wss://node.example/edge',
        'pin': 'ik:1:test',
        'publicKey': 'example',
      };
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    await tester.pumpWidget(const RvpnApp());
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('导入链接'));
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextField), 'rVPN://bad');
    await tester.pumpAndSettle();
    await tester.tap(find.text('校验并导入'));
    await tester.pumpAndSettle();
    expect(find.text('无效的部署链接'), findsOneWidget);
    expect(find.text('node.example'), findsOneWidget);
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets(
    'authorization prevents duplicate starts and status errors recover',
    (tester) async {
      final messenger = tester.binding.defaultBinaryMessenger;
      int reads = 0;
      messenger.setMockMethodCallHandler(channel, (call) async {
        expect(call.method, 'status');
        reads++;
        if (reads == 2) throw PlatformException(code: 'vpn', message: '服务暂不可用');
        return {
          'state': reads == 1 ? 'authorizing' : 'idle',
          'address': 'wss://node.example/edge',
          'pin': 'ik:1:test',
          'publicKey': 'example',
          'message': reads > 2 ? '未授予 VPN 权限' : '',
        };
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      await tester.pumpWidget(const RvpnApp());
      await tester.pumpAndSettle();
      expect(find.text('等待 VPN 授权'), findsOneWidget);
      expect(
        tester.widget<FilledButton>(find.byType(FilledButton)).onPressed,
        isNull,
      );
      await tester.pump(const Duration(seconds: 1));
      await tester.pumpAndSettle();
      expect(find.text('服务暂不可用'), findsOneWidget);
      await tester.pump(const Duration(seconds: 1));
      await tester.pumpAndSettle();
      expect(find.text('服务暂不可用'), findsNothing);
      expect(find.text('未授予 VPN 权限'), findsOneWidget);
      expect(find.text('连接'), findsOneWidget);
      await tester.pumpWidget(const SizedBox());
    },
  );
}
