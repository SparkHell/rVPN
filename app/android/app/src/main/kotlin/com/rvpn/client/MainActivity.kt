package com.rvpn.client

import android.content.Intent
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterActivity() {
    override fun configureFlutterEngine(engine: FlutterEngine) {
        super.configureFlutterEngine(engine)
        MethodChannel(engine.dartExecutor.binaryMessenger, "rvpn/control").setMethodCallHandler { call, result ->
            try {
                when (call.method) {
                    "status" -> Profiles.status(applicationContext, result)
                    "import" -> Profiles.replace(applicationContext, call.arguments as String, result)
                    "connect" -> {
                        check(Profiles.configured()) { "请先导入服务器" }
                        TunnelService.request(this)
                        result.success(null)
                    }
                    "stop" -> {
                        TunnelService.cancel()
                        result.success(null)
                    }
                    else -> result.notImplemented()
                }
            } catch (e: Exception) {
                result.error("vpn", e.message, null)
            }
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == TunnelService.PERMISSION) {
            TunnelService.onPermission(this, resultCode == RESULT_OK)
        }
    }
}
