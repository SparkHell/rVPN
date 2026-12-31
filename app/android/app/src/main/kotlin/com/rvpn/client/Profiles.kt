package com.rvpn.client

import android.content.Context
import android.os.Handler
import android.os.Looper
import com.rvpn.client.core.RustVPNCore
import io.flutter.plugin.common.MethodChannel
import org.json.JSONObject
import java.io.File
import java.util.concurrent.Executors

object Profiles {
    private val io = Executors.newSingleThreadExecutor()
    private val main = Handler(Looper.getMainLooper())
    // Main-thread cache. Never send local key paths across the Flutter channel.
    private var summary: Map<String, String>? = null

    fun configured() = !summary?.get("address").isNullOrEmpty()

    fun load(context: Context): String? {
        val file = File(context.noBackupFilesDir, "profile.json")
        if (file.exists()) return file.readText()
        return context.getSharedPreferences("vpn", Context.MODE_PRIVATE).getString("profile", null)
    }

    private fun describe(json: String?): Map<String, String> {
        val profile = JSONObject(json ?: "{}")
        return mapOf(
            "address" to profile.optString("serverAddress"),
            "publicKey" to profile.optString("clientPublicKey"),
            "pin" to profile.optString("serverIdentityPin")
        )
    }

    fun status(context: Context, result: MethodChannel.Result) {
        summary?.let {
            result.success(TunnelService.snapshot() + it)
            return
        }
        io.execute {
            try {
                val profile = describe(load(context))
                main.post {
                    summary = profile
                    result.success(TunnelService.snapshot() + profile)
                }
            } catch (e: Exception) {
                main.post { result.error("profile", "无法读取服务器配置", null) }
            }
        }
    }

    fun replace(context: Context, link: String, result: MethodChannel.Result) {
        TunnelService.beginImport()
        io.execute {
            val profile = try {
                val json = RustVPNCore.prepareProfile(link, context.noBackupFilesDir.path)
                    ?: error(RustVPNCore.rvpnLastError() ?: "链接格式错误")
                describe(json)
            } catch (e: LinkageError) {
                main.post { failed(result, "设备缺少兼容的 rVPN 核心") }
                return@execute
            } catch (e: Exception) {
                main.post { failed(result, e.message ?: "导入失败") }
                return@execute
            }
            main.post {
                summary = profile
                TunnelService.endImport()
                result.success(null)
            }
        }
    }

    private fun failed(result: MethodChannel.Result, message: String) {
        TunnelService.endImport()
        result.error("profile", message, null)
    }
}
