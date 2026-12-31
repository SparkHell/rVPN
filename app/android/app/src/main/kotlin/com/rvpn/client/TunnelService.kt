package com.rvpn.client

import android.app.Activity
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import com.rvpn.client.core.RustVPNCore as Core
import java.util.concurrent.Executors

class TunnelService : VpnService() {
    companion object {
        private const val CHANNEL = "tunnel"
        private const val STOP = "com.rvpn.client.STOP"
        // One worker owns the Rust singleton, including shutdown between service instances.
        private val worker = Executors.newSingleThreadExecutor()
        // Lifecycle callbacks and Flutter channel commands run on the main thread.
        const val PERMISSION = 71
        private var owner: TunnelService? = null
        private var pending = "idle"
        @Volatile private var message = ""

        private fun reserve(state: String) {
            check(owner == null && pending == "idle") { "请等待当前操作完成或先断开连接" }
            pending = state
            message = ""
        }

        fun beginImport() = reserve("importing")
        fun endImport() { pending = "idle" }

        fun request(activity: Activity) {
            reserve("authorizing")
            try {
                val consent = VpnService.prepare(activity)
                if (consent == null) onPermission(activity, true)
                else activity.startActivityForResult(consent, PERMISSION)
            } catch (e: Exception) {
                pending = "idle"
                throw e
            }
        }

        fun onPermission(activity: Activity, granted: Boolean) {
            if (pending != "authorizing") return
            if (!granted) {
                pending = "idle"
                message = "未授予 VPN 权限"
                return
            }
            pending = "starting"
            try {
                activity.startForegroundService(Intent(activity, TunnelService::class.java))
            } catch (e: Exception) {
                pending = "idle"
                message = e.message ?: "服务启动失败"
            }
        }

        fun cancel() {
            if (pending == "starting") pending = "stopping"
            owner?.stopping = true
        }

        fun snapshot(): Map<String, Any> {
            val active = owner
            return mapOf(
                "state" to (if (active?.stopping == true) "stopping" else active?.phase ?: pending),
                "ip" to (active?.ip ?: ""), "message" to message,
                "up" to (active?.up ?: 0L), "down" to (active?.down ?: 0L)
            )
        }
    }

    @Volatile private var stopping = false
    @Volatile private var phase = "connecting"
    @Volatile private var ip = ""
    @Volatile private var up = 0L
    @Volatile private var down = 0L

    private fun notification(text: String): Notification {
        val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), flags)
        val stop = PendingIntent.getService(this, 1, Intent(this, TunnelService::class.java).setAction(STOP), flags)
        return Notification.Builder(this, CHANNEL).setSmallIcon(R.drawable.ic_tunnel)
            .setContentTitle("rVPN").setContentText(text).setOngoing(true)
            .setContentIntent(open).setOnlyAlertOnce(true)
            .addAction(Notification.Action.Builder(null, "断开", stop).build()).build()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == STOP) {
            if (owner === this) stopping = true else stopSelf()
            return START_NOT_STICKY
        }
        if (owner != null) return START_NOT_STICKY
        if (pending != "starting") {
            if (pending == "stopping") pending = "idle"
            stopSelf(startId)
            return START_NOT_STICKY
        }
        pending = "idle"
        val manager = getSystemService(NotificationManager::class.java)
        try {
            manager.createNotificationChannel(NotificationChannel(CHANNEL, "VPN 连接", NotificationManager.IMPORTANCE_LOW))
            startForeground(1, notification("正在连接"))
        } catch (e: RuntimeException) {
            message = e.message ?: "无法启动前台服务"
            stopSelf(startId)
            return START_NOT_STICKY
        }
        stopping = false
        phase = "connecting"
        ip = ""
        up = 0
        down = 0
        owner = this
        worker.execute {
            try {
                val profile = Profiles.load(this)
                    ?: error("请先导入服务器")
                Core.rvpnInitialize()
                try {
                    check(Core.rvpnTunCreate(profile) == 0) { Core.rvpnLastError() ?: "创建隧道失败" }
                    if (stopping) return@execute
                    check(Core.rvpnTunStart() == 0) { Core.rvpnLastError() ?: "启动失败" }
                    relay(manager)
                } finally {
                    Core.rvpnTunDestroy()
                }
            } catch (e: Exception) {
                if (!stopping) message = e.message ?: "连接失败"
            } catch (e: LinkageError) {
                message = "无法加载 Android 核心"
            } finally {
                mainHandler.post {
                    if (owner === this) {
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        owner = null
                        stopSelf()
                    }
                }
            }
        }
        return START_NOT_STICKY
    }

    private val mainHandler = android.os.Handler(android.os.Looper.getMainLooper())

    override fun onRevoke() { stopping = true }
    override fun onDestroy() {
        stopping = true
        super.onDestroy()
    }

    private fun establishTunnel(address: String, mtu: Int, dns: String): ParcelFileDescriptor {
        val builder = Builder().setSession("rVPN").setMtu(mtu).setBlocking(false)
            .addAddress(address, 32).addRoute("0.0.0.0", 0)
            // Keep the Rust upstream connection outside its own TUN, including reconnects.
            .addDisallowedApplication(packageName)
        for (server in dns.split(',').filter { it.isNotEmpty() }) builder.addDnsServer(server)
        return builder.establish() ?: error("无法建立 VPN，请重新授权")
    }

    private fun relay(manager: NotificationManager) {
        val bytes = ByteArray(65535)
        val input = StructPollfd().apply { events = OsConstants.POLLIN.toShort() }
        val pollSet = arrayOf(input)
        var waitMs = 0
        var tun: ParcelFileDescriptor? = null
        var settings = ""
        var nextCheck = 0L
        val deadline = SystemClock.elapsedRealtime() + 30000
        try {
            while (!stopping) {
                val now = SystemClock.elapsedRealtime()
                if (now >= nextCheck) {
                    nextCheck = now + 250
                    if (Core.rvpnTunGetState() != 3) {
                        if (tun == null && now >= deadline) error("连接超时，请检查服务器地址和授权")
                        // Keep the interface installed during reconnects to avoid bypassing the VPN.
                        if (tun != null && phase != "reconnecting") {
                            phase = "reconnecting"
                            manager.notify(1, notification("正在重新连接"))
                        }
                        Thread.sleep(250)
                        continue
                    }
                    val address = Core.rvpnTunGetIp()
                    val mtu = Core.rvpnTunGetMtu()
                    val dns = Core.rvpnTunGetDns()
                    val current = "$address/$mtu/$dns"
                    if (settings != current) {
                        val old = tun
                        tun = establishTunnel(address, mtu, dns)
                        input.fd = tun.fileDescriptor
                        old?.close()
                        ip = address
                        settings = current
                    }
                    if (phase != "connected") {
                        phase = "connected"
                        manager.notify(1, notification("已连接 · $ip"))
                    }
                }
                // Wait for uplink readiness instead of throwing EAGAIN on every idle read.
                // Rust queues downlink packets separately, so bound the wait even on an idle TUN.
                val fd = tun?.fileDescriptor ?: continue
                val readable = try {
                    Os.poll(pollSet, waitMs) > 0
                } catch (e: ErrnoException) {
                    if (e.errno != OsConstants.EINTR) throw e
                    continue
                }
                if (readable) {
                    check(input.revents.toInt() and OsConstants.POLLIN != 0) { "VPN 接口已关闭" }
                    val n = try {
                        Os.read(fd, bytes, 0, bytes.size)
                    } catch (e: ErrnoException) {
                        if (e.errno != OsConstants.EAGAIN && e.errno != OsConstants.EINTR) throw e
                        continue
                    }
                    check(n > 0) { "VPN 接口已关闭" }
                    when (Core.rvpnTunWritePacketPrefix(bytes, n)) {
                        0 -> up += n
                        -2 -> Unit // Rust queue full, drop this IP packet.
                        else -> error("发送数据失败")
                    }
                }
                val count = Core.rvpnTunReadPacket(bytes)
                if (count > 0) {
                    try {
                        if (Os.write(fd, bytes, 0, count) == count) down += count
                    } catch (e: ErrnoException) {
                        if (e.errno != OsConstants.EAGAIN) throw e
                    }
                } else if (count != -3) error("接收数据失败")
                waitMs = if (readable || count > 0) 0 else 5
            }
        } finally {
            tun?.close()
        }
    }
}
