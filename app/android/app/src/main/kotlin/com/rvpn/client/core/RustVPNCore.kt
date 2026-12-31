package com.rvpn.client.core

object RustVPNCore {
    init { System.loadLibrary("rvpn_mobile") }
    external fun prepareProfile(link: String, directory: String): String?
    external fun rvpnInitialize(): Int
    external fun rvpnTunCreate(json: String): Int
    external fun rvpnTunStart(): Int
    external fun rvpnLastError(): String?
    external fun rvpnTunGetState(): Int
    external fun rvpnTunGetIp(): String
    external fun rvpnTunGetDns(): String
    external fun rvpnTunGetMtu(): Int
    external fun rvpnTunReadPacket(bytes: ByteArray): Int
    external fun rvpnTunWritePacketPrefix(bytes: ByteArray, length: Int): Int
    external fun rvpnTunDestroy()
}
