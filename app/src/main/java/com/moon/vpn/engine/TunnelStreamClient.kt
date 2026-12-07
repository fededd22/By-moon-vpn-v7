package com.moon.vpn.engine

interface TunnelStreamClient {
    fun sendBinary(data: ByteArray, offset: Int = 0, length: Int = data.size)
    fun readBinary(): ByteArray?
    fun close()
}
