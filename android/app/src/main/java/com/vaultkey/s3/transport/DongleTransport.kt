package com.vaultkey.s3.transport

import com.vaultkey.s3.protocol.ProtocolFrame
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow

enum class TransportType(val displayName: String) {
    BLE("Bluetooth LE"),
    USB_OTG("USB-OTG Bulk"),
    DEBUG_MOCK("Virtual Dongle (Debug)")
}

sealed class ConnectionState {
    data object Disconnected : ConnectionState()
    data class Connecting(val label: String) : ConnectionState()
    data class Connected(val label: String, val transportType: TransportType, val negotiatedMtu: Int) : ConnectionState()
    data class Error(val message: String) : ConnectionState()
}

data class DiscoveredBleDevice(
    val address: String,
    val name: String,
    val rssi: Int
)

data class TransportDebugSnapshot(
    val negotiatedMtu: Int = 0,
    val txBytes: Int = 0,
    val rxChunks: Int = 0,
    val rxRawBytes: Int = 0,
    val expectedFrameLen: Int = 0,
    val bufferedBytes: Int = 0,
    val connected: Boolean = false
)

/**
 * Unified transport abstraction shared across BLE GATT, USB-OTG Vendor Bulk, and debug-only Mock.
 */
interface DongleTransport {
    val transportType: TransportType
    val connectionState: StateFlow<ConnectionState>
    val incomingFrames: SharedFlow<ProtocolFrame>

    suspend fun connect()
    suspend fun disconnect()
    suspend fun sendFrame(frame: ProtocolFrame)

    fun resetRequestTelemetry() {}
    fun debugSnapshot(): TransportDebugSnapshot? = null
}
