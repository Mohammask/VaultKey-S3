package com.vaultkey.s3.transport

import android.annotation.SuppressLint
import android.content.Context
import android.os.ParcelUuid
import com.vaultkey.s3.protocol.FrameCodec
import com.vaultkey.s3.protocol.FrameReassembler
import com.vaultkey.s3.protocol.ProtocolConstants
import com.vaultkey.s3.protocol.ProtocolFrame
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.buffer
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.mapNotNull
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.flow.onStart
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.concurrent.atomic.AtomicInteger
import no.nordicsemi.android.kotlin.ble.client.main.callback.ClientBleGatt
import no.nordicsemi.android.kotlin.ble.client.main.service.ClientBleGattCharacteristic
import no.nordicsemi.android.kotlin.ble.core.data.BleGattConnectOptions
import no.nordicsemi.android.kotlin.ble.core.data.BleWriteType
import no.nordicsemi.android.kotlin.ble.core.data.GattConnectionState
import no.nordicsemi.android.kotlin.ble.core.scanner.BleScanFilter
import no.nordicsemi.android.kotlin.ble.core.scanner.BleScanMode
import no.nordicsemi.android.kotlin.ble.core.scanner.BleScannerSettings
import no.nordicsemi.android.kotlin.ble.core.data.util.DataByteArray
import no.nordicsemi.android.kotlin.ble.core.scanner.FilteredServiceUuid
import no.nordicsemi.android.kotlin.ble.scanner.BleScanner

/**
 * BLE GATT transport built on NordicSemiconductor/Kotlin-BLE-Library (BSD-3-Clause).
 * Implements PROTOCOL.md Section 1.1 & Section 2 framing/chunking rules.
 */
class BleTransport(
    private val context: Context,
    private val deviceAddress: String,
    private val deviceName: String
) : DongleTransport {

    override val transportType: TransportType = TransportType.BLE

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val writeMutex = Mutex()
    private val reassembler = FrameReassembler()

    private val _connectionState = MutableStateFlow<ConnectionState>(ConnectionState.Disconnected)
    override val connectionState: StateFlow<ConnectionState> = _connectionState.asStateFlow()

    private val _incomingFrames = MutableSharedFlow<ProtocolFrame>(
        replay = 0,
        extraBufferCapacity = 64,
        onBufferOverflow = BufferOverflow.SUSPEND
    )
    override val incomingFrames: SharedFlow<ProtocolFrame> = _incomingFrames.asSharedFlow()

    private var gattClient: ClientBleGatt? = null
    private var rxCharacteristic: ClientBleGattCharacteristic? = null
    private var txCharacteristic: ClientBleGattCharacteristic? = null
    private var negotiatedMtuValue: Int = 23
    private var negotiatedPayloadChunkSize: Int = ProtocolConstants.BLE_MIN_CHUNK_SIZE
    private var notificationJob: Job? = null
    private var stateJob: Job? = null
    private val lastTxBytes = AtomicInteger(0)
    private val lastRxChunks = AtomicInteger(0)
    private val lastRxRawBytes = AtomicInteger(0)

    @SuppressLint("MissingPermission")
    override suspend fun connect() {
        disconnect()
        _connectionState.value = ConnectionState.Connecting(deviceName)
        try {
            withTimeout(CONNECT_TIMEOUT_MS) {
                val client = ClientBleGatt.connect(
                    context = context.applicationContext,
                    macAddress = deviceAddress,
                    scope = scope,
                    options = BleGattConnectOptions(autoConnect = false)
                )
                gattClient = client

                if (!client.isConnected) {
                    throw IllegalStateException("Failed to establish BLE GATT link with $deviceName")
                }

                // Request preferred 517-byte ATT MTU per PROTOCOL.md 1.1, but cap chunk size to 180B
                // to match NimBLE single-mbuf ACL packets cleanly without link-layer fragmentation.
                val negotiatedMtu = runCatching {
                    client.requestMtu(ProtocolConstants.BLE_PREFERRED_MTU)
                }.getOrElse { err ->
                    if (err is CancellationException) throw err
                    23
                }
                negotiatedMtuValue = negotiatedMtu
                negotiatedPayloadChunkSize = (negotiatedMtu - 3)
                    .coerceIn(ProtocolConstants.BLE_MIN_CHUNK_SIZE, MAX_BLE_CHUNK_BYTES)

                val services = client.discoverServices()
                val vaultService = services.findService(ProtocolConstants.BLE_SERVICE_UUID)
                    ?: throw IllegalStateException("VaultKey GATT service ${ProtocolConstants.BLE_SERVICE_UUID} not found")

                val rx = vaultService.findCharacteristic(ProtocolConstants.BLE_RX_CHAR_UUID)
                    ?: throw IllegalStateException("VaultKey RX characteristic not found")
                val tx = vaultService.findCharacteristic(ProtocolConstants.BLE_TX_CHAR_UUID)
                    ?: throw IllegalStateException("VaultKey TX characteristic not found")

                rxCharacteristic = rx
                txCharacteristic = tx
                reassembler.reset()

                // Observe TX notifications with an unlimited buffer so rapid multi-chunk frames never drop
                val notifyReady = CompletableDeferred<Unit>()
                notificationJob = tx.getNotifications()
                    .onStart { notifyReady.complete(Unit) }
                    .buffer(Channel.UNLIMITED)
                    .onEach { packet ->
                        lastRxChunks.incrementAndGet()
                        lastRxRawBytes.addAndGet(packet.value.size)
                        val frames = reassembler.feed(packet.value)
                        for (frame in frames) {
                            _incomingFrames.emit(frame)
                        }
                    }
                    .catch { err ->
                        _connectionState.value = ConnectionState.Error(
                            err.message ?: "BLE notification stream interrupted"
                        )
                    }
                    .launchIn(scope)
                notifyReady.await()
                // Allow CCCD enable write to finish before sending the first command frame
                delay(100L)

                stateJob = client.connectionStateWithStatus
                    .onEach { stateWithStatus ->
                        if (stateWithStatus?.state == GattConnectionState.STATE_DISCONNECTED) {
                            _connectionState.value = ConnectionState.Disconnected
                        }
                    }
                    .launchIn(scope)

                _connectionState.value = ConnectionState.Connected(
                    label = deviceName,
                    transportType = TransportType.BLE,
                    negotiatedMtu = negotiatedMtu
                )
            }
        } catch (e: TimeoutCancellationException) {
            cleanup()
            val msg = "Timed out connecting to $deviceName. Please try again."
            _connectionState.value = ConnectionState.Error(msg)
            throw IllegalStateException(msg, e)
        } catch (e: CancellationException) {
            cleanup()
            _connectionState.value = ConnectionState.Disconnected
            throw e
        } catch (e: Exception) {
            cleanup()
            _connectionState.value = ConnectionState.Error(e.message ?: "BLE connection failed")
            throw e
        }
    }

    override suspend fun disconnect() {
        cleanup()
        _connectionState.value = ConnectionState.Disconnected
    }

    @SuppressLint("MissingPermission")
    override suspend fun sendFrame(frame: ProtocolFrame) {
        val rx = rxCharacteristic ?: throw IllegalStateException("BLE RX characteristic not ready")
        val encoded = FrameCodec.encode(frame)
        lastTxBytes.set(encoded.size)
        val chunks = FrameCodec.chunk(encoded, negotiatedPayloadChunkSize)
        writeMutex.withLock {
            for (chunk in chunks) {
                rx.write(DataByteArray(chunk), BleWriteType.DEFAULT)
            }
        }
    }

    override fun resetRequestTelemetry() {
        lastTxBytes.set(0)
        lastRxChunks.set(0)
        lastRxRawBytes.set(0)
    }

    override fun debugSnapshot(): TransportDebugSnapshot {
        val (buffered, expected) = reassembler.peekProgress()
        return TransportDebugSnapshot(
            negotiatedMtu = negotiatedMtuValue,
            txBytes = lastTxBytes.get(),
            rxChunks = lastRxChunks.get(),
            rxRawBytes = lastRxRawBytes.get(),
            expectedFrameLen = expected,
            bufferedBytes = buffered,
            connected = (_connectionState.value is ConnectionState.Connected) && (gattClient?.isConnected == true)
        )
    }

    private fun cleanup() {
        notificationJob?.cancel()
        notificationJob = null
        stateJob?.cancel()
        stateJob = null
        val client = gattClient
        gattClient = null
        runCatching { client?.disconnect() }
        runCatching { client?.close() }
        rxCharacteristic = null
        txCharacteristic = null
        reassembler.reset()
        scope.coroutineContext.cancelChildren()
    }

    companion object {
        private const val CONNECT_TIMEOUT_MS = 15_000L
        private const val MAX_BLE_CHUNK_BYTES = 180

        /**
         * Scans for nearby BLE peripherals. By default filters strictly to VaultKey-S3 dongles
         * (advertising the PROTOCOL.md Service UUID or a name starting with "VaultKey") and
         * excludes unrelated bonded devices such as mice or laptops.
         */
        @SuppressLint("MissingPermission")
        fun scanVaultKeyDevices(
            context: Context,
            showAllDevices: Boolean = false
        ): Flow<DiscoveredBleDevice> {
            val scanner = BleScanner(context.applicationContext)
            val settings = BleScannerSettings(
                scanMode = BleScanMode.SCAN_MODE_LOW_LATENCY,
                includeStoredBondedDevices = false
            )
            val targetUuid = ParcelUuid(ProtocolConstants.BLE_SERVICE_UUID)
            val filters = if (showAllDevices) {
                emptyList()
            } else {
                listOf(BleScanFilter(serviceUuid = FilteredServiceUuid(targetUuid)))
            }
            return scanner.scan(filters = filters, settings = settings).mapNotNull { result ->
                val device = result.device
                val scanRecord = result.data?.scanRecord
                val advertisedName = scanRecord?.deviceName ?: device.name
                val matchesUuid = scanRecord?.serviceUuids?.any { it.uuid == ProtocolConstants.BLE_SERVICE_UUID } == true
                val matchesName = advertisedName?.startsWith("VaultKey", ignoreCase = true) == true
                if (!showAllDevices && !matchesUuid && !matchesName) {
                    return@mapNotNull null
                }
                DiscoveredBleDevice(
                    address = device.address,
                    name = advertisedName?.takeIf { it.isNotBlank() } ?: "BLE Device",
                    rssi = result.data?.rssi ?: -60
                )
            }
        }
    }
}
