package com.vaultkey.s3.protocol

import java.io.ByteArrayOutputStream

/**
 * Framed packet defined in PROTOCOL.md Section 2:
 * [Magic 2B: 0x56, 0x4B] [Flags 1B] [Seq 1B] [Length 2B LE] [Payload N B]
 */
data class ProtocolFrame(
    val flags: Byte,
    val seq: UByte,
    val payload: ByteArray
) {
    val isEncrypted: Boolean
        get() = (flags.toInt() and ProtocolConstants.FLAG_ENCRYPTED.toInt()) != 0

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ProtocolFrame) return false
        return flags == other.flags && seq == other.seq && payload.contentEquals(other.payload)
    }

    override fun hashCode(): Int {
        var result = flags.toInt()
        result = 31 * result + seq.hashCode()
        result = 31 * result + payload.contentHashCode()
        return result
    }
}

object FrameCodec {
    fun encode(frame: ProtocolFrame): ByteArray {
        val len = frame.payload.size
        require(len in 0..ProtocolConstants.MAX_PAYLOAD_SIZE) {
            "Payload length $len exceeds protocol maximum of ${ProtocolConstants.MAX_PAYLOAD_SIZE} bytes"
        }
        val out = ByteArray(ProtocolConstants.FRAME_HEADER_SIZE + len)
        out[0] = ProtocolConstants.FRAME_MAGIC_0
        out[1] = ProtocolConstants.FRAME_MAGIC_1
        out[2] = frame.flags
        out[3] = frame.seq.toByte()
        out[4] = (len and 0xFF).toByte()
        out[5] = ((len ushr 8) and 0xFF).toByte()
        System.arraycopy(frame.payload, 0, out, ProtocolConstants.FRAME_HEADER_SIZE, len)
        return out
    }

    fun chunk(data: ByteArray, maxChunkSize: Int): List<ByteArray> {
        require(maxChunkSize > 0) { "Chunk size must be positive" }
        if (data.isEmpty()) return emptyList()
        val chunks = ArrayList<ByteArray>((data.size + maxChunkSize - 1) / maxChunkSize)
        var offset = 0
        while (offset < data.size) {
            val end = minOf(offset + maxChunkSize, data.size)
            chunks.add(data.copyOfRange(offset, end))
            offset = end
        }
        return chunks
    }
}

/**
 * Stateful stream reassembler that collects arbitrary transport chunks (BLE MTU slices or 64-byte
 * USB bulk packets) and emits complete [ProtocolFrame] instances.
 */
class FrameReassembler {
    private val lock = Any()
    private val buffer = ByteArrayOutputStream()

    fun reset() {
        synchronized(lock) {
            buffer.reset()
        }
    }

    /**
     * Returns (bufferedBytes, expectedFrameLen) for debug wire telemetry without mutating state.
     * expectedFrameLen is 0 when no complete 6-byte header is currently buffered.
     */
    fun peekProgress(): Pair<Int, Int> {
        synchronized(lock) {
            val raw = buffer.toByteArray()
            if (raw.isEmpty()) return 0 to 0
            val magicIdx = findMagic(raw, 0)
            if (magicIdx < 0) return raw.size to 0
            val remaining = raw.size - magicIdx
            if (remaining < ProtocolConstants.FRAME_HEADER_SIZE) {
                return remaining to 0
            }
            val length = (raw[magicIdx + 4].toInt() and 0xFF) or
                ((raw[magicIdx + 5].toInt() and 0xFF) shl 8)
            val expected = if (length in 0..ProtocolConstants.MAX_PAYLOAD_SIZE) {
                ProtocolConstants.FRAME_HEADER_SIZE + length
            } else {
                0
            }
            return remaining to expected
        }
    }

    fun feed(chunk: ByteArray): List<ProtocolFrame> {
        if (chunk.isEmpty()) return emptyList()
        synchronized(lock) {
            buffer.write(chunk)
            val raw = buffer.toByteArray()
            val frames = mutableListOf<ProtocolFrame>()
            var cursor = 0

            while (cursor < raw.size) {
                // Find magic header 0x56 0x4B ("VK")
                val magicIndex = findMagic(raw, cursor)
                if (magicIndex < 0) {
                    // Keep last byte only if it could be the first magic byte
                    cursor = if (raw.isNotEmpty() && raw[raw.size - 1] == ProtocolConstants.FRAME_MAGIC_0) {
                        raw.size - 1
                    } else {
                        raw.size
                    }
                    break
                }
                cursor = magicIndex

                // Need full 6-byte header
                if (raw.size - cursor < ProtocolConstants.FRAME_HEADER_SIZE) {
                    break
                }

                val flags = raw[cursor + 2]
                val seq = raw[cursor + 3].toUByte()
                val length = (raw[cursor + 4].toInt() and 0xFF) or
                    ((raw[cursor + 5].toInt() and 0xFF) shl 8)

                if (length > ProtocolConstants.MAX_PAYLOAD_SIZE) {
                    // Corrupted length; skip past this false magic match and continue resyncing
                    cursor += 2
                    continue
                }

                val totalFrameBytes = ProtocolConstants.FRAME_HEADER_SIZE + length
                if (raw.size - cursor < totalFrameBytes) {
                    // Incomplete payload; wait for more transport chunks
                    break
                }

                val payload = raw.copyOfRange(
                    cursor + ProtocolConstants.FRAME_HEADER_SIZE,
                    cursor + totalFrameBytes
                )
                frames.add(ProtocolFrame(flags = flags, seq = seq, payload = payload))
                cursor += totalFrameBytes
            }

            buffer.reset()
            if (cursor < raw.size) {
                buffer.write(raw, cursor, raw.size - cursor)
            }
            return frames
        }
    }

    private fun findMagic(data: ByteArray, startIndex: Int): Int {
        var i = startIndex
        while (i <= data.size - 2) {
            if (data[i] == ProtocolConstants.FRAME_MAGIC_0 &&
                data[i + 1] == ProtocolConstants.FRAME_MAGIC_1
            ) {
                return i
            }
            i++
        }
        return -1
    }
}
