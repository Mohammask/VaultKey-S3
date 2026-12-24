package com.vaultkey.s3.transport

object DebugMockFactory {
    fun create(initialUninitialized: Boolean = false): DongleTransport =
        error("Virtual mock dongle is disabled in release builds.")
}
