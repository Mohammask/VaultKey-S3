package com.vaultkey.s3.transport

object DebugMockFactory {
    fun create(initialUninitialized: Boolean = false): DongleTransport =
        MockDongleTransport(initialUninitialized = initialUninitialized)
}
