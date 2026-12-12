package com.cpluspatch.wristauth.proto

import org.junit.Assert.assertArrayEquals
import org.junit.Test

class ProtocolTest {
    @Test
    fun domainIsWristauthV1WithTrailingNul() {
        val expected = byteArrayOf(*"wristauth-v1".toByteArray(Charsets.US_ASCII), 0)

        assertArrayEquals(expected, DOMAIN)
    }
}
