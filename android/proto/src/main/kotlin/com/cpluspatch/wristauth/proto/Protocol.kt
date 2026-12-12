package com.cpluspatch.wristauth.proto

/** Protocol domain separator: "wristauth-v1" followed by a NUL byte. */
val DOMAIN: ByteArray = "wristauth-v1\u0000".toByteArray(Charsets.US_ASCII)
