Android Keystore key attestation chains (DER, leaf first), from github.com/android/keyattestation (Apache-2.0):
`testdata/caiman/sdk36/TEE_EC_RKP.pem` and `testdata/frankel/sdk37/TEE_EC_2026.pem`, split into one file per certificate.
The challenges and the signing certificate digest the tests expect are in `src/attest/tests.rs`.
