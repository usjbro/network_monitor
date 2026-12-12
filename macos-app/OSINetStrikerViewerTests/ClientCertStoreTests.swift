import XCTest
@testable import OSINetStrikerViewer

final class ClientCertStoreTests: XCTestCase {
    func testGeneratesAP256SecureEnclaveKey() throws {
        let tag = "com.osinetstriker.viewer.test-key-\(UUID().uuidString)"
        defer { deleteKey(tag: tag) }

        let key = try makeSecureEnclaveKey(tag: tag)
        let attributes = SecKeyCopyAttributes(key) as? [String: Any]

        XCTAssertEqual(attributes?[kSecAttrKeyType as String] as? String, kSecAttrKeyTypeECSECPrimeRandom as String)
        XCTAssertEqual(attributes?[kSecAttrKeySizeInBits as String] as? Int, 256)

        // Type and size alone would also be satisfied by a plain software
        // key -- these two are the properties that actually distinguish a
        // real Secure Enclave key (non-extractable, gated behind an access
        // control) from a software one, so they're the real regression
        // guard for this function's whole purpose.
        XCTAssertEqual(attributes?[kSecAttrTokenID as String] as? String, kSecAttrTokenIDSecureEnclave as String)

        // SecAccessControlGetConstraints isn't a real public API on this SDK
        // (checked directly against Security.framework's SecAccessControl.h
        // -- only SecAccessControlGetTypeID/SecAccessControlCreateWithFlags
        // are declared), so the strongest publicly-available check is that
        // kSecAttrAccessControl actually holds a genuine SecAccessControl
        // instance -- i.e. an access control was really attached to this
        // key, not merely present-but-empty or silently dropped.
        guard let accessControlValue = attributes?[kSecAttrAccessControl as String] else {
            XCTFail("expected an access control to be set on the key")
            return
        }
        XCTAssertEqual(
            CFGetTypeID(accessControlValue as CFTypeRef),
            SecAccessControlGetTypeID(),
            "expected kSecAttrAccessControl to hold a real SecAccessControl instance"
        )
    }

    /// A self-signed P-256 certificate whose notAfter is
    /// 2026-12-12 23:38:37 UTC (Unix 1797118717), generated with
    /// `openssl req -x509 -days 1`. Test data only; its key was discarded.
    private static let fixtureCertificateDER = Data(base64Encoded:
        "MIIBEjCBugIJALXHHazb+9OKMAoGCCqGSM49BAMCMBIxEDAOBgNVBAMMB2ZpeHR1cmUwHhcNMjYxMjExMjMzODM3WhcNMjYxMjEyMjMzODM3WjASMRAwDgYDVQQDDAdmaXh0dXJlMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEPlvsWFkQU3t0N+Ky8BnvghohudBzDjD52z10wnnFfW85xdMJbYwHjJ7fMj43dc1yUamPJmh3c3XSSxF+3rWw8jAKBggqhkjOPQQDAgNHADBEAiBIzthk+skQkWSGfiOenoIcvByuWQ7X416sHNzsd3VarAIgBg37/mcMHWzHH8qwZSannapLCcW0pIMHH6Sv3Nb/qbU="
    )!
    private static let fixtureNotAfter = Date(timeIntervalSince1970: 1_797_118_717)

    func testReadsTheCertificateExpiry() throws {
        let certificate = try XCTUnwrap(SecCertificateCreateWithData(nil, Self.fixtureCertificateDER as CFData))
        XCTAssertEqual(ClientCertStore.notAfter(of: certificate), Self.fixtureNotAfter)
    }

    func testAnExpiredCertificateNeedsRenewal() {
        // deploy/sign-native-app-csr.sh signs for 90 days; past that, Caddy
        // answers the handshake with "certificate expired" and the app used
        // to keep presenting the same certificate forever.
        XCTAssertTrue(ClientCertStore.needsRenewal(notAfter: Self.fixtureNotAfter, now: Self.fixtureNotAfter.addingTimeInterval(1)))
        XCTAssertTrue(ClientCertStore.needsRenewal(notAfter: Self.fixtureNotAfter, now: Self.fixtureNotAfter))
    }

    func testACertificateCloseToExpiryNeedsRenewal() {
        // Inside the last hour, renew rather than start a session the
        // certificate won't last through.
        XCTAssertTrue(ClientCertStore.needsRenewal(notAfter: Self.fixtureNotAfter, now: Self.fixtureNotAfter.addingTimeInterval(-60)))
    }

    func testAValidCertificateIsKept() {
        XCTAssertFalse(ClientCertStore.needsRenewal(notAfter: Self.fixtureNotAfter, now: Self.fixtureNotAfter.addingTimeInterval(-86_400)))
    }
}

private func deleteKey(tag: String) {
    let query: [String: Any] = [
        kSecClass as String: kSecClassKey,
        kSecAttrApplicationTag as String: Data(tag.utf8),
        // makeSecureEnclaveKey creates the key in the data-protection
        // keychain (kSecUseDataProtectionKeychain, added in fix #1 of the
        // review round) -- without this flag here too, this query targets
        // the legacy file-based keychain instead, never matches the key
        // it's supposed to delete, and leaks a permanent Secure Enclave
        // key under a fresh UUID tag on every test run.
        kSecUseDataProtectionKeychain as String: true,
    ]
    SecItemDelete(query as CFDictionary)
}
