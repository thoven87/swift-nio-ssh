//===----------------------------------------------------------------------===//
//
// This source file is part of the SwiftNIO open source project
//
// Copyright (c) 2019 Apple Inc. and the SwiftNIO project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of SwiftNIO project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//
//
// AES-128-CTR + HMAC-SHA2-256 transport protection for SSH.
//
// This cipher suite is required to connect to legacy SSH servers (e.g. IBM
// Sterling File Gateway / OXiFileGateway) that do not offer AES-GCM or
// ChaCha20-Poly1305.  OpenSSH negotiates exactly this suite with the server:
//
//   cipher: aes128-ctr
//   mac:    hmac-sha2-256   (MAC-then-Encrypt / standard non-ETM mode)
//
// SSH packet layout on the wire (RFC 4344):
//   [uint32 packet_length — encrypted]
//   [byte   padding_length — encrypted]
//   [byte[] payload — encrypted]
//   [byte[] random padding — encrypted]
//   [byte[32] HMAC-SHA256 — NOT encrypted, appended after ciphertext]
//
// The 128-bit AES-CTR counter:
//   - Initialized from the 16-byte session IV produced by key exchange.
//   - Incremented by 1 (big-endian) for each 16-byte AES block processed.
//   - Maintained continuously across all packets (never reset per packet).
//   - `decryptFirstBlock` processes 1 block; `decryptAndVerifyRemainingPacket`
//     continues from counter+1.
//
// MAC (non-ETM / standard mode, RFC 6668):
//   HMAC-SHA256(mac_key, sequence_number_as_big_endian_uint32 || plaintext_packet)
//   The MAC is computed over the plaintext and appended unencrypted.

import _CryptoExtras
import Crypto
import Foundation
import NIOCore
import NIOFoundationCompat

// MARK: - AES-128-CTR + HMAC-SHA2-256

/// AES-128-CTR cipher + HMAC-SHA2-256 MAC (standard non-ETM mode).
///
/// This is the cipher suite negotiated by OpenSSH when connecting to IBM Sterling /
/// OXiFileGateway MFT servers, which offer only AES-CTR and AES-CBC ciphers.
final class AES128CTRHMACSha256TransportProtection: NIOSSHTransportProtection,
    _NIOSSHSendableMetatype
{

    // MARK: - Static configuration

    static let cipherName = "aes128-ctr"
    static let macName: String? = "hmac-sha2-256"
    static let cipherBlockSize = 16

    /// ivSize: 16 — full 128-bit AES counter (SSH AES-CTR uses the full block as IV).
    /// encryptionKeySize: 16 — AES-128.
    /// macKeySize: 32 — HMAC-SHA256 key.
    static let keySizes = ExpectedKeySizes(ivSize: 16, encryptionKeySize: 16, macKeySize: 32)

    // MARK: - Instance state

    /// 32-byte HMAC-SHA256 tag appended after each encrypted packet.
    let macBytes: Int = 32

    /// Length field IS encrypted in AES-CTR mode (unlike AES-GCM-OpenSSH).
    let lengthEncrypted: Bool = true

    // Inbound (decryption) state.
    private var inboundEncryptionKey: SymmetricKey
    private var inboundMACKey: SymmetricKey
    /// Big-endian 128-bit AES-CTR counter for inbound traffic.
    private var inboundCounter: [UInt8]

    // Outbound (encryption) state.
    private var outboundEncryptionKey: SymmetricKey
    private var outboundMACKey: SymmetricKey
    /// Big-endian 128-bit AES-CTR counter for outbound traffic.
    private var outboundCounter: [UInt8]

    // MARK: - Lifecycle

    required init(initialKeys: NIOSSHSessionKeys) throws {
        guard initialKeys.inboundEncryptionKey.bitCount == 128,
            initialKeys.outboundEncryptionKey.bitCount == 128
        else {
            throw NIOSSHError.invalidKeySize
        }
        self.inboundEncryptionKey = initialKeys.inboundEncryptionKey
        self.inboundMACKey = initialKeys.inboundMACKey
        self.inboundCounter = initialKeys.initialInboundIV
        self.outboundEncryptionKey = initialKeys.outboundEncryptionKey
        self.outboundMACKey = initialKeys.outboundMACKey
        self.outboundCounter = initialKeys.initialOutboundIV
    }

    func updateKeys(_ newKeys: NIOSSHSessionKeys) throws {
        guard newKeys.inboundEncryptionKey.bitCount == 128,
            newKeys.outboundEncryptionKey.bitCount == 128
        else {
            throw NIOSSHError.invalidKeySize
        }
        self.inboundEncryptionKey = newKeys.inboundEncryptionKey
        self.inboundMACKey = newKeys.inboundMACKey
        self.inboundCounter = newKeys.initialInboundIV
        self.outboundEncryptionKey = newKeys.outboundEncryptionKey
        self.outboundMACKey = newKeys.outboundMACKey
        self.outboundCounter = newKeys.initialOutboundIV
    }

    // MARK: - Decryption

    /// Decrypt the first AES block (16 bytes) of an incoming packet IN PLACE.
    ///
    /// Called by the SSH packet parser when the first `cipherBlockSize` bytes
    /// have arrived.  Decrypts without moving the buffer's reader index so that
    /// the packet-length field (bytes 0–3) becomes readable for the parser.
    func decryptFirstBlock(_ source: inout ByteBuffer) throws {
        let startIndex = source.readerIndex
        guard let firstBlock = source.viewBytes(at: startIndex, length: 16) else {
            throw NIOSSHError.invalidEncryptedPacketLength
        }
        let nonce = try AES._CTR.Nonce(nonceBytes: inboundCounter)
        let decrypted = try AES._CTR.decrypt(firstBlock, using: inboundEncryptionKey, nonce: nonce)
        source.setContiguousBytes(decrypted, at: startIndex)
        Self.incrementCounter(&inboundCounter)  // 1 block processed
    }

    /// Decrypt the remainder of the packet, verify the HMAC, and return the payload.
    ///
    /// On entry `source` contains (starting at readerIndex):
    ///   bytes  0 .. 15            : already decrypted by `decryptFirstBlock`
    ///   bytes 16 .. (enc_end - 1) : still AES-CTR ciphertext
    ///   bytes enc_end .. end      : 32-byte HMAC-SHA256 (never encrypted)
    func decryptAndVerifyRemainingPacket(
        _ source: inout ByteBuffer, sequenceNumber: UInt32
    ) throws -> ByteBuffer {
        let startIndex = source.readerIndex
        let totalReadable = source.readableBytes
        let encryptedEnd = totalReadable - macBytes  // offset where MAC starts

        guard encryptedEnd >= 16 else {
            throw NIOSSHError.invalidEncryptedPacketLength
        }

        // ── Assemble plaintext ────────────────────────────────────────────────
        // First block is already decrypted in place.
        guard let firstBlockView = source.viewBytes(at: startIndex, length: 16) else {
            throw NIOSSHError.invalidEncryptedPacketLength
        }
        var plaintext = Data(firstBlockView)

        // Decrypt bytes 16 .. encryptedEnd
        let remainingLength = encryptedEnd - 16
        if remainingLength > 0 {
            guard let remaining = source.viewBytes(at: startIndex + 16, length: remainingLength) else {
                throw NIOSSHError.invalidEncryptedPacketLength
            }
            let nonce = try AES._CTR.Nonce(nonceBytes: inboundCounter)
            let decryptedRest = try AES._CTR.decrypt(remaining, using: inboundEncryptionKey, nonce: nonce)
            plaintext.append(decryptedRest)
            // Advance counter by the number of AES blocks just processed.
            let blockCount = (remainingLength + 15) / 16
            for _ in 0..<blockCount { Self.incrementCounter(&inboundCounter) }
        }

        // ── Verify HMAC ───────────────────────────────────────────────────────
        guard let macView = source.viewBytes(at: startIndex + encryptedEnd, length: macBytes) else {
            throw NIOSSHError.invalidEncryptedPacketLength
        }
        // MAC = HMAC-SHA256(mac_key, seqnum_big_endian || plaintext)
        var hmacInput = Data(capacity: 4 + plaintext.count)
        withUnsafeBytes(of: sequenceNumber.bigEndian) { hmacInput.append(contentsOf: $0) }
        hmacInput.append(plaintext)
        let expectedMAC = HMAC<SHA256>.authenticationCode(for: hmacInput, using: inboundMACKey)
        guard Data(expectedMAC).elementsEqual(macView) else {
            throw NIOSSHError.protocolViolation(
                protocolName: "SSH transport", violation: "HMAC-SHA256 mismatch")
        }

        // ── Strip padding and return payload ──────────────────────────────────────
        // AES-CTR encrypts the entire packet including the 4-byte packet_length
        // field, so `plaintext` starts with [packet_length(4) | padding_length(1)
        // | payload | padding]. The MAC was correctly computed over this full
        // structure. Now strip the leading packet_length bytes before calling
        // removePaddingBytes(), which expects input starting with padding_length.
        // (GCM-OpenSSH mode is different: the length is unencrypted AAD so its
        // plaintext already starts at padding_length.)
        var paddedContent = Data(plaintext.dropFirst(MemoryLayout<UInt32>.size))
        source.moveReaderIndex(forwardBy: totalReadable)
        try paddedContent.removePaddingBytes()
        source.prependData(paddedContent)
        return source.readSlice(length: paddedContent.count)!
    }

    // MARK: - Encryption

    /// Encrypt an outbound SSH packet and append its HMAC.
    ///
    /// On entry `destination` contains the full unencrypted SSH packet
    /// (packet_length + padding_length + payload + padding) starting at
    /// `readerIndex`.  On return the packet is replaced with ciphertext and the
    /// 32-byte HMAC is appended after it.
    func encryptPacket(_ destination: inout ByteBuffer, sequenceNumber: UInt32) throws {
        let packetStart = destination.readerIndex
        let packetLength = destination.readableBytes

        guard let plaintextView = destination.viewBytes(at: packetStart, length: packetLength) else {
            throw NIOSSHError.invalidEncryptedPacketLength
        }

        // Compute HMAC over seqnum + plaintext (non-ETM: MAC before encrypt).
        var hmacInput = Data(capacity: 4 + packetLength)
        withUnsafeBytes(of: sequenceNumber.bigEndian) { hmacInput.append(contentsOf: $0) }
        hmacInput.append(contentsOf: plaintextView)
        let mac = HMAC<SHA256>.authenticationCode(for: hmacInput, using: outboundMACKey)

        // Encrypt the entire packet.
        let nonce = try AES._CTR.Nonce(nonceBytes: outboundCounter)
        let ciphertext = try AES._CTR.encrypt(plaintextView, using: outboundEncryptionKey, nonce: nonce)
        assert(ciphertext.count == packetLength, "AES-CTR must preserve plaintext length")

        // Advance counter by number of AES blocks encrypted.
        let blockCount = (packetLength + 15) / 16
        for _ in 0..<blockCount { Self.incrementCounter(&outboundCounter) }

        // Overwrite plaintext with ciphertext in place (doesn't change indices).
        destination.setContiguousBytes(ciphertext, at: packetStart)
        // Append HMAC (moves writerIndex).
        destination.writeContiguousBytes(Data(mac))
    }

    // MARK: - Counter arithmetic

    /// Increment a big-endian 128-bit AES-CTR counter by 1.
    ///
    /// The counter is a 16-byte array in big-endian order (rightmost byte is the
    /// least significant, same as BoringSSL's AES-CTR implementation).
    private static func incrementCounter(_ counter: inout [UInt8]) {
        var i = counter.count - 1
        while i >= 0 {
            if counter[i] < 0xFF {
                counter[i] &+= 1
                return
            }
            counter[i] = 0
            i -= 1
        }
        // All bytes were 0xFF — overflow wraps to all zeros (expected, harmless).
    }
}
