// Argon2 (RFC 9106), version 0x13, variants d / i / id.
//
// A memory-hard password hash: turning a password into a key requires filling and
// repeatedly mixing `memoryKiB` of RAM, which makes large-scale guessing on GPUs or
// custom hardware expensive. Lanes are computed in parallel within each slice.

import Darwin
import Foundation
import Dispatch

public enum Argon2 {
    public enum Variant: UInt32, Sendable {
        case d = 0
        case i = 1
        case id = 2
    }

    public enum Failure: Error, Equatable, Sendable {
        case invalidParameters(String)
        case outOfMemory
        case cancelled
    }

    static let version: UInt32 = 0x13
    private static let syncPoints = 4
    private static let blockWords = 128
    private static let blockBytes = 1024

    /// Computes an Argon2 tag.
    ///
    /// - Parameter isCancelled: polled between slices; returning true aborts with `.cancelled`.
    public static func hash<Password: ContiguousBytes>(
        password: Password,
        salt: [UInt8],
        secret: [UInt8] = [],
        associatedData: [UInt8] = [],
        memoryKiB: UInt32,
        iterations: UInt32,
        lanes: UInt32,
        tagLength: Int = 32,
        variant: Variant = .id,
        isCancelled: () -> Bool = { false }
    ) throws -> [UInt8] {
        guard lanes >= 1, lanes <= 0x00FF_FFFF else { throw Failure.invalidParameters("lanes") }
        guard iterations >= 1 else { throw Failure.invalidParameters("iterations") }
        guard UInt64(memoryKiB) >= 8 * UInt64(lanes) else { throw Failure.invalidParameters("memory") }
        guard salt.count >= 8 else { throw Failure.invalidParameters("salt") }
        guard tagLength >= 4, tagLength <= Int(UInt32.max) else { throw Failure.invalidParameters("tag length") }

        let laneCount = Int(lanes)
        let segmentLength = Int(memoryKiB) / (laneCount * syncPoints)
        let laneLength = segmentLength * syncPoints
        let memoryBlocks = laneLength * laneCount
        let byteCount = memoryBlocks * blockBytes

        guard let raw = malloc(byteCount) else { throw Failure.outOfMemory }
        let memory = raw.bindMemory(to: UInt64.self, capacity: memoryBlocks * blockWords)
        defer {
            memset_s(raw, byteCount, 0, byteCount)
            free(raw)
        }

        // H0 = BLAKE2b-512 over all parameters and inputs.
        var h0Hasher = Blake2b(outputLength: 64)
        for value in [lanes, UInt32(tagLength), memoryKiB, iterations, version, variant.rawValue] {
            h0Hasher.update(le32(value))
        }
        password.withUnsafeBytes { bytes in
            h0Hasher.update(le32(UInt32(bytes.count)))
            h0Hasher.update(bytes)
        }
        for field in [salt, secret, associatedData] {
            h0Hasher.update(le32(UInt32(field.count)))
            h0Hasher.update(field)
        }
        var seed = h0Hasher.finalize() + [UInt8](repeating: 0, count: 8)
        defer { wipe(&seed) }

        // First two blocks of every lane.
        for lane in 0..<laneCount {
            for column in 0..<2 {
                seed.replaceSubrange(64..<68, with: le32(UInt32(column)))
                seed.replaceSubrange(68..<72, with: le32(UInt32(lane)))
                var block = variableLengthHash(seed, outputLength: blockBytes)
                let destination = memory + (lane * laneLength + column) * blockWords
                for w in 0..<blockWords {
                    var word: UInt64 = 0
                    for b in 0..<8 { word |= UInt64(block[w * 8 + b]) << (8 * UInt64(b)) }
                    destination[w] = word
                }
                wipe(&block)
            }
        }

        let shared = Instance(
            memory: memory, lanes: laneCount, laneLength: laneLength,
            segmentLength: segmentLength, memoryBlocks: memoryBlocks,
            passes: Int(iterations), variant: variant
        )
        for pass in 0..<Int(iterations) {
            for slice in 0..<syncPoints {
                if isCancelled() { throw Failure.cancelled }
                DispatchQueue.concurrentPerform(iterations: laneCount) { lane in
                    fillSegment(shared, pass: pass, lane: lane, slice: slice)
                }
            }
        }

        // Final block = XOR of the last block of each lane.
        var finalBlock = [UInt8](repeating: 0, count: blockBytes)
        for w in 0..<blockWords {
            var word: UInt64 = 0
            for lane in 0..<laneCount {
                word ^= memory[(lane * laneLength + laneLength - 1) * blockWords + w]
            }
            for b in 0..<8 { finalBlock[w * 8 + b] = UInt8(truncatingIfNeeded: word >> (8 * UInt64(b))) }
        }
        defer { wipe(&finalBlock) }
        return variableLengthHash(finalBlock, outputLength: tagLength)
    }

    // MARK: - Internals

    private struct Instance: @unchecked Sendable {
        let memory: UnsafeMutablePointer<UInt64>
        let lanes: Int
        let laneLength: Int
        let segmentLength: Int
        let memoryBlocks: Int
        let passes: Int
        let variant: Variant
    }

    /// H' from RFC 9106 section 3.3.
    static func variableLengthHash(_ input: [UInt8], outputLength: Int) -> [UInt8] {
        var prefixed = le32(UInt32(outputLength)) + input
        defer { wipe(&prefixed) }
        if outputLength <= 64 {
            return Blake2b.hash(prefixed, outputLength: outputLength)
        }
        var output: [UInt8] = []
        output.reserveCapacity(outputLength)
        var v = Blake2b.hash(prefixed, outputLength: 64)
        output += v[0..<32]
        var remaining = outputLength - 32
        while remaining > 64 {
            v = Blake2b.hash(v, outputLength: 64)
            output += v[0..<32]
            remaining -= 32
        }
        v = Blake2b.hash(v, outputLength: remaining)
        output += v
        wipe(&v)
        return output
    }

    private static func fillSegment(_ s: Instance, pass: Int, lane: Int, slice: Int) {
        let scratch = UnsafeMutablePointer<UInt64>.allocate(capacity: blockWords * 5)
        scratch.initialize(repeating: 0, count: blockWords * 5)
        defer {
            scratch.update(repeating: 0, count: blockWords * 5)
            scratch.deallocate()
        }
        let r = scratch
        let t = scratch + blockWords
        let addressBlock = scratch + blockWords * 2
        let inputBlock = scratch + blockWords * 3
        let zeroBlock = scratch + blockWords * 4

        let dataIndependent = s.variant == .i || (s.variant == .id && pass == 0 && slice < syncPoints / 2)
        if dataIndependent {
            inputBlock[0] = UInt64(pass)
            inputBlock[1] = UInt64(lane)
            inputBlock[2] = UInt64(slice)
            inputBlock[3] = UInt64(s.memoryBlocks)
            inputBlock[4] = UInt64(s.passes)
            inputBlock[5] = UInt64(s.variant.rawValue)
        }

        func nextAddresses() {
            inputBlock[6] &+= 1
            fillBlock(prev: zeroBlock, ref: inputBlock, next: addressBlock, withXor: false, r: r, t: t)
            fillBlock(prev: zeroBlock, ref: addressBlock, next: addressBlock, withXor: false, r: r, t: t)
        }

        var startingIndex = 0
        if pass == 0 && slice == 0 {
            startingIndex = 2 // first two blocks already generated
            if dataIndependent { nextAddresses() }
        }

        var currentOffset = lane * s.laneLength + slice * s.segmentLength + startingIndex
        var previousOffset = currentOffset % s.laneLength == 0
            ? currentOffset + s.laneLength - 1
            : currentOffset - 1

        for index in startingIndex..<s.segmentLength {
            if currentOffset % s.laneLength == 1 {
                previousOffset = currentOffset - 1
            }

            let pseudoRandom: UInt64
            if dataIndependent {
                if index % blockWords == 0 { nextAddresses() }
                pseudoRandom = addressBlock[index % blockWords]
            } else {
                pseudoRandom = s.memory[previousOffset * blockWords]
            }

            var referenceLane = Int((pseudoRandom >> 32) % UInt64(s.lanes))
            if pass == 0 && slice == 0 { referenceLane = lane }

            let referenceIndex = indexAlpha(
                pass: pass, slice: slice, index: index,
                pseudoRandom: UInt32(truncatingIfNeeded: pseudoRandom),
                sameLane: referenceLane == lane,
                segmentLength: s.segmentLength, laneLength: s.laneLength
            )

            fillBlock(
                prev: s.memory + previousOffset * blockWords,
                ref: s.memory + (s.laneLength * referenceLane + referenceIndex) * blockWords,
                next: s.memory + currentOffset * blockWords,
                withXor: pass != 0,
                r: r, t: t
            )
            currentOffset += 1
            previousOffset += 1
        }
    }

    private static func indexAlpha(
        pass: Int, slice: Int, index: Int, pseudoRandom: UInt32,
        sameLane: Bool, segmentLength: Int, laneLength: Int
    ) -> Int {
        let referenceAreaSize: Int
        if pass == 0 {
            if slice == 0 {
                referenceAreaSize = index - 1
            } else if sameLane {
                referenceAreaSize = slice * segmentLength + index - 1
            } else {
                referenceAreaSize = slice * segmentLength + (index == 0 ? -1 : 0)
            }
        } else if sameLane {
            referenceAreaSize = laneLength - segmentLength + index - 1
        } else {
            referenceAreaSize = laneLength - segmentLength + (index == 0 ? -1 : 0)
        }

        let area = UInt64(referenceAreaSize)
        var relative = UInt64(pseudoRandom)
        relative = (relative &* relative) >> 32
        relative = area - 1 - ((area &* relative) >> 32)

        var start = 0
        if pass != 0 {
            start = slice == syncPoints - 1 ? 0 : (slice + 1) * segmentLength
        }
        return (start + Int(relative)) % laneLength
    }

    /// next = G(prev, ref) [XOR next]. `r` and `t` are 128-word scratch blocks.
    @inline(__always)
    private static func fillBlock(
        prev: UnsafePointer<UInt64>, ref: UnsafePointer<UInt64>, next: UnsafeMutablePointer<UInt64>,
        withXor: Bool, r: UnsafeMutablePointer<UInt64>, t: UnsafeMutablePointer<UInt64>
    ) {
        for i in 0..<128 { r[i] = ref[i] ^ prev[i] }
        if withXor {
            for i in 0..<128 { t[i] = r[i] ^ next[i] }
        } else {
            for i in 0..<128 { t[i] = r[i] }
        }
        // Rows: 16 consecutive words.
        for i in 0..<8 {
            let b = 16 * i
            blamkaRound(r, b, b + 1, b + 2, b + 3, b + 4, b + 5, b + 6, b + 7,
                        b + 8, b + 9, b + 10, b + 11, b + 12, b + 13, b + 14, b + 15)
        }
        // Columns: word pairs with a stride of 16.
        for i in 0..<8 {
            let b = 2 * i
            blamkaRound(r, b, b + 1, b + 16, b + 17, b + 32, b + 33, b + 48, b + 49,
                        b + 64, b + 65, b + 80, b + 81, b + 96, b + 97, b + 112, b + 113)
        }
        for i in 0..<128 { next[i] = t[i] ^ r[i] }
    }

    @inline(__always)
    private static func blamkaRound(
        _ v: UnsafeMutablePointer<UInt64>,
        _ i0: Int, _ i1: Int, _ i2: Int, _ i3: Int, _ i4: Int, _ i5: Int, _ i6: Int, _ i7: Int,
        _ i8: Int, _ i9: Int, _ i10: Int, _ i11: Int, _ i12: Int, _ i13: Int, _ i14: Int, _ i15: Int
    ) {
        var v0 = v[i0], v1 = v[i1], v2 = v[i2], v3 = v[i3]
        var v4 = v[i4], v5 = v[i5], v6 = v[i6], v7 = v[i7]
        var v8 = v[i8], v9 = v[i9], v10 = v[i10], v11 = v[i11]
        var v12 = v[i12], v13 = v[i13], v14 = v[i14], v15 = v[i15]

        gb(&v0, &v4, &v8, &v12)
        gb(&v1, &v5, &v9, &v13)
        gb(&v2, &v6, &v10, &v14)
        gb(&v3, &v7, &v11, &v15)
        gb(&v0, &v5, &v10, &v15)
        gb(&v1, &v6, &v11, &v12)
        gb(&v2, &v7, &v8, &v13)
        gb(&v3, &v4, &v9, &v14)

        v[i0] = v0; v[i1] = v1; v[i2] = v2; v[i3] = v3
        v[i4] = v4; v[i5] = v5; v[i6] = v6; v[i7] = v7
        v[i8] = v8; v[i9] = v9; v[i10] = v10; v[i11] = v11
        v[i12] = v12; v[i13] = v13; v[i14] = v14; v[i15] = v15
    }

    @inline(__always)
    private static func gb(_ a: inout UInt64, _ b: inout UInt64, _ c: inout UInt64, _ d: inout UInt64) {
        a = blamka(a, b); d = rotr(d ^ a, 32)
        c = blamka(c, d); b = rotr(b ^ c, 24)
        a = blamka(a, b); d = rotr(d ^ a, 16)
        c = blamka(c, d); b = rotr(b ^ c, 63)
    }

    @inline(__always)
    private static func blamka(_ x: UInt64, _ y: UInt64) -> UInt64 {
        let product = (x & 0xFFFF_FFFF) &* (y & 0xFFFF_FFFF)
        return x &+ y &+ (product &<< 1)
    }
}

@inline(__always)
func le32(_ value: UInt32) -> [UInt8] {
    [UInt8(truncatingIfNeeded: value), UInt8(truncatingIfNeeded: value >> 8),
     UInt8(truncatingIfNeeded: value >> 16), UInt8(truncatingIfNeeded: value >> 24)]
}

/// Best-effort zeroing of a byte array that is about to go out of scope.
func wipe(_ bytes: inout [UInt8]) {
    bytes.withUnsafeMutableBytes { buffer in
        guard let base = buffer.baseAddress else { return }
        memset_s(base, buffer.count, 0, buffer.count)
    }
}
