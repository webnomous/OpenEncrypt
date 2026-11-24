import Darwin
import Foundation

/// Password bytes held in locked (non-swappable) memory and zeroed on release.
///
/// Swift `String`s cannot be wiped, so the UI should hand passwords over as early as
/// possible and drop its own copies. Text is normalized to Unicode NFC so the same
/// password typed on different keyboards or systems produces the same key.
public final class SecureBytes: @unchecked Sendable, ContiguousBytes {
    private let pointer: UnsafeMutableRawPointer
    private let capacity: Int
    public let count: Int

    public init(_ text: String) {
        let normalized = text.precomposedStringWithCanonicalMapping
        count = normalized.utf8.count
        capacity = max(count, 1)
        pointer = UnsafeMutableRawPointer.allocate(byteCount: capacity, alignment: 16)
        mlock(pointer, capacity)
        var index = 0
        for byte in normalized.utf8 {
            pointer.storeBytes(of: byte, toByteOffset: index, as: UInt8.self)
            index += 1
        }
    }

    public init(bytes: [UInt8]) {
        count = bytes.count
        capacity = max(count, 1)
        pointer = UnsafeMutableRawPointer.allocate(byteCount: capacity, alignment: 16)
        mlock(pointer, capacity)
        bytes.withUnsafeBytes { source in
            if let base = source.baseAddress { pointer.copyMemory(from: base, byteCount: count) }
        }
    }

    public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try body(UnsafeRawBufferPointer(start: pointer, count: count))
    }

    deinit {
        memset_s(pointer, capacity, 0, capacity)
        munlock(pointer, capacity)
        pointer.deallocate()
    }
}
