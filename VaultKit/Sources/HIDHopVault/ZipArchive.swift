import Compression
import Foundation
import zlib

/// A read-only ZIP reader: enough to open a 1Password `.1pux` export, which
/// is a ZIP of one JSON file and the attached documents. Stored and deflated
/// entries, with ZIP64 sizes for exports that carry large files.
public struct ZipArchive {
    public struct Entry: Equatable {
        public let name: String
        public let method: Int
        public let compressedSize: Int
        public let uncompressedSize: Int
        public let crc32: UInt32
        let localHeaderOffset: Int
    }

    public enum ZipError: Error, Equatable {
        case notAZip
        case truncated
        case unsupportedCompression(Int)
        case corrupt(String)
    }

    private let data: Data
    public let entries: [Entry]

    public init(data: Data) throws {
        self.data = data
        let r = Reader(data)
        guard data.count >= 22 else { throw ZipError.notAZip }

        // The end-of-central-directory record sits at the end, before an
        // optional comment of up to 65535 bytes.
        var eocd = -1
        var i = data.count - 22
        let lowest = max(0, data.count - 22 - 65535)
        while i >= lowest {
            if try r.u32(i) == 0x0605_4b50 { eocd = i; break }
            i -= 1
        }
        guard eocd >= 0 else { throw ZipError.notAZip }

        var count = try r.u16(eocd + 10)
        var directoryOffset = Int(try r.u32(eocd + 16))
        if count == 0xffff || directoryOffset == 0xffff_ffff {
            guard eocd >= 20, try r.u32(eocd - 20) == 0x0706_4b50 else { throw ZipError.corrupt("ZIP64 locator missing") }
            let z = try r.u64(eocd - 20 + 8)
            guard try r.u32(z) == 0x0606_4b50 else { throw ZipError.corrupt("ZIP64 directory record missing") }
            count = try r.u64(z + 32)
            directoryOffset = try r.u64(z + 48)
        }

        var entries: [Entry] = []
        var p = directoryOffset
        for _ in 0..<count {
            guard try r.u32(p) == 0x0201_4b50 else { throw ZipError.corrupt("bad directory entry") }
            let method = try r.u16(p + 10)
            let crc = try r.u32(p + 16)
            var compressed = Int(try r.u32(p + 20))
            var uncompressed = Int(try r.u32(p + 24))
            let nameLength = try r.u16(p + 28)
            let extraLength = try r.u16(p + 30)
            let commentLength = try r.u16(p + 32)
            var offset = Int(try r.u32(p + 42))
            let name = String(decoding: try r.bytes(p + 46, nameLength), as: UTF8.self)

            // ZIP64 extra field: the 64-bit values, in this order, for each
            // 32-bit field above that is all ones.
            var e = p + 46 + nameLength
            let extraEnd = e + extraLength
            while e + 4 <= extraEnd {
                let id = try r.u16(e), size = try r.u16(e + 2)
                if id == 0x0001 {
                    var q = e + 4
                    if uncompressed == 0xffff_ffff { uncompressed = try r.u64(q); q += 8 }
                    if compressed == 0xffff_ffff { compressed = try r.u64(q); q += 8 }
                    if offset == 0xffff_ffff { offset = try r.u64(q) }
                }
                e += 4 + size
            }
            entries.append(Entry(name: name, method: method, compressedSize: compressed, uncompressedSize: uncompressed,
                                 crc32: crc, localHeaderOffset: offset))
            p = extraEnd + commentLength
        }
        self.entries = entries
    }

    public func entry(named name: String) -> Entry? { entries.first { $0.name == name } }

    public func extract(_ entry: Entry) throws -> Data {
        let r = Reader(data)
        let h = entry.localHeaderOffset
        guard try r.u32(h) == 0x0403_4b50 else { throw ZipError.corrupt("bad file header for \(entry.name)") }
        let start = h + 30 + (try r.u16(h + 26)) + (try r.u16(h + 28))
        let raw = try r.bytes(start, entry.compressedSize)

        let out: Data
        switch entry.method {
        case 0:
            out = Data(raw)
        case 8:
            out = try Self.inflate(raw, size: entry.uncompressedSize)
        default:
            throw ZipError.unsupportedCompression(entry.method)
        }
        guard out.count == entry.uncompressedSize else { throw ZipError.corrupt("wrong size for \(entry.name)") }
        let crc = out.withUnsafeBytes { buffer -> UInt32 in
            var value = zlib.crc32(0, nil, 0)
            var offset = 0
            // zlib takes a 32-bit length; feed large files in pieces.
            while offset < buffer.count {
                let n = min(buffer.count - offset, 1 << 30)
                value = zlib.crc32(value, buffer.baseAddress!.advanced(by: offset).assumingMemoryBound(to: Bytef.self), uInt(n))
                offset += n
            }
            return UInt32(truncatingIfNeeded: value)
        }
        guard crc == entry.crc32 else { throw ZipError.corrupt("checksum mismatch for \(entry.name)") }
        return out
    }

    private static func inflate(_ raw: Data, size: Int) throws -> Data {
        guard size > 0 else { return Data() }
        var out = Data(count: size)
        let written = out.withUnsafeMutableBytes { dst -> Int in
            raw.withUnsafeBytes { src -> Int in
                guard let d = dst.bindMemory(to: UInt8.self).baseAddress,
                      let s = src.bindMemory(to: UInt8.self).baseAddress else { return 0 }
                // COMPRESSION_ZLIB is raw DEFLATE, which is what ZIP stores.
                return compression_decode_buffer(d, size, s, raw.count, nil, COMPRESSION_ZLIB)
            }
        }
        guard written == size else { throw ZipError.corrupt("could not decompress") }
        return out
    }

    /// Bounds-checked little-endian reads.
    private struct Reader {
        let data: Data
        init(_ data: Data) { self.data = data }

        func bytes(_ offset: Int, _ count: Int) throws -> Data {
            guard offset >= 0, count >= 0, offset <= data.count - count else { throw ZipError.truncated }
            let start = data.startIndex + offset
            return data[start..<(start + count)]
        }

        func u16(_ offset: Int) throws -> Int {
            let b = try bytes(offset, 2)
            return Int(b[b.startIndex]) | Int(b[b.startIndex + 1]) << 8
        }

        func u32(_ offset: Int) throws -> UInt32 {
            let b = try bytes(offset, 4)
            var v: UInt32 = 0
            for i in (0..<4).reversed() { v = v << 8 | UInt32(b[b.startIndex + i]) }
            return v
        }

        func u64(_ offset: Int) throws -> Int {
            let b = try bytes(offset, 8)
            var v: UInt64 = 0
            for i in (0..<8).reversed() { v = v << 8 | UInt64(b[b.startIndex + i]) }
            guard v <= UInt64(Int.max) else { throw ZipError.corrupt("size out of range") }
            return Int(v)
        }
    }
}
