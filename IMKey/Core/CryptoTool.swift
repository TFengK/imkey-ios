import Foundation
import CommonCrypto

enum CryptoError: Error, LocalizedError {
    case status(Int32)
    case badInput(String)

    var errorDescription: String? {
        switch self {
        case .status(let s): return "加密运算失败 (CCCrypt status=\(s))"
        case .badInput(let m): return m
        }
    }
}

/// AES-128：CBC（无填充） / ECB 单块 / CMAC / SHA-256
/// 与 ICCE 规范里的 AES-128-CBC-NoPadding、AES-CMAC 完全一致
enum CryptoTool {

    static func cbc(key: Data, iv: Data, data: Data, encrypt: Bool) throws -> Data {
        guard data.count % 16 == 0 else {
            throw CryptoError.badInput("AES-CBC 输入长度必须是 16 的整数倍")
        }
        var outLength = 0
        var out = Data(count: data.count + 16)
        let capacity = out.count
        let status = out.withUnsafeMutableBytes { outPtr -> Int32 in
            key.withUnsafeBytes { keyPtr -> Int32 in
                iv.withUnsafeBytes { ivPtr -> Int32 in
                    data.withUnsafeBytes { dataPtr -> Int32 in
                        CCCrypt(CCOperation(encrypt ? kCCEncrypt : kCCDecrypt),
                                CCAlgorithm(kCCAlgorithmAES),
                                CCOptions(0),
                                keyPtr.baseAddress, key.count,
                                ivPtr.baseAddress,
                                dataPtr.baseAddress, data.count,
                                outPtr.baseAddress, capacity,
                                &outLength)
                    }
                }
            }
        }
        guard status == Int32(kCCSuccess) else { throw CryptoError.status(status) }
        return out.prefix(outLength)
    }

    /// AES-128-ECB 加密单个 16 字节块（CMAC 子密钥推导用）
    static func ecbBlock(key: Data, block: Data) throws -> Data {
        var outLength = 0
        var out = Data(count: block.count + 16)
        let capacity = out.count
        let status = out.withUnsafeMutableBytes { outPtr -> Int32 in
            key.withUnsafeBytes { keyPtr -> Int32 in
                block.withUnsafeBytes { dataPtr -> Int32 in
                    CCCrypt(CCOperation(kCCEncrypt),
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(kCCOptionECBMode),
                            keyPtr.baseAddress, key.count,
                            nil,
                            dataPtr.baseAddress, block.count,
                            outPtr.baseAddress, capacity,
                            &outLength)
                }
            }
        }
        guard status == Int32(kCCSuccess) else { throw CryptoError.status(status) }
        return out.prefix(outLength)
    }

    static func cmac(key: Data, message: Data) throws -> Data {
        let zero = Data(count: 16)
        let k1 = shiftLeft(try ecbBlock(key: key, block: zero))
        let k2 = shiftLeft(k1)

        var head = Data()
        var lastBlock = Data()

        if !message.isEmpty && message.count % 16 == 0 {
            head = Data(message.prefix(message.count - 16))
            lastBlock = xor(Data(message.suffix(16)), k1)
        } else {
            var padded = message
            padded.append(0x80)
            while padded.count % 16 != 0 { padded.append(0) }
            head = Data(padded.prefix(padded.count - 16))
            lastBlock = xor(Data(padded.suffix(16)), k2)
        }

        var full = head
        full.append(lastBlock)
        let cipher = try cbc(key: key, iv: zero, data: full, encrypt: true)
        return Data(cipher.suffix(16))
    }

    static func sha256(_ data: Data) -> Data {
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        data.withUnsafeBytes { ptr in
            _ = CC_SHA256(ptr.baseAddress, UInt32(data.count), &digest)
        }
        return Data(digest)
    }

    private static func shiftLeft(_ block: Data) -> Data {
        var out = Data(count: 16)
        var carry: UInt8 = 0
        for i in stride(from: 15, through: 0, by: -1) {
            let v = UInt16(block[i]) << 1 | UInt16(carry)
            out[i] = UInt8(v & 0xFF)
            carry = UInt8((v >> 8) & 0x01)
        }
        if block[0] & 0x80 != 0 { out[15] ^= 0x87 }
        return out
    }

    static func xor(_ a: Data, _ b: Data) -> Data {
        let n = min(a.count, b.count)
        var out = Data(count: n)
        for i in 0..<n { out[i] = a[i] ^ b[i] }
        return out
    }
}
