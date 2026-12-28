import Foundation

/// 十六进制与字节互转工具
enum Hex {

    /// 把 "0x1A 2B,3C" 之类的文本清洗成纯 hex 后转 Data；非法返回 nil
    static func data(_ text: String) -> Data? {
        var s = text.uppercased()
        for junk in ["0X", "0x", " ", "\n", "\r", "\t", ":", "-", ",", "，"] {
            s = s.replacingOccurrences(of: junk, with: "")
        }
        guard !s.isEmpty, s.count % 2 == 0 else { return nil }
        var out = Data(capacity: s.count / 2)
        var idx = s.startIndex
        while idx < s.endIndex {
            let next = s.index(idx, offsetBy: 2)
            guard let byte = UInt8(s[idx..<next], radix: 16) else { return nil }
            out.append(byte)
            idx = next
        }
        return out
    }

    static func string(_ data: Data) -> String {
        data.map { String(format: "%02X", $0) }.joined()
    }

    /// 带空格的分组显示，便于看日志
    static func pretty(_ data: Data) -> String {
        data.map { String(format: "%02X", $0) }.joined(separator: " ")
    }

    static func random(_ count: Int) -> Data {
        var bytes = [UInt8]()
        bytes.reserveCapacity(count)
        var generator = SystemRandomNumberGenerator()
        for _ in 0..<count { bytes.append(UInt8.random(in: 0...255, using: &generator)) }
        return Data(bytes)
    }
}
