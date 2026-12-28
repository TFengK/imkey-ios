import Foundation

/// CRC-16/CCITT-FALSE：poly=0x1021，init=0xFFFF，不反转，xorout=0
/// ICCE 帧最后一律是「整帧（不含 CRC）计算结果」，大端追加两字节。
enum CRC16 {

    static func ccitt(_ data: Data) -> UInt16 {
        var crc: UInt16 = 0xFFFF
        for b in data {
            crc ^= UInt16(b) << 8
            for _ in 0..<8 {
                if crc & 0x8000 != 0 {
                    crc = (crc << 1) ^ 0x1021
                } else {
                    crc = crc << 1
                }
            }
        }
        return crc
    }

    static func append(_ data: Data) -> Data {
        let crc = ccitt(data)
        var out = data
        out.append(UInt8((crc >> 8) & 0xFF))
        out.append(UInt8(crc & 0xFF))
        return out
    }

    /// 校验完整帧（含末尾两字节 CRC）
    static func isValid(_ frame: Data) -> Bool {
        guard frame.count >= 4 else { return false }
        let body = frame.subdata(in: 0..<(frame.count - 2))
        let expect = ccitt(body)
        let actual = UInt16(frame[frame.count - 2]) << 8 | UInt16(frame[frame.count - 1])
        return expect == actual
    }
}
