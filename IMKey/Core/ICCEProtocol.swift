import Foundation

/// ICCE（智慧车联）数字钥匙 BLE 协议的帧与密码学实现
/// 全部字节布局、长度、CRC 与 AES 流程均与车端规范一致
enum ICCE {

    // MARK: - 固定帧（车端握手/校准/回执）

    /// 身份认证前置指令 F1 的前缀（后接手机随机数 Random16）
    static let preAuthF1Prefix = "F10101010201000301030410"

    /// 0208 能力集响应
    static let fixed0208 = "5A001100000208000100010201000201020301010998"

    /// 0301 手机在线状态上报
    static let fixed0301 = "5A000700000301010107B8EC"

    /// 020100 广播就绪响应
    static let fixed020100 = "5A000A000002010001000101007E5E"

    /// 0304 授时请求的 8090 Trace
    static let fixed0304Trace = "5A0009100080900103B0025C526F"

    /// 0304 确认回执（030401060104 / 030401070405 用）
    static let fixed0304Ack = "5A000700000304000100437E"

    /// 0304 (Type03) 确认回执（030401060304 用）
    static let fixed0304AckType03 = "5A000C0000030400010001030301008086"

    /// 0206 校准请求的 8090 Trace
    static let fixedCalibrateTrace = "5A0009100080900103B001119E55"

    /// 8089 白名单下发 Trace
    static let fixedWhitelistTrace = "5A0009100080900103A000B73B2B"

    /// 0206 蓝牙信号校准表（默认表，可用凭证里的 calibrate_hex 覆盖）
    static let defaultCalibrate =
        "5A007300000206000100016AC175A80DD517D218B5E185B479AEB40531E2BDF8D4AC671B0BB49DA874F129FE006F74686572736666666666666F74686572736666666666666666666666666666666666666666666620F7F22E36DCF826272895EEF82C2D2E2F488CF2F3F78284365A28582A4E4F4D6B5509"

    /// 0303 机构动作回执（加密类型 0x18）
    static let receipt0303 = "03030001010103010100"

    // MARK: - GATT UUID

    static let uuidServiceICCE = "0000FFE8-0000-1000-8000-00805F9B34FB"
    static let uuidServiceInfo = "0000FFE0-0000-1000-8000-00805F9B34FB"
    static let uuidServiceLegacy = "0000FFF0-0000-1000-8000-00805F9B34FB"

    static let uuidCharWrite = "0000FFE9-0000-1000-8000-00805F9B34FB"   // ICCE 写
    static let uuidCharNotify = "0000FFEA-0000-1000-8000-00805F9B34FB"  // ICCE 通知
    static let uuidCharInfo = "0000FFE1-0000-1000-8000-00805F9B34FB"    // 车辆信息
    static let uuidCharWrite2 = "0000FFFD-0000-1000-8000-00805F9B34FB"  // 透传写
    static let uuidCharNotify2 = "0000FFFE-0000-1000-8000-00805F9B34FB" // 透传通知

    // MARK: - 帧基础操作

    /// 组帧：5A | len(2B, 大端) | payload | CRC16
    static func frame(payload: Data) -> Data {
        var out = Data([0x5A, UInt8((payload.count >> 8) & 0xFF), UInt8(payload.count & 0xFF)])
        out.append(payload)
        return CRC16.append(out)
    }

    /// 取帧内 payload（跳过 5A+len 与末尾 CRC）
    static func payload(of frame: Data) -> Data? {
        guard frame.count > 5, frame[0] == 0x5A else { return nil }
        return frame.subdata(in: 3..<(frame.count - 2))
    }

    /// 帧体（跳过 2 字节类型前缀，等价于 Android 侧 copyOfRange(5, len-2)）
    static func body(of frame: Data) -> Data? {
        guard frame.count > 7 else { return nil }
        return frame.subdata(in: 5..<(frame.count - 2))
    }

    static func isEncrypted(_ frame: Data) -> Bool {
        frame.count > 3 && (frame[3] & 0x08) != 0
    }

    // MARK: - 链路层预认证 F1 / F2

    static func buildPreAuthF1(random: Data) -> Data {
        var out = Hex.data(preAuthF1Prefix) ?? Data()
        out.append(random)
        return out
    }

    /// 解析车端 E1 报文里的 R_car
    /// 实际报文形如 `E1 01 03 10 | R_car16`（共 20 字节），随机数固定在 [4, 20)
    static func parsePreAuthE1(_ data: Data) -> Data? {
        guard data.count > 4, data[0] == 0xE1 else { return nil }
        if data.count >= 20 { return data.subdata(in: 4..<20) }
        return nil
    }

    /// F2 = 0xF2 | 01 | 10 | AES-CBC(SHA256(R_app)[0..16], IV=0, R_car16)
    static func buildPreAuthF2(appRandom: Data, carRandom: Data) throws -> Data {
        let key = Data(CryptoTool.sha256(appRandom).prefix(16))
        var block = Data(carRandom.prefix(16))
        if block.count < 16 { block.append(Data(repeating: 0, count: 16 - block.count)) }
        let cipher = try CryptoTool.cbc(key: key, iv: Data(count: 16), data: block, encrypt: true)
        var out = Data([0xF2, 0x01, 0x10])
        out.append(cipher.prefix(16))
        return out
    }

    // MARK: - 会话密钥推导

    /// K_temp = AES-CBC(rootKey, IV=0, Rc|Ra|0x80|0*15)[16..32]
    static func deriveKtemp(rc: Data, ra: Data, rootKey: Data) throws -> Data {
        var buf = Data(repeating: 0, count: 32)
        buf.replaceSubrange(0..<8, with: rc.prefix(8))
        buf.replaceSubrange(8..<16, with: ra.prefix(8))
        buf[16] = 0x80
        let out = try CryptoTool.cbc(key: rootKey, iv: Data(count: 16), data: buf, encrypt: true)
        return out.subdata(in: 16..<32)
    }

    /// 离线授时用：AES-CBC(K_enc, 0, Rc|Ra|K_enc[0..8]|0*8|K_enc|0*19|01)[0..16] / [16..32]
    static func deriveSessionKeys(rc: Data, ra: Data, kEnc: Data) -> (Data, Data) {
        var buf = Data(repeating: 0, count: 68)
        buf.replaceSubrange(0..<8, with: rc.prefix(8))
        buf.replaceSubrange(8..<16, with: ra.prefix(8))
        buf.replaceSubrange(16..<24, with: kEnc.prefix(8))
        buf.replaceSubrange(32..<48, with: kEnc.prefix(16))
        buf[67] = 0x01
        let digest = CryptoTool.sha256(buf)
        return (digest.prefix(16), digest.subdata(in: 16..<32))
    }

    // MARK: - 0101 会话鉴权

    /// 0101 响应两包：152 字节 + 90 字节
    static func build0101Packets(rc: Data, ra: Data, ktemp: Data, cert: Data) throws -> (Data, Data) {
        var block = Data(repeating: 0, count: 32)
        block[0] = 0x9F; block[1] = 0x36; block[2] = 0x04
        block.replaceSubrange(3..<7, with: Hex.random(4))
        block[7] = 0x9F; block[8] = 0x37; block[9] = 0x08
        block.replaceSubrange(10..<18, with: rc.prefix(8))
        block[18] = 0x80

        let iv = Data(rc.prefix(8)) + Data(ra.prefix(8))
        let cipher = try CryptoTool.cbc(key: ktemp, iv: iv, data: block, encrypt: true)

        var buf = Data(repeating: 0, count: 228)
        var offset = 0
        func put(_ hexString: String) {
            guard let d = Hex.data(hexString) else { return }
            buf.replaceSubrange(offset..<(offset + d.count), with: d)
            offset += d.count
        }
        put("01010001000181DC7781D7")
        put("5A080000000000000000")
        put("9F3B1000000000000000000000000000000000")

        buf[offset] = 0x9F; buf[offset + 1] = 0x3E; buf[offset + 2] = 0x08
        buf.replaceSubrange((offset + 3)..<(offset + 11), with: ra.prefix(8))
        offset += 11

        buf[offset] = 0x9F; buf[offset + 1] = 0x05; buf[offset + 2] = 0x81; buf[offset + 3] = 0x89
        buf.replaceSubrange((offset + 4)..<(offset + 4 + cert.count), with: cert.prefix(137))
        offset += 4 + cert.count

        buf[offset] = 0x73; buf[offset + 1] = 0x20
        offset += 2

        buf.replaceSubrange(offset..<(offset + 32), with: cipher)
        offset += 32

        buf[offset] = 0x90
        buf[offset + 1] = 0x00

        var first = Data(repeating: 0, count: 150)
        first[0] = 0x5A; first[1] = 0x00; first[2] = 0x93; first[3] = 0x01; first[4] = 0x00
        first.replaceSubrange(5..<150, with: buf.prefix(145))

        var second = Data(repeating: 0, count: 88)
        second[0] = 0x5A; second[1] = 0x00; second[2] = 0x55; second[3] = 0x03; second[4] = 0x01
        second.replaceSubrange(5..<88, with: buf.subdata(in: 145..<228))

        return (CRC16.append(first), CRC16.append(second))
    }

    /// 从车端 7740 报文算出 48 字节会话确认密文
    static func sessionAckCipher48(car7740Frame: Data, rc: Data, ra: Data, ktemp: Data) throws -> Data {
        let hex = Hex.string(car7740Frame)
        guard let range = hex.range(of: "7740") else { return Data(count: 48) }
        let start = hex.distance(from: hex.startIndex, to: range.upperBound)
        guard start + 128 <= hex.count else { return Data(count: 48) }
        let cipherHex = String(hex[hex.index(hex.startIndex, offsetBy: start)..<hex.index(hex.startIndex, offsetBy: start + 128)])
        guard let cipher = Hex.data(cipherHex) else { return Data(count: 48) }

        let iv = Data(rc.prefix(8)) + Data(ra.prefix(8))
        let plain = try CryptoTool.cbc(key: ktemp, iv: iv, data: cipher, encrypt: false)

        var block = Data(repeating: 0, count: 46)
        block.replaceSubrange(0..<35, with: plain.subdata(in: 7..<42))
        block[35] = 0x9F; block[36] = 0x37; block[37] = 0x08
        block.replaceSubrange(38..<46, with: rc.prefix(8))

        var pre = Data(repeating: 0, count: 48)
        pre.replaceSubrange(0..<32, with: CryptoTool.sha256(block))
        pre[32] = 0x80

        return try CryptoTool.cbc(key: ktemp, iv: iv, data: pre, encrypt: true)
    }

    /// 0101 会话确认帧（66 字节）
    static func buildSessionAckFrame(_ cipher48: Data) -> Data {
        var f = Data(repeating: 0, count: 64)
        f[0] = 0x5A; f[1] = 0x00; f[2] = 0x3D; f[3] = 0x14; f[4] = 0x00
        f[5] = 0x01; f[6] = 0x01; f[7] = 0x00; f[8] = 0x01; f[9] = 0x00
        f[10] = 0x01; f[11] = 0x34; f[12] = 0x77; f[13] = 0x30
        f.replaceSubrange(14..<62, with: cipher48.prefix(48))
        f[62] = 0x90; f[63] = 0x00
        return CRC16.append(f)
    }

    // MARK: - 加密帧

    /// 组一个加密帧：payload 明文按 0x80 填充后 AES-CBC
    static func encryptedFrame(type: UInt8, key: Data, iv: Data, plaintext: Data) throws -> Data {
        var data = plaintext
        let pad = 16 - (data.count % 16)
        data.append(0x80)
        if pad > 1 { data.append(Data(repeating: 0, count: pad - 1)) }
        let cipher = try CryptoTool.cbc(key: key, iv: iv, data: data, encrypt: true)
        var payload = Data([type, 0x00])
        payload.append(cipher)
        return frame(payload: payload)
    }

    /// 解密密文（去掉 0x80 填充）
    static func decrypt(cipher: Data, key: Data, iv: Data) throws -> Data {
        let plain = try CryptoTool.cbc(key: key, iv: iv, data: cipher, encrypt: false)
        var end = plain.count
        while end > 0 && plain[end - 1] == 0x00 { end -= 1 }
        if end > 0 && plain[end - 1] == 0x80 { end -= 1 }
        return plain.subdata(in: 0..<end)
    }

    // MARK: - 心跳回执

    /// 0302 心跳保活回执（44 字节，非加密）
    static func heartbeatAck(from plaintext0302: Data) -> Data {
        var f = Data(repeating: 0, count: 44)
        f[0] = 0x5A; f[1] = 0x00; f[2] = 0x29; f[3] = 0x00; f[4] = 0x00
        f[5] = 0x03; f[6] = 0x02; f[7] = 0x00; f[8] = 0x01; f[9] = 0x00
        f[10] = 0x03; f[11] = 0x20
        if plaintext0302.count >= 36 {
            f.replaceSubrange(12..<44, with: plaintext0302.subdata(in: 4..<36))
        }
        return CRC16.append(f)
    }

    /// RKE Trace 帧
    static func rkeTrace(sequence: UInt8) -> Data {
        frame(payload: Data([0x10, 0x00, 0x80, 0x90, 0x01, 0x03, 0xB0, 0x03, sequence]))
    }

    // MARK: - 离线授时（0305）

    /// 离线授时签名：AES-CBC(K_sess,0, nonce4|time16|0x80|…)[0..16] || AES-CMAC(K_sess, nonce4|time16)
    static func offlineRtcSignature(key: Data, nonce4: Data, timeString: Data) throws -> Data {
        var msg = Data(nonce4.prefix(4))
        msg.append(timeString.prefix(16))

        var block = Data(repeating: 0, count: 32)
        block.replaceSubrange(0..<min(20, msg.count), with: msg.prefix(20))
        block[20] = 0x80
        let sig = try CryptoTool.cbc(key: key, iv: Data(count: 16), data: block, encrypt: true)

        let mac = try CryptoTool.cmac(key: key, message: msg)
        var out = Data(sig.prefix(16))
        out.append(mac)
        return out
    }

    /// 0305 授时帧（65 字节）
    static func rtcFrame(nonce4: Data, timeString: Data, signature: Data) -> Data {
        var body = Data(repeating: 0, count: 56)
        body[0] = 0x01; body[1] = 0x36; body[2] = 0x03; body[3] = 0x34
        body.replaceSubrange(4..<8, with: nonce4.prefix(4))
        body.replaceSubrange(8..<24, with: timeString.prefix(16))
        body.replaceSubrange(24..<56, with: signature.prefix(32))

        var f = Data(repeating: 0, count: 63)
        f[0] = 0x5A; f[1] = 0x00; f[2] = 0x3C; f[3] = 0x00; f[4] = 0x00; f[5] = 0x03; f[6] = 0x05
        f.replaceSubrange(7..<63, with: body)
        return CRC16.append(f)
    }

    /// 0206 校准表：既支持带 CRC 的整帧，也支持 104 字节裸载荷
    static func calibrateFrame(from hex: String) -> Data? {
        guard let data = Hex.data(hex), !data.isEmpty else { return nil }
        if data[0] == 0x5A, data.count > 8, CRC16.isValid(data) { return data }
        guard data.count >= 104 else { return nil }
        var payload = Data([0x00, 0x00, 0x02, 0x06, 0x00, 0x01, 0x00, 0x01, UInt8(data.count & 0xFF)])
        payload.append(data)
        return frame(payload: payload)
    }

    /// 授时用的 16 字节时间串：yyyyMMdd'T'HHmmss'Z'（UTC）
    static func timeString(from date: Date = Date()) -> Data {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "UTC")
        formatter.dateFormat = "yyyyMMdd'T'HHmmss'Z'"
        return Data(formatter.string(from: date).utf8)
    }
}
