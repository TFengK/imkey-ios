import Foundation

/// ICCE 数字钥匙凭证
/// 137 字节目录结构（与车端 / 官方云签发一致）：
/// [0..6)    6 字节头 FFFFFFFFFFFF
/// [6..22)   16 字节签发者/密钥域标识
/// [22..54)  32 字节有效期 ASCII "20261103T201705Z20301231T000000Z"
/// [54..71)  17 字节 VIN（ASCII，标准 VIN 17 位）
/// [71..87)  16 字节 K_auth
/// [103..119) 16 字节 K_enc（离线授时/签名）
/// [121..137) 16 字节 KeyId
struct KeyProfile: Codable, Equatable {

    var vin = ""
    var bleMac = ""
    var rootAesKeyHex = ""
    var rawKeyInfoHex = ""
    var calibrateHex = ""

    var kAuthHex = ""
    var kEncHex = ""
    var keyIdHex = ""
    var validFrom = ""
    var validTo = ""

    // MARK: - 派生

    var certData: Data? { Hex.data(rawKeyInfoHex) }
    var rootKey: Data? { Hex.data(rootAesKeyHex) }
    var kEnc: Data? { Hex.data(kEncHex) }

    /// 具备蓝牙控车的最低条件：137 字节证书 + 16 字节根密钥
    var isUsable: Bool {
        rawKeyInfoHex.count == 274 && rootAesKeyHex.count == 32
            && certData != nil && rootKey != nil
    }

    var vinDisplay: String {
        vin.isEmpty ? "未解析" : vin
    }

    var validityDisplay: String {
        guard validFrom.count >= 15, validTo.count >= 15 else { return "未知" }
        return "\(formatTime(validFrom)) ~ \(formatTime(validTo))"
    }

    private func formatTime(_ raw: String) -> String {
        // 20261228T124530Z → 2026-12-28 12:45:30
        guard raw.count >= 16 else { return raw }
        let chars = Array(raw)
        let date = String(chars[0..<8])
        let time = String(chars[9..<15])
        guard date.count == 8, time.count == 6 else { return raw }
        func part(_ s: String, _ a: Int, _ b: Int) -> String {
            let arr = Array(s)
            return String(arr[a..<b])
        }
        return "\(part(date, 0, 4))-\(part(date, 4, 6))-\(part(date, 6, 8)) \(part(time, 0, 2)):\(part(time, 2, 4)):\(part(time, 4, 6))"
    }

    // MARK: - 解析

    mutating func parseDerived() {
        let hex = rawKeyInfoHex.replacingOccurrences(of: " ", with: "").uppercased()
        rawKeyInfoHex = hex
        rootAesKeyHex = rootAesKeyHex.replacingOccurrences(of: " ", with: "").uppercased()

        guard hex.count == 274, let data = Hex.data(hex), data.count == 137 else { return }

        kAuthHex = substring(hex, 142, 174)
        kEncHex = substring(hex, 206, 238)
        keyIdHex = substring(hex, 242, 274)

        let vinBytes = data.subdata(in: 54..<71)
        if let text = String(data: vinBytes, encoding: .ascii) {
            let cleaned = text.trimmingCharacters(in: CharacterSet(charactersIn: "\u{0} "))
            let valid = cleaned.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber) }
            if valid && !cleaned.isEmpty { vin = cleaned }
        }

        let validity = data.subdata(in: 22..<54)
        if let text = String(data: validity, encoding: .ascii), text.count == 32 {
            validFrom = String(text.prefix(16))
            validTo = String(text.suffix(16))
        }
    }

    private func substring(_ s: String, _ from: Int, _ to: Int) -> String {
        guard s.count >= to else { return "" }
        let start = s.index(s.startIndex, offsetBy: from)
        let end = s.index(s.startIndex, offsetBy: to)
        return String(s[start..<end])
    }

    // MARK: - 与安卓版互通的 JSON

    /// 安卓版「导入密钥」的 JSON 结构，可直接整段粘贴
    static func fromJSON(_ text: String) -> KeyProfile? {
        guard let data = text.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: data),
              let obj = json as? [String: Any] else { return nil }

        func str(_ key: String) -> String {
            if let v = obj[key] as? String { return v }
            if let v = obj[key] as? NSNumber { return v.stringValue }
            return ""
        }

        var p = KeyProfile()
        p.rawKeyInfoHex = str("raw_key_info").isEmpty ? str("rawKeyInfo") : str("raw_key_info")
        p.rootAesKeyHex = str("root_aes_key").isEmpty ? str("rootAesKey") : str("root_aes_key")
        p.bleMac = str("ble_mac").isEmpty ? str("bleMac") : str("ble_mac")
        p.vin = str("vin")
        p.calibrateHex = str("calibrate_hex")
        p.keyIdHex = str("key_id")
        p.validFrom = str("valid_from")
        p.validTo = str("valid_to")
        p.parseDerived()
        if p.rawKeyInfoHex.isEmpty && p.rootAesKeyHex.isEmpty { return nil }
        return p
    }

    func toJSON() -> String {
        let dict: [String: Any] = [
            "vin": vin,
            "ble_mac": bleMac,
            "root_aes_key": rootAesKeyHex,
            "raw_key_info": rawKeyInfoHex,
            "key_id": keyIdHex,
            "calibrate_hex": calibrateHex,
            "valid_from": validFrom,
            "valid_to": validTo
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: dict, options: [.prettyPrinted, .sortedKeys]) else { return "{}" }
        return String(data: data, encoding: .utf8) ?? "{}"
    }
}
