import Foundation
import CoreBluetooth

// MARK: - CoreBluetooth 委托

extension ICCEKey: CBCentralManagerDelegate {

    nonisolated func centralManagerDidUpdateState(_ central: CBCentralManager) {
        Task { @MainActor in
            switch central.state {
            case .poweredOn:
                self.log("BLE", "蓝牙已就绪")
                if self.phase == .bluetoothOff || self.phase == .unauthorized { self.phase = .idle }
            case .poweredOff:
                self.phase = .bluetoothOff
                self.log("BLE", "蓝牙已关闭", .warn)
            case .unauthorized:
                self.phase = .unauthorized
                self.log("BLE", "未获得蓝牙权限，请到系统设置中允许", .warn)
            default:
                break
            }
        }
    }

    nonisolated func centralManager(_ central: CBCentralManager,
                                    didDiscover peripheral: CBPeripheral,
                                    advertisementData: [String: Any],
                                    rssi RSSI: NSNumber) {
        let localName = (advertisementData[CBAdvertisementDataLocalNameKey] as? String) ?? ""
        let displayName = peripheral.name ?? (localName.isEmpty ? "未命名设备" : localName)
        let identifier = peripheral.identifier
        let rssi = RSSI.intValue
        Task { @MainActor in
            guard self.phase == .scanning || self.phase == .idle else { return }
            let entry = DeviceEntry(peripheral: peripheral, name: displayName, rssi: rssi, lastSeen: Date())
            if let idx = self.devices.firstIndex(where: { $0.peripheral.identifier == identifier }) {
                self.devices[idx] = entry
            } else {
                self.devices.append(entry)
                self.log("SCAN", "发现 \(displayName)  RSSI \(rssi)")
            }
            self.devices.sort { $0.rssi > $1.rssi }
        }
    }

    nonisolated func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        Task { @MainActor in
            self.peripheral = peripheral
            peripheral.delegate = self
            self.connectedName = peripheral.name ?? "车辆"
            self.savedIdentifier = peripheral.identifier
            self.phase = .discovering
            self.log("LINK", "已连接，开始发现服务…", .success)
            peripheral.discoverServices(nil)
        }
    }

    nonisolated func centralManager(_ central: CBCentralManager,
                                    didFailToConnect peripheral: CBPeripheral,
                                    error: Error?) {
        let reason = error?.localizedDescription ?? "未知原因"
        Task { @MainActor in
            self.phase = .failed(reason)
            self.log("LINK", "连接失败：\(reason)", .warn)
        }
    }

    nonisolated func centralManager(_ central: CBCentralManager,
                                    didDisconnectPeripheral peripheral: CBPeripheral,
                                    error: Error?) {
        let reason = error?.localizedDescription ?? "正常断开"
        Task { @MainActor in
            self.log("LINK", "连接已断开：\(reason)", .warn)
            self.resetSession()
            self.phase = .idle
            self.connectedName = nil
        }
    }
}

extension ICCEKey: CBPeripheralDelegate {

    nonisolated func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        let serviceList = peripheral.services ?? []
        let count = serviceList.count
        let summary = serviceList.map { String($0.uuid.uuidString.uppercased().prefix(8)) }.joined(separator: ",")
        Task { @MainActor in
            guard count > 0 else {
                self.phase = .failed("没有发现任何服务")
                self.log("GATT", "未发现服务，确认车机蓝牙已被唤醒", .warn)
                return
            }
            self.pendingServiceCount = count
            self.discoveredServiceCount = 0
            self.log("GATT", "发现 \(count) 个服务：\(summary)")
        }
        for service in serviceList {
            peripheral.discoverCharacteristics(nil, for: service)
        }
    }

    nonisolated func peripheral(_ peripheral: CBPeripheral,
                                didDiscoverCharacteristicsFor service: CBService,
                                error: Error?) {
        let characteristics = service.characteristics ?? []
        Task { @MainActor in
            for char in characteristics {
                let uuid = char.uuid.uuidString.uppercased()
                if uuid == ICCE.uuidCharWrite { self.writeChar = char }
                else if uuid == ICCE.uuidCharNotify { self.notifyChar = char }
                else if uuid == ICCE.uuidCharInfo { self.infoChar = char }
                else if uuid == ICCE.uuidCharWrite2 { self.writeChar2 = char }
                else if uuid == ICCE.uuidCharNotify2 { self.notifyChar2 = char }
            }
            self.discoveredServiceCount += 1
            if self.discoveredServiceCount >= self.pendingServiceCount {
                self.beginHandshake()
            }
        }
    }

    nonisolated func peripheral(_ peripheral: CBPeripheral,
                                didUpdateNotificationStateFor characteristic: CBCharacteristic,
                                error: Error?) {
        let uuid = characteristic.uuid
        let notifying = characteristic.isNotifying
        let message = error?.localizedDescription
        Task { @MainActor in
            if let message {
                self.log("GATT", "订阅 \(uuid.uuidString.suffix(8)) 失败：\(message)", .warn)
                return
            }
            guard notifying else { return }
            self.log("GATT", "已订阅通知 \(uuid.uuidString.suffix(8))")

            let id = uuid.uuidString.uppercased()
            let isICCEChannel = (id == ICCE.uuidCharNotify)
            let isFallbackChannel = (self.notifyChar == nil && id == ICCE.uuidCharNotify2)
            if isICCEChannel || isFallbackChannel {
                if self.appRandom.isEmpty { self.sendPreAuthF1() }
            }
        }
    }

    nonisolated func peripheral(_ peripheral: CBPeripheral,
                                didUpdateValueFor characteristic: CBCharacteristic,
                                error: Error?) {
        guard error == nil, let data = characteristic.value, !data.isEmpty else { return }
        Task { @MainActor in
            self.handleIncoming(data, from: characteristic)
        }
    }

    nonisolated func peripheral(_ peripheral: CBPeripheral,
                                didWriteValueFor characteristic: CBCharacteristic,
                                error: Error?) {
        let message = error?.localizedDescription
        Task { @MainActor in
            if let message { self.log("TX", "写入失败：\(message)", .warn) }
            self.isWriting = false
            self.pump()
        }
    }

    nonisolated func peripheral(_ peripheral: CBPeripheral, didReadRSSI RSSI: NSNumber, error: Error?) {
        let rssi = RSSI.intValue
        let identifier = peripheral.identifier
        Task { @MainActor in
            guard let idx = self.devices.firstIndex(where: { $0.peripheral.identifier == identifier }) else { return }
            self.devices[idx].rssi = rssi
        }
    }
}

// MARK: - 握手状态机

extension ICCEKey {

    // MARK: 链路层预认证

    func beginHandshake() {
        let hasICCE = (writeChar != nil && notifyChar != nil)
        let hasLegacy = (writeChar2 != nil && notifyChar2 != nil)
        log("GATT", "特征值 FFE9=\(writeChar != nil) FFEA=\(notifyChar != nil) FFE1=\(infoChar != nil) FFFD=\(writeChar2 != nil) FFFE=\(notifyChar2 != nil)")

        guard hasICCE || hasLegacy else {
            phase = .failed("缺少 ICCE 通道")
            log("GATT", "这个设备没有车机蓝牙通道（FFE8/FFF0），换一个设备试试", .warn)
            return
        }

        activeWrite = writeChar2 ?? writeChar
        phase = .preAuth

        if let info = infoChar, info.properties.contains(.read) {
            peripheral?.readValue(for: info)
        }
        if let notify = notifyChar {
            peripheral?.setNotifyValue(true, for: notify)
        } else if let notify2 = notifyChar2 {
            peripheral?.setNotifyValue(true, for: notify2)
        }
    }

    func sendPreAuthF1() {
        appRandom = Hex.random(16)
        let frame = ICCE.buildPreAuthF1(random: appRandom)
        enqueue(frame, to: writeChar ?? writeChar2, desc: "F1 预认证")
        log("PREAUTH", "已发送 F1，手机随机数 R_app=\(Hex.string(appRandom))", .tx)
    }

    // MARK: 收包分发

    func handleIncoming(_ data: Data, from characteristic: CBCharacteristic) {
        let hex = Hex.string(data)
        let first = data[0]

        if first == 0xE1 {
            log("PREAUTH", "收到车端 E1：\(hex)", .rx)
            guard let carRand = ICCE.parsePreAuthE1(data) else {
                log("PREAUTH", "E1 中没有解析出车端随机数", .warn)
                return
            }
            carRandom = carRand
            do {
                let f2 = try ICCE.buildPreAuthF2(appRandom: appRandom, carRandom: carRandom)
                enqueue(f2, to: writeChar ?? writeChar2, desc: "F2 预认证响应")
                log("PREAUTH", "已回复 F2（AES-CBC，密钥=SHA256(R_app) 前 16 字节）", .tx)
            } catch {
                log("PREAUTH", "F2 计算失败：\(error.localizedDescription)", .warn)
            }
            return
        }

        if first == 0xE2 {
            log("PREAUTH", "收到车端 E2：\(hex)", .rx)
            if data.count >= 4 && data[3] == 0x00 {
                phase = .handshaking
                log("PREAUTH", "链路层预认证通过，进入 ICCE 会话握手", .success)
                if let info = infoChar { peripheral?.setNotifyValue(true, for: info) }
                if let notify2 = notifyChar2, !notify2.isNotifying {
                    peripheral?.setNotifyValue(true, for: notify2)
                }
            } else {
                phase = .failed("预认证被拒绝")
                log("PREAUTH", "预认证失败：\(hex)", .warn)
            }
            return
        }

        if first == 0x5A {
            handleICCEFrame(data, from: characteristic)
            return
        }

        log("RX", "\(characteristic.uuid.uuidString.suffix(8)) ← \(hex)", .rx)
        if hex.hasPrefix("020181") {
            log("INFO", "车端报告：手机钥匙已配对")
        }
    }

    func handleICCEFrame(_ frame: Data, from characteristic: CBCharacteristic) {
        let id = characteristic.uuid.uuidString.uppercased()
        if id == ICCE.uuidCharNotify, let w = writeChar { activeWrite = w }
        if id == ICCE.uuidCharNotify2, let w = writeChar2 { activeWrite = w }

        log("RX", "\(characteristic.uuid.uuidString.suffix(8)) ← \(Hex.pretty(frame))", .rx)

        guard CRC16.isValid(frame) else {
            log("WARN", "CRC 校验失败，忽略该帧", .warn)
            return
        }

        let frameHex = Hex.string(frame)
        guard var logical = ICCE.body(of: frame) else { return }

        if ICCE.isEncrypted(frame) {
            guard ktemp.count == 16 else {
                log("WARN", "收到加密帧但会话密钥尚未建立，忽略", .warn)
                return
            }
            do {
                logical = try ICCE.decrypt(cipher: logical, key: ktemp, iv: rcRa)
            } catch {
                log("WARN", "解密失败：\(error.localizedDescription)", .warn)
                return
            }
        }

        let body = Hex.string(logical)

        if body.hasPrefix("020801") {
            sendFixed(ICCE.fixed0208, desc: "0208 能力集响应")
            return
        }

        if frameHex.contains("7740") && body.hasPrefix("010101") {
            do {
                let cipher = try ICCE.sessionAckCipher48(car7740Frame: frame, rc: rc, ra: ra, ktemp: ktemp)
                sendFixed(Hex.string(ICCE.buildSessionAckFrame(cipher)), desc: "0101 会话确认 7730")
                log("SESSION", "已回复会话确认（48 字节密文）", .success)
            } catch {
                log("SESSION", "会话确认计算失败：\(error.localizedDescription)", .warn)
            }
            return
        }

        if body.hasPrefix("010101"), let rcHex = Self.sliceAfterTag(frameHex, tag: "9F3708", length: 16) {
            guard let rcData = Hex.data(rcHex), rcData.count == 8 else { return }
            rc = rcData
            ra = Hex.random(8)
            guard let root = profile.rootKey else {
                log("WARN", "缺少根密钥，无法推导 K_temp", .warn)
                return
            }
            do {
                ktemp = try ICCE.deriveKtemp(rc: rc, ra: ra, rootKey: root)
                let (p1, p2) = try ICCE.build0101Packets(rc: rc, ra: ra, ktemp: ktemp, cert: profile.certData ?? Data())
                enqueue(p1, to: activeWrite, desc: "0101 会话响应 1/2")
                enqueue(p2, to: activeWrite, desc: "0101 会话响应 2/2")
                log("SESSION", "Rc=\(rcHex)  Ra=\(Hex.string(ra))  已生成 K_temp，发出双包会话响应", .tx)
            } catch {
                log("SESSION", "0101 组包失败：\(error.localizedDescription)", .warn)
            }
            return
        }

        if body.hasPrefix("0302020100") {
            sendEncrypted(type: 0x08, plaintextHex: "0302000100020100", desc: "0302 会话鉴权响应")
            isAuthenticated = true
            log("SESSION", "会话鉴权完成，可以发车控指令", .success)
            return
        }

        if body.hasPrefix("020601") {
            if !calibrateSent {
                calibrateSent = true
                sendFixed(ICCE.fixedCalibrateTrace, desc: "8090 校准 Trace")
                let calibrateHex = profile.calibrateHex.isEmpty ? ICCE.defaultCalibrate : profile.calibrateHex
                if let cf = ICCE.calibrateFrame(from: calibrateHex) {
                    enqueue(cf, to: activeWrite, desc: "0206 校准表")
                }
            }
            return
        }

        if body.hasPrefix("030401060104") || body.hasPrefix("030401070405") || body.hasPrefix("030401060304") {
            handleRtcRequest(body: body)
            return
        }

        if body.hasPrefix("8089") {
            log("WHITELIST", "收到白名单切片（\(body.count / 2) 字节）")
            return
        }

        if body.hasPrefix("8090") {
            log("TRACE", "车端 Trace 回执：\(body)")
            return
        }

        if body.hasPrefix("03020320") {
            parseStatus(logical)
            enqueue(ICCE.heartbeatAck(from: logical), to: activeWrite, desc: "0302 心跳回执")
            return
        }

        if body.hasPrefix("02040001000104") && body.count >= 22 {
            let challengeHex = String(body.dropFirst(14).prefix(8))
            log("CHAL", "收到车端挑战字：\(challengeHex)")
            if let ch = Hex.data(challengeHex) { sendCommandWith(challenge: ch) }
            return
        }

        if body.hasPrefix("0203000100") {
            log("ACK", "车端已受理控车指令，等待机构动作回执…")
            return
        }
        if body.hasPrefix("02030001"), logical.count >= 5 {
            failPending("车端拒绝受理（错误码 0x\(String(format: "%02X", logical[4]))）")
            return
        }

        if body.hasPrefix("0303") {
            handleReceipt(logical)
            return
        }

        if body.hasPrefix("020101") {
            log("ONLINE", "车端请求广播激活，回复 0301 + 020100")
            sendFixed(ICCE.fixed0301, desc: "0301 手机在线状态")
            sendFixed(ICCE.fixed020100, desc: "020100 广播就绪")
            handshakeActivated = true
            phase = .active
            return
        }

        if body.hasPrefix("030100") {
            log("ONLINE", "车端确认手机在线（030100）", .success)
            phase = .active
            return
        }

        if body.hasPrefix("030500") {
            log("RTC", "车端已接受授时（030500）", .success)
            return
        }

        if body.hasPrefix("03020402") {
            log("WARN", "车端反馈异常 03020402（凭据无效或车辆未就绪）", .warn)
            return
        }

        log("INFO", "未处理帧：\(body)")
    }

    // MARK: 车控指令

    func sendChallengeRequest(for action: KeyAction) {
        guard let plaintext = Hex.data(action.challengeRequest) else { return }
        do {
            let frame = try ICCE.encryptedFrame(type: 0x18, key: ktemp, iv: rcRa, plaintext: plaintext)
            enqueue(frame, to: activeWrite, desc: "0204 挑战请求 · \(action.title)")
        } catch {
            log("ERROR", "0204 组帧失败：\(error.localizedDescription)", .warn)
        }
    }

    func sendCommandWith(challenge: Data) {
        guard let action = pendingAction, let cmd = Hex.data(action.commandHex) else { return }
        var plaintext = cmd
        plaintext.append(challenge)
        do {
            let frame = try ICCE.encryptedFrame(type: 0x18, key: ktemp, iv: rcRa, plaintext: plaintext)
            enqueue(frame, to: activeWrite, desc: "0203 控车指令 · \(action.title)")
        } catch {
            log("ERROR", "0203 组帧失败：\(error.localizedDescription)", .warn)
        }
    }

    // MARK: 授时

    func handleRtcRequest(body: String) {
        // 车端会重复下发同一条 0304，只处理一次
        guard body != lastAcked0304 else { return }
        lastAcked0304 = body
        log("RTC", "车端请求授时：\(body)")

        var nonceHex: String?
        if body.hasPrefix("030401060104"), body.count >= 20 {
            nonceHex = String(body.dropFirst(12).prefix(8))
            sendFixed(ICCE.fixed0304Trace, desc: "8090 授时 Trace")
            sendFixed(ICCE.fixed0304Ack, desc: "0304 确认回执")
        } else if body.hasPrefix("030401060304"), body.count >= 20 {
            nonceHex = String(body.dropFirst(12).prefix(8))
            sendFixed(ICCE.fixedWhitelistTrace, desc: "8090 同步 Trace")
            sendFixed(ICCE.fixed0304AckType03, desc: "0304 Type03 确认回执")
        } else if body.hasPrefix("030401070405"), body.count >= 22 {
            nonceHex = String(body.dropFirst(14).prefix(8))
            sendFixed(ICCE.fixed0304Trace, desc: "8090 授时 Trace")
            sendFixed(ICCE.fixed0304Ack, desc: "0304 确认回执")
        } else {
            log("RTC", "未知的 0304 子类型，忽略", .warn)
            return
        }

        guard let hex = nonceHex, let nonce = Hex.data(hex), nonce.count == 4 else {
            log("RTC", "没有解析出 4 字节随机数", .warn)
            return
        }
        guard !rtcSent else { return }
        rtcSent = true

        guard let kEnc = profile.kEnc, kEnc.count == 16 else {
            log("RTC", "证书里没有 K_enc，跳过离线授时", .warn)
            return
        }

        let (kSess, _) = ICCE.deriveSessionKeys(rc: rc, ra: ra, kEnc: kEnc)
        let timeString = ICCE.timeString()
        do {
            let sig = try ICCE.offlineRtcSignature(key: kSess, nonce4: nonce, timeString: timeString)
            enqueue(ICCE.rtcFrame(nonce4: nonce, timeString: timeString, signature: sig),
                    to: activeWrite, desc: "0305 离线授时")
            log("RTC", "已用证书内 K_enc 本地算签授时（\(String(data: timeString, encoding: .utf8) ?? "")），不需要联网", .tx)
        } catch {
            log("RTC", "离线授时签名失败：\(error.localizedDescription)", .warn)
        }
    }

    // MARK: 回执

    func handleReceipt(_ logical: Data) {
        let body = Hex.string(logical)
        if !receiptSent {
            receiptSent = true
            sendEncrypted(type: 0x18, plaintextHex: ICCE.receipt0303, desc: "0303 动作回执")
        }

        var code: UInt8 = 0
        if body.hasPrefix("03030108"), logical.count >= 12 {
            code = logical[logical.count - 2]
        } else if body.hasPrefix("03030001"), logical.count >= 5 {
            code = logical[4]
        } else if logical.count >= 5 {
            code = logical[logical.count - 1]
        }

        actionTimeout?.cancel()
        let name = pendingAction?.title ?? "指令"
        pendingAction = nil
        isExecuting = false

        if code == 0 {
            lastActionResult = "\(name) 成功"
            log("RESULT", "\(name) 执行成功", .success)
        } else {
            lastActionResult = "\(name) 失败（0x\(String(format: "%02X", code))）"
            log("RESULT", "\(name) 失败，错误码 0x\(String(format: "%02X", code))", .warn)
        }
    }

    // MARK: 状态解析

    func parseStatus(_ payload: Data) {
        guard payload.count >= 17 else { return }
        let powerMode = payload[6]
        let lockRaw = payload[14]
        let doorRaw = payload[15]
        let trunkRaw = payload[16]

        switch lockRaw & 0x0F {
        case 0: lockStateText = "已解锁"
        case 3: lockStateText = "已闭锁"
        default: lockStateText = "过渡态 0x\(String(format: "%02X", lockRaw & 0x0F))"
        }

        switch powerMode & 0x0F {
        case 0: powerStateText = (powerMode & 0x20) != 0 ? "休眠" : "下电"
        case 1: powerStateText = "ACC"
        case 2: powerStateText = "座舱通电"
        default: powerStateText = "READY"
        }

        var parts: [String] = []
        if doorRaw & 0x03 != 0 { parts.append("主驾门未关") }
        if doorRaw & 0x0C != 0 { parts.append("左后门未关") }
        if doorRaw & 0x30 != 0 { parts.append("副驾门未关") }
        if doorRaw & 0xC0 != 0 { parts.append("右后门未关") }
        if trunkRaw & 0x06 != 0 { parts.append("后备箱未关") }
        if trunkRaw & 0x01 != 0 { parts.append("前机盖未关") }
        doorStateText = parts.joined(separator: " · ")
    }

    func failPending(_ reason: String) {
        actionTimeout?.cancel()
        let name = pendingAction?.title ?? "指令"
        pendingAction = nil
        isExecuting = false
        lastActionResult = "\(name) 失败：\(reason)"
        log("RESULT", "\(name) 失败：\(reason)", .warn)
    }

    // MARK: 组帧发送

    func sendFixed(_ hex: String, desc: String) {
        guard let data = Hex.data(hex) else { return }
        enqueue(data, to: activeWrite ?? writeChar, desc: desc)
    }

    func sendEncrypted(type: UInt8, plaintextHex: String, desc: String) {
        guard let plaintext = Hex.data(plaintextHex) else { return }
        do {
            let frame = try ICCE.encryptedFrame(type: type, key: ktemp, iv: rcRa, plaintext: plaintext)
            enqueue(frame, to: activeWrite, desc: desc)
        } catch {
            log("ERROR", "\(desc) 组帧失败：\(error.localizedDescription)", .warn)
        }
    }

    /// 从 hex 串里找 tag，返回其后 length 个 hex 字符
    static func sliceAfterTag(_ hex: String, tag: String, length: Int) -> String? {
        guard let range = hex.range(of: tag) else { return nil }
        let start = hex.distance(from: hex.startIndex, to: range.upperBound)
        guard start + length <= hex.count else { return nil }
        let from = hex.index(hex.startIndex, offsetBy: start)
        let to = hex.index(from, offsetBy: length)
        return String(hex[from..<to])
    }
}
