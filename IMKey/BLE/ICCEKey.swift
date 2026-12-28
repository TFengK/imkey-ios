import Foundation
import Combine
import CoreBluetooth

// MARK: - 车控动作

enum KeyAction: String, CaseIterable, Identifiable {
    case unlock
    case lock
    case trunk
    case trunkPause
    case find
    case chargePort

    var id: String { rawValue }

    var title: String {
        switch self {
        case .unlock: return "解锁"
        case .lock: return "上锁"
        case .trunk: return "后备箱"
        case .trunkPause: return "尾门暂停"
        case .find: return "寻车"
        case .chargePort: return "充电口"
        }
    }

    var symbol: String {
        switch self {
        case .unlock: return "lock.open.fill"
        case .lock: return "lock.fill"
        case .trunk: return "car.rear"
        case .trunkPause: return "pause.circle"
        case .find: return "light.beacon.max"
        case .chargePort: return "bolt.car"
        }
    }

    /// 0203 控车指令码（功能码 + 状态位）
    var commandHex: String {
        switch self {
        case .unlock: return "0203010500"
        case .lock: return "0203010501"
        case .trunk: return "0203020500"
        case .trunkPause: return "0203020502"
        case .find: return "02030304"
        case .chargePort: return "0203060500"
        }
    }

    /// 0204 挑战请求（按功能域分组）
    var challengeRequest: String {
        switch self {
        case .unlock, .lock: return "0204010101"
        case .trunk, .trunkPause, .chargePort: return "0204010102"
        case .find: return "0204010103"
        }
    }
}

enum SessionPhase: Equatable {
    case idle
    case bluetoothOff
    case unauthorized
    case scanning
    case connecting
    case discovering
    case preAuth
    case handshaking
    case active
    case failed(String)

    var text: String {
        switch self {
        case .idle: return "未连接"
        case .bluetoothOff: return "蓝牙未开启"
        case .unauthorized: return "未授权蓝牙"
        case .scanning: return "正在搜索车辆"
        case .connecting: return "连接中"
        case .discovering: return "读取车辆服务"
        case .preAuth: return "链路层预认证"
        case .handshaking: return "会话鉴权中"
        case .active: return "已就绪"
        case .failed(let msg): return "失败：\(msg)"
        }
    }

    var isBusy: Bool {
        switch self {
        case .connecting, .discovering, .preAuth, .handshaking: return true
        default: return false
        }
    }
}

struct LogEntry: Identifiable {
    let id = UUID()
    let time = Date()
    let tag: String
    let text: String
    let direction: Direction

    enum Direction { case info, tx, rx, warn, success }
}

struct DeviceEntry: Identifiable, Equatable {
    var id: UUID { peripheral.identifier }
    let peripheral: CBPeripheral
    var name: String
    var rssi: Int
    var lastSeen: Date

    static func == (lhs: DeviceEntry, rhs: DeviceEntry) -> Bool {
        lhs.peripheral.identifier == rhs.peripheral.identifier
    }
}

// MARK: - 车钥匙主控制器

@MainActor
final class ICCEKey: NSObject, ObservableObject {

    // MARK: 对外状态

    @Published var phase: SessionPhase = .idle
    @Published var devices: [DeviceEntry] = []
    @Published var logs: [LogEntry] = []
    @Published var connectedName: String?
    @Published var lockStateText = "—"
    @Published var powerStateText = "—"
    @Published var doorStateText = ""
    @Published var isAuthenticated = false
    @Published var lastActionResult: String?
    @Published var isExecuting = false

    var profile = KeyProfile()

    var isPhaseBusy: Bool { phase.isBusy }

    // MARK: 扫描与连接（内部）

    var central: CBCentralManager!
    var peripheral: CBPeripheral?
    var activeWrite: CBCharacteristic?

    let writeUUID = CBUUID(string: ICCE.uuidCharWrite)
    let notifyUUID = CBUUID(string: ICCE.uuidCharNotify)
    let infoUUID = CBUUID(string: ICCE.uuidCharInfo)
    let writeUUID2 = CBUUID(string: ICCE.uuidCharWrite2)
    let notifyUUID2 = CBUUID(string: ICCE.uuidCharNotify2)

    var writeChar: CBCharacteristic?      // FFE9
    var notifyChar: CBCharacteristic?     // FFEA
    var infoChar: CBCharacteristic?       // FFE1
    var writeChar2: CBCharacteristic?     // FFFD
    var notifyChar2: CBCharacteristic?    // FFFE

    var pendingServiceCount = 0
    var discoveredServiceCount = 0

    // MARK: 会话密钥

    var appRandom = Data()
    var carRandom = Data()
    var rc = Data()
    var ra = Data()
    var ktemp = Data()
    var rcRa: Data { rc + ra }

    // MARK: 车控事务

    var pendingAction: KeyAction?
    var actionTimeout: DispatchWorkItem?
    var rkeSequence: UInt8 = 0
    var handshakeActivated = false
    var rtcSent = false
    var calibrateSent = false
    var receiptSent = false
    var lastAcked0304 = ""

    // MARK: 写队列

    var writeQueue: [(data: Data, char: CBCharacteristic?, desc: String)] = []
    var isWriting = false

    var savedIdentifier: UUID? {
        get { UserDefaults.standard.string(forKey: "savedPeripheral").flatMap(UUID.init(uuidString:)) }
        set { UserDefaults.standard.set(newValue?.uuidString, forKey: "savedPeripheral") }
    }

    // MARK: 生命周期

    override init() {
        super.init()
        central = CBCentralManager(delegate: self, queue: .main)
    }

    // MARK: 扫描 / 连接

    func startScan() {
        guard central.state == .poweredOn else {
            phase = central.state == .unauthorized ? .unauthorized : .bluetoothOff
            log("SCAN", "蓝牙不可用（\(central.state.rawValue)）", .warn)
            return
        }
        devices.removeAll()
        phase = .scanning
        central.scanForPeripherals(withServices: nil,
                                   options: [CBCentralManagerScanOptionAllowDuplicatesKey: true])
        log("SCAN", "开始搜索附近蓝牙设备…")
        Task {
            try? await Task.sleep(nanoseconds: 12_000_000_000)
            if self.phase == .scanning { self.stopScan() }
        }
    }

    func stopScan() {
        central.stopScan()
        if phase == .scanning { phase = .idle }
        log("SCAN", "停止搜索，共发现 \(devices.count) 个设备")
    }

    func connect(_ device: DeviceEntry) {
        stopScan()
        if let old = peripheral, old.state != .disconnected {
            central.cancelPeripheralConnection(old)
        }
        resetSession()
        peripheral = device.peripheral
        device.peripheral.delegate = self
        phase = .connecting
        log("LINK", "正在连接 \(device.name)…")
        central.connect(device.peripheral, options: nil)
    }

    func connectSaved() {
        guard let id = savedIdentifier else {
            log("LINK", "还没有记住的车，先搜索连接一次")
            return
        }
        guard central.state == .poweredOn else {
            log("LINK", "蓝牙未就绪", .warn)
            return
        }
        guard let p = central.retrievePeripherals(withIdentifiers: [id]).first else {
            log("LINK", "系统缓存里找不到上次的车，请手动搜索连接一次", .warn)
            return
        }
        resetSession()
        peripheral = p
        p.delegate = self
        phase = .connecting
        log("LINK", "正在自动连接上次的车…")
        central.connect(p, options: nil)
    }

    func disconnect() {
        if let p = peripheral, p.state != .disconnected {
            central.cancelPeripheralConnection(p)
        }
        resetSession()
        phase = .idle
        connectedName = nil
    }

    func resetSession() {
        isAuthenticated = false
        handshakeActivated = false
        rtcSent = false
        calibrateSent = false
        receiptSent = false
        lastAcked0304 = ""
        pendingAction = nil
        actionTimeout?.cancel()
        appRandom = Data(); carRandom = Data(); rc = Data(); ra = Data(); ktemp = Data()
        writeQueue.removeAll(); isWriting = false
        activeWrite = nil
        writeChar = nil; notifyChar = nil; infoChar = nil; writeChar2 = nil; notifyChar2 = nil
        pendingServiceCount = 0; discoveredServiceCount = 0
        lockStateText = "—"; powerStateText = "—"; doorStateText = ""; isExecuting = false
    }

    // MARK: 车控

    func perform(_ action: KeyAction) {
        guard profile.isUsable else {
            lastActionResult = "未导入凭证，无法控车"
            log("WARN", "未导入 137 字节证书 / 根密钥，无法发起车控", .warn)
            return
        }
        guard isAuthenticated else {
            lastActionResult = "会话未就绪（等鉴权完成）"
            log("WARN", "当前会话尚未完成鉴权，指令未发送", .warn)
            return
        }
        guard pendingAction == nil else {
            log("WARN", "上一个动作还在执行中，请稍候", .warn)
            return
        }

        pendingAction = action
        isExecuting = true
        lastActionResult = "\(action.title) 发送中…"
        rkeSequence &+= 1

        enqueue(ICCE.rkeTrace(sequence: rkeSequence), to: activeWrite, desc: "RKE Trace")
        sendChallengeRequest(for: action)

        actionTimeout?.cancel()
        let work = DispatchWorkItem { [weak self] in
            Task { @MainActor in
                guard let self, self.pendingAction == action else { return }
                self.pendingAction = nil
                self.isExecuting = false
                self.lastActionResult = "\(action.title) 超时（车端无响应）"
                self.log("WARN", "\(action.title) 超时：4 秒内未收到车端回执", .warn)
            }
        }
        actionTimeout = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 4.0, execute: work)
    }

    /// 调试用：直接发一串 hex
    func sendRaw(hex: String) {
        guard let data = Hex.data(hex) else { log("WARN", "hex 格式非法", .warn); return }
        enqueue(data, to: activeWrite ?? writeChar, desc: "手动发送")
    }

    // MARK: 写队列

    func enqueue(_ data: Data, to char: CBCharacteristic?, desc: String) {
        writeQueue.append((data, char, desc))
        pump()
    }

    func pump() {
        guard !isWriting else { return }
        guard let p = peripheral, p.state == .connected else { return }
        guard !writeQueue.isEmpty else { return }

        let item = writeQueue.removeFirst()
        guard let target = item.char ?? activeWrite ?? writeChar else {
            log("WARN", "没有可写的特征值，丢弃：\(item.desc)", .warn)
            pump()
            return
        }

        isWriting = true
        let limit = p.maximumWriteValueLength(for: .withResponse)
        let useResponse = item.data.count <= max(limit, 20)
        log("TX", "\(item.desc) → \(target.uuid.uuidString.suffix(8)) (\(item.data.count)B)\n\(Hex.pretty(item.data))", .tx)

        if useResponse {
            p.writeValue(item.data, for: target, type: .withResponse)
            DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) { [weak self] in
                Task { @MainActor in
                    guard let self, self.isWriting else { return }
                    self.log("TX", "等写入回调超时，继续下一包", .warn)
                    self.isWriting = false
                    self.pump()
                }
            }
        } else {
            p.writeValue(item.data, for: target, type: .withoutResponse)
            isWriting = false
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.05) { [weak self] in
                Task { @MainActor in self?.pump() }
            }
        }
    }

    // MARK: 日志

    func log(_ tag: String, _ text: String, _ dir: LogEntry.Direction = .info) {
        logs.append(LogEntry(tag: tag, text: text, direction: dir))
        if logs.count > 400 { logs.removeFirst(logs.count - 400) }
    }

    func clearLogs() { logs.removeAll() }
}
