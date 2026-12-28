import SwiftUI

// MARK: - 根视图

struct RootView: View {
    @EnvironmentObject var app: AppState

    var body: some View {
        TabView {
            ControlPage(key: app.key)
                .tabItem { Label("控车", systemImage: "car.fill") }
            DevicePage(key: app.key)
                .tabItem { Label("连接", systemImage: "dot.radiowaves.left.and.right") }
            CredentialPage()
                .tabItem { Label("凭证", systemImage: "key.fill") }
            LogPage(key: app.key)
                .tabItem { Label("日志", systemImage: "text.alignleft") }
        }
        .accentColor(.cyan)
    }
}

// MARK: - 控车页

struct ControlPage: View {
    @ObservedObject var key: ICCEKey
    @State private var showDebug = false
    @State private var rawHex = ""

    private let columns = [GridItem(.flexible(), spacing: 12), GridItem(.flexible(), spacing: 12)]

    var body: some View {
        NavigationView {
            ScrollView {
                VStack(spacing: 16) {
                    statusCard

                    LazyVGrid(columns: columns, spacing: 12) {
                        ForEach(KeyAction.allCases) { action in
                            actionButton(action)
                        }
                    }

                    if let result = key.lastActionResult {
                        Text(result)
                            .font(.footnote)
                            .foregroundColor(.secondary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }

                    Button(action: { showDebug.toggle() }) {
                        Text(showDebug ? "收起调试" : "调试发送")
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }

                    if showDebug {
                        VStack(spacing: 8) {
                            TextField("要发送的 hex", text: $rawHex)
                                .textFieldStyle(.roundedBorder)
                                .font(.system(.caption, design: .monospaced))
                            Button("发送") {
                                key.sendRaw(hex: rawHex)
                                rawHex = ""
                            }
                            .buttonStyle(.bordered)
                        }
                    }
                }
                .padding(16)
            }
            .background(Color.black.ignoresSafeArea())
            .navigationTitle("智己钥匙")
        }
        .navigationViewStyle(.stack)
    }

    private var statusCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text(key.connectedName ?? "未连接")
                    .font(.headline)
                Spacer()
                Text(key.phase.text)
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
            HStack(spacing: 22) {
                stateItem(title: "车锁", value: key.lockStateText)
                stateItem(title: "电源", value: key.powerStateText)
                stateItem(title: "会话", value: key.isAuthenticated ? "已鉴权" : "未鉴权")
            }
            if !key.doorStateText.isEmpty {
                Text(key.doorStateText)
                    .font(.caption)
                    .foregroundColor(.orange)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(white: 0.12))
        .cornerRadius(14)
    }

    private func stateItem(title: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.caption2).foregroundColor(.secondary)
            Text(value).font(.subheadline)
        }
    }

    private func actionButton(_ action: KeyAction) -> some View {
        Button {
            key.perform(action)
        } label: {
            VStack(spacing: 8) {
                Image(systemName: action.symbol).font(.system(size: 26))
                Text(action.title).font(.footnote)
            }
            .frame(maxWidth: .infinity)
            .frame(height: 84)
            .background(Color(white: 0.15))
            .cornerRadius(14)
        }
        .buttonStyle(.plain)
        .disabled(!key.isAuthenticated || key.isExecuting)
        .opacity(key.isAuthenticated ? 1.0 : 0.45)
    }
}

// MARK: - 连接页

struct DevicePage: View {
    @ObservedObject var key: ICCEKey

    var body: some View {
        NavigationView {
            List {
                Section(header: Text("当前连接")) {
                    HStack {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(key.connectedName ?? "无")
                            Text(key.phase.text)
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                        Spacer()
                        if key.connectedName != nil {
                            Button("断开") { key.disconnect() }
                                .font(.caption)
                        }
                    }
                    Button("自动连接上次的车") { key.connectSaved() }
                        .font(.footnote)
                }

                Section(header: HStack {
                    Text("附近设备（\(key.devices.count)）")
                    Spacer()
                    Button(key.phase == .scanning ? "停止" : "搜索") {
                        if key.phase == .scanning { key.stopScan() } else { key.startScan() }
                    }
                    .font(.caption)
                }) {
                    ForEach(key.devices) { device in
                        Button {
                            key.connect(device)
                        } label: {
                            HStack {
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(device.name).foregroundColor(.primary)
                                    Text("RSSI \(device.rssi)")
                                        .font(.caption2)
                                        .foregroundColor(.secondary)
                                }
                                Spacer()
                                Image(systemName: "chevron.right")
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                            }
                        }
                    }
                }
            }
            .navigationTitle("连接车辆")
        }
        .navigationViewStyle(.stack)
    }
}

// MARK: - 凭证页

struct CredentialPage: View {
    @EnvironmentObject var app: AppState
    @State private var text = ""
    @State private var message = ""

    var body: some View {
        NavigationView {
            Form {
                Section(header: Text("当前凭证")) {
                    Text("VIN：\(app.profile.vinDisplay)")
                    Text("有效期：\(app.profile.validityDisplay)")
                    Text(app.profile.isUsable ? "状态：可用" : "状态：缺少证书或根密钥")
                }

                Section(header: Text("导入：粘贴安卓版导出的 JSON")) {
                    TextEditor(text: $text)
                        .frame(minHeight: 170)
                        .font(.system(.caption, design: .monospaced))
                        .disableAutocorrection(true)
                        .autocapitalization(.none)
                    Button("解析并保存") { importJSON() }
                }

                if !message.isEmpty {
                    Section {
                        Text(message).font(.footnote)
                    }
                }

                Section(header: Text("已保存的 JSON")) {
                    Text(app.profile.toJSON())
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundColor(.secondary)
                }
            }
            .navigationTitle("凭证")
        }
        .navigationViewStyle(.stack)
    }

    private func importJSON() {
        guard var p = KeyProfile.fromJSON(text) else {
            message = "解析失败：请确认粘贴的是完整 JSON（含 raw_key_info 与 root_aes_key）"
            return
        }
        p.parseDerived()
        app.profile = p
        message = "已导入：VIN \(p.vinDisplay)，\(p.isUsable ? "可蓝牙控车" : "缺少证书或根密钥")"
        text = ""
    }
}

// MARK: - 日志页

struct LogPage: View {
    @ObservedObject var key: ICCEKey

    var body: some View {
        NavigationView {
            List(key.logs) { entry in
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text("[\(entry.tag)]")
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundColor(color(for: entry.direction))
                        Spacer()
                        Text(entry.time, style: .time)
                            .font(.system(size: 10))
                            .foregroundColor(.secondary)
                    }
                    Text(entry.text)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundColor(.secondary)
                }
            }
            .listStyle(.plain)
            .navigationTitle("蓝牙日志")
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("清空") { key.clearLogs() }
                        .font(.caption)
                }
            }
        }
        .navigationViewStyle(.stack)
    }

    private func color(for direction: LogEntry.Direction) -> Color {
        switch direction {
        case .tx: return .cyan
        case .rx: return .green
        case .warn: return .orange
        case .success: return .yellow
        case .info: return .gray
        }
    }
}
