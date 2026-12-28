import Foundation
import SwiftUI

@MainActor
final class AppState: ObservableObject {

    @Published var profile: KeyProfile {
        didSet {
            key.profile = profile
            Store.save(profile)
        }
    }

    let key: ICCEKey

    init() {
        let loaded = Store.load()
        profile = loaded
        key = ICCEKey()
        key.profile = loaded
    }

    var hasValidCredential: Bool { profile.isUsable }
}

enum Store {

    private static let profileKey = "imkey.profile.v1"

    static func load() -> KeyProfile {
        guard let data = UserDefaults.standard.data(forKey: profileKey),
              let profile = try? JSONDecoder().decode(KeyProfile.self, from: data) else {
            return KeyProfile()
        }
        return profile
    }

    static func save(_ profile: KeyProfile) {
        guard let data = try? JSONEncoder().encode(profile) else { return }
        UserDefaults.standard.set(data, forKey: profileKey)
    }
}
