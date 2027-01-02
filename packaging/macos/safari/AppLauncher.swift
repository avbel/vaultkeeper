import AppKit

/// Starts the app this extension is part of when its daemon does not answer.
enum AppLauncher {
    private static let launchWait: TimeInterval = 5
    private static let pollInterval: TimeInterval = 0.2
    /// `LAUNCH_REQUEST` in app/src/os/safari.rs.
    private static let trayRequest = "launch-tray"
    /// `ENABLED` in app/src/os/safari.rs.
    private static let enabledFlag = "enabled"

    /// Vaultkeeper.app/Contents/PlugIns/VaultkeeperSafari.appex
    static var appURL: URL {
        Bundle.main.bundleURL
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    }

    /// From our own Info.plist: the sandbox may not let us read the app's.
    static var appIdentifier: String? {
        Bundle.main.object(forInfoDictionaryKey: "VaultkeeperAppIdentifier") as? String
    }

    /// Connects, starting the app first if nothing listens. Blocks for up to `launchWait`.
    static func connect(sharedFolder: URL) throws -> FrameSocket {
        guard
            FileManager.default.fileExists(
                atPath: sharedFolder.appendingPathComponent(enabledFlag).path)
        else {
            throw FrameError.switchedOff
        }
        let path = sharedFolder.appendingPathComponent("browser.sock").path
        do {
            return try FrameSocket(path: path)
        } catch FrameError.system(_, let code) where code == ENOENT || code == ECONNREFUSED {
            launchUnlessRunning(sharedFolder: sharedFolder)
        }
        let deadline = Date(timeIntervalSinceNow: launchWait)
        while true {
            Thread.sleep(forTimeInterval: pollInterval)
            do {
                return try FrameSocket(path: path)
            } catch {
                guard Date() < deadline else {
                    throw error
                }
            }
        }
    }

    /// An app that runs without a listener is still starting or could not open it: opening it
    /// again would only bring up its window.
    private static func launchUnlessRunning(sharedFolder: URL) {
        let app = appURL
        guard let identifier = appIdentifier else {
            log.error("the extension does not name its app")
            return
        }
        guard NSRunningApplication.runningApplications(withBundleIdentifier: identifier).isEmpty
        else {
            return
        }
        requestTray(in: sharedFolder)
        let configuration = NSWorkspace.OpenConfiguration()
        configuration.activates = false
        configuration.addsToRecentItems = false
        NSWorkspace.shared.openApplication(at: app, configuration: configuration) { _, error in
            if let error {
                log.error("cannot start the app: \(error.localizedDescription, privacy: .public)")
                // Otherwise the user's own next start would open no window.
                try? FileManager.default.removeItem(
                    at: sharedFolder.appendingPathComponent(trayRequest))
            }
        }
    }

    /// macOS drops launch arguments given by a sandboxed process, so `tray` travels as a file.
    private static func requestTray(in sharedFolder: URL) {
        do {
            try FileManager.default.createDirectory(
                at: sharedFolder, withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700])
            try Data().write(to: sharedFolder.appendingPathComponent(trayRequest))
        } catch {
            log.error("the app will open a window: \(error.localizedDescription, privacy: .public)")
        }
    }
}
