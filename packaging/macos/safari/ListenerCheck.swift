import Foundation
import Security

/// Asks the kernel which code is on the other end of a socket. SecCode would not do: after an
/// in-place update it reads the new file on disk and refuses the daemon that still runs.
///
/// Not public, but the only way to learn a running process's cdhash without reading its file.
@_silgen_name("csops_audittoken")
private func csops_audittoken(
    _ pid: pid_t, _ operation: UInt32, _ buffer: UnsafeMutableRawPointer, _ size: Int,
    _ token: UnsafeMutablePointer<audit_token_t>
) -> Int32

/// A barrier, not a proof: a socket names the process that last used its other end, so the check
/// is repeated before every message (docs/solutions/BROWSERS.md, section 16).
enum ListenerCheck {
    private static let statusOperation: UInt32 = 0
    private static let cdhashOperation: UInt32 = 5
    private static let cdhashLength = 20
    /// CS_VALID and CS_RUNTIME of xnu's cs_blobs.h: code that is intact and refuses injected code.
    /// Not CS_HARD and CS_KILL: a Mac with System Integrity Protection off does not set them for
    /// the hardened runtime, and the kernel clears CS_VALID when it finds a changed page anyway.
    private static let requiredStatus: UInt32 = 0x1 | 0x10000
    /// CS_DEBUGGED: a debugger was attached, which allows changed code without clearing CS_VALID.
    private static let debuggedStatus: UInt32 = 0x1000_0000

    /// The app around this extension, or nil where the sandbox does not let us read it, as in the
    /// user's own folders (it does in /Applications). Read once: an update on disk must not change what the
    /// extension process that belongs to the running daemon expects.
    static let containingApp: Data? = {
        do {
            return try cdhashOfContainingApp()
        } catch {
            log.error("cannot identify the app: \(String(describing: error), privacy: .public)")
            return nil
        }
    }()

    struct RunningCode: CustomStringConvertible {
        let status: UInt32
        let cdhash: Data

        var description: String {
            let digits = cdhash.map { String(format: "%02x", $0) }.joined()
            return "status 0x\(String(status, radix: 16)), cdhash \(digits)"
        }
    }

    static func isRunning(_ cdhash: Data, behind token: audit_token_t) -> Bool {
        guard let code = runningCode(behind: token) else {
            return false
        }
        return code.status & requiredStatus == requiredStatus
            && code.status & debuggedStatus == 0 && code.cdhash == cdhash
    }

    static func runningCode(behind token: audit_token_t) -> RunningCode? {
        var token = token
        let pid = pid_t(bitPattern: token.val.5)
        var status: UInt32 = 0
        guard
            csops_audittoken(pid, statusOperation, &status, MemoryLayout<UInt32>.size, &token) == 0
        else {
            return nil
        }
        var running = [UInt8](repeating: 0, count: cdhashLength)
        guard csops_audittoken(pid, cdhashOperation, &running, cdhashLength, &token) == 0 else {
            return nil
        }
        return RunningCode(status: status, cdhash: Data(running))
    }

    private static func cdhashOfContainingApp() throws -> Data {
        guard let identifier = AppLauncher.appIdentifier else {
            throw FrameError.system("VaultkeeperAppIdentifier", 0)
        }
        var ownCode: SecCode?
        try check("own code", SecCodeCopySelf([], &ownCode))
        var ownStatic: SecStaticCode?
        try check("own static code", SecCodeCopyStaticCode(ownCode!, [], &ownStatic))
        guard let team = try signingInfo(ownStatic!)[kSecCodeInfoTeamIdentifier] as? String else {
            throw FrameError.system("own team", 0)
        }

        var app: SecStaticCode?
        try check("app", SecStaticCodeCreateWithPath(AppLauncher.appURL as CFURL, [], &app))
        // Apple's Developer ID: the intermediate certificate and the leaf carry these markers.
        let text = """
            anchor apple generic \
            and certificate 1[field.1.2.840.113635.100.6.2.6] exists \
            and certificate leaf[field.1.2.840.113635.100.6.1.13] exists \
            and certificate leaf[subject.OU] = "\(team)" and identifier "\(identifier)"
            """
        var requirement: SecRequirement?
        try check("requirement", SecRequirementCreateWithString(text as CFString, [], &requirement))
        // The resources do not matter here and take long to hash.
        let flags = SecCSFlags(rawValue: kSecCSDoNotValidateResources)
        try check("app signature", SecStaticCodeCheckValidity(app!, flags, requirement))
        guard let cdhash = try signingInfo(app!)[kSecCodeInfoUnique] as? Data else {
            throw FrameError.system("app cdhash", 0)
        }
        return cdhash
    }

    /// Whether an update put another version of this extension on disk. Safari keeps using this
    /// process, which the updated app refuses, until it ends.
    static var ownCodeWasReplaced: Bool {
        guard let started = ownCodeAtStart, let current = cdhash(at: Bundle.main.bundleURL) else {
            return false
        }
        return started != current
    }

    static let ownCodeAtStart = cdhash(at: Bundle.main.bundleURL)

    static func cdhash(at url: URL) -> Data? {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code else {
            return nil
        }
        return try? signingInfo(code)[kSecCodeInfoUnique] as? Data
    }

    private static func signingInfo(_ code: SecStaticCode) throws -> [CFString: Any] {
        var info: CFDictionary?
        let flags = SecCSFlags(rawValue: kSecCSSigningInformation)
        try check("signing information", SecCodeCopySigningInformation(code, flags, &info))
        return info as? [CFString: Any] ?? [:]
    }

    private static func check(_ what: String, _ status: OSStatus) throws {
        guard status == errSecSuccess else {
            throw FrameError.system(what, status)
        }
    }
}
