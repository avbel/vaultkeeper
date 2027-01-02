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
    /// CS_VALID, CS_HARD, CS_KILL and CS_RUNTIME of xnu's cs_blobs.h: code that is intact and
    /// cannot have been injected into.
    private static let requiredStatus: UInt32 = 0x1 | 0x100 | 0x200 | 0x10000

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

    static func isRunning(_ cdhash: Data, behind token: audit_token_t) -> Bool {
        var token = token
        let pid = pid_t(bitPattern: token.val.5)
        var status: UInt32 = 0
        guard
            csops_audittoken(pid, statusOperation, &status, MemoryLayout<UInt32>.size, &token) == 0,
            status & requiredStatus == requiredStatus
        else {
            return false
        }
        var running = [UInt8](repeating: 0, count: cdhashLength)
        guard csops_audittoken(pid, cdhashOperation, &running, cdhashLength, &token) == 0 else {
            return false
        }
        return Data(running) == cdhash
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
