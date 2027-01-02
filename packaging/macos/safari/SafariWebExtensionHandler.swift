import Foundation
import SafariServices
import os

/// Safari starts one request per `sendNativeMessage` and takes one reply for it. The daemon's
/// socket is a stream with ids and unasked-for events, so `Bridge` keeps the socket between
/// requests and answers each one by its id.
@objc(SafariWebExtensionHandler)
final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {
    func beginRequest(with context: NSExtensionContext) {
        let item = context.inputItems.first as? NSExtensionItem
        let message = item?.userInfo?[SFExtensionMessageKey] as? [String: Any]
        let started = Date()
        Bridge.shared.handle(message ?? [:]) { reply in
            let waited = Date().timeIntervalSince(started)
            log.info("reply after \(waited, format: .fixed(precision: 1)) s")
            let response = NSExtensionItem()
            response.userInfo = [SFExtensionMessageKey: reply]
            context.completeRequest(returningItems: [response])
        }
    }
}

let log = Logger(subsystem: "org.vaultkeeper.safari", category: "bridge")

typealias Reply = ([String: Any]) -> Void

/// Matches one JS port to one daemon connection. The extension process can end between two
/// messages; a port that outlived it is told `closed` and reconnects.
final class Bridge {
    static let shared = Bridge()

    private let lock = NSLock()
    private var connections: [String: DaemonConnection] = [:]

    private init() {
        log.info("extension process started, pid \(getpid())")
        // Now, while the app on disk is still the one this process came from.
        _ = ListenerCheck.containingApp
        _ = ListenerCheck.ownCodeAtStart
    }

    func handle(_ message: [String: Any], reply: @escaping Reply) {
        guard let session = message["session"] as? String else {
            reply(["closed": "bad_request"])
            return
        }
        if message["close"] as? Bool == true {
            take(session)?.close(reason: "closed")
            reply(["frames": [Any]()])
            return
        }
        guard let body = message["body"] as? [String: Any], let id = body["id"] as? Int else {
            reply(["closed": "bad_request"])
            return
        }
        let connection = message["open"] as? Bool == true ? open(session) : find(session)
        guard let connection else {
            log.info("message for a session this process does not have")
            reply(["closed": "extension_restarted"])
            return
        }
        connection.send(body, id: id, reply: reply)
    }

    private func open(_ session: String) -> DaemonConnection {
        let stale: [DaemonConnection] = lock.withLock {
            let idle = connections.values.filter { $0.isIdle }
            return connections.count >= 2 ? idle : []
        }
        for old in stale {
            old.closeIfIdle()
        }
        let connection = DaemonConnection { [weak self] in _ = self?.take(session) }
        lock.withLock { connections[session] = connection }
        connection.start()
        return connection
    }

    private func find(_ session: String) -> DaemonConnection? {
        lock.withLock { connections[session] }
    }

    private func take(_ session: String) -> DaemonConnection? {
        lock.withLock { connections.removeValue(forKey: session) }
    }
}
