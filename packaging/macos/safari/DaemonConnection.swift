import Foundation

/// One socket to the daemon. All state belongs to `queue`; only the blocking reads happen on a
/// thread of their own.
final class DaemonConnection {
    private static let protocolVersion = 1
    /// Safari drops an idle background without closing its port, and the daemon serves only a few
    /// connections, so one nobody uses must not stay open. Longer than Safari's own 30 s.
    private static let idleTimeoutSeconds: TimeInterval = 45
    /// A message that still arrives was never sent, so the script may connect and repeat it.
    private static let idleReason = "extension_restarted"
    private static let untrustedReason = "untrusted_daemon"
    /// For the last reply to reach Safari; well below `RESTART_WAIT_MS` in session.ts.
    private static let replyTime: TimeInterval = 0.3

    private let queue = DispatchQueue(label: "org.vaultkeeper.safari.connection")
    private let onClose: () -> Void
    private var socket: FrameSocket?
    private var waiting: [Int: Reply] = [:]
    private var events: [Any] = []
    private var closedReason: String?
    private var idleWork: DispatchWorkItem?
    private let stateLock = NSLock()
    private var _isIdle = true

    var isIdle: Bool {
        stateLock.withLock { _isIdle }
    }

    init(onClose: @escaping () -> Void) {
        self.onClose = onClose
    }

    func start() {
        queue.async { self.connect() }
    }

    func send(_ body: [String: Any], id: Int, reply: @escaping Reply) {
        queue.async {
            guard let socket = self.socket, self.closedReason == nil else {
                reply(self.closedReply())
                return
            }
            self.cancelIdleTimer()
            self.waiting[id] = reply
            self.updateIdleFlag()
            do {
                guard try self.isDaemon(socket) else {
                    self.refuse(Self.untrustedReason)
                    return
                }
                try socket.write(body)
            } catch FrameError.tooLarge {
                self.waiting[id] = nil
                self.updateIdleFlag()
                self.armIdleTimerIfNeeded()
                reply(["frames": [["id": id, "ok": false, "error": "bad_request"]]])
            } catch {
                self.finish(reason: "disconnected")
            }
        }
    }

    func close(reason: String) {
        queue.async { self.finish(reason: reason) }
    }

    func closeIfIdle() {
        queue.async {
            if self.waiting.isEmpty {
                self.finish(reason: Self.idleReason)
            }
        }
    }

    private func connect() {
        guard ListenerCheck.containingApp != nil else {
            finish(reason: "app_unreadable")
            return
        }
        do {
            let socket = try AppLauncher.connect(sharedFolder: Self.sharedFolder())
            let hello: [String: Any] = [
                "protocol": Self.protocolVersion,
                "caller": ["kind": "safari"],
                // The daemon fills this in itself: it trusts our signature, not our word.
                "parent": ["pid": 0, "executable": "", "browser": NSNull()],
            ]
            try socket.write(hello)
            guard let welcome = try socket.read() else {
                log.error("the daemon refused this extension's code")
                refuse("untrusted_extension")
                return
            }
            guard welcome["ok"] as? Bool == true else {
                finish(reason: welcome["reason"] as? String ?? "internal")
                return
            }
            guard try isDaemon(socket) else {
                refuse(Self.untrustedReason)
                return
            }
            log.info("connected to the daemon")
            self.socket = socket
            armIdleTimerIfNeeded()
            Thread.detachNewThread { self.readLoop(socket) }
        } catch FrameError.switchedOff {
            finish(reason: "disabled")
        } catch {
            log.error("cannot reach the daemon: \(String(describing: error), privacy: .public)")
            finish(reason: "not_running")
        }
    }

    /// After an update Safari still talks to the old version of this process. It ends then, and the
    /// script connects again through the new one.
    private func refuse(_ reason: String) {
        guard ListenerCheck.ownCodeWasReplaced else {
            finish(reason: reason)
            return
        }
        log.info("the app was updated: this process ends")
        finish(reason: Self.idleReason)
        DispatchQueue.global().asyncAfter(deadline: .now() + Self.replyTime) {
            exit(0)
        }
    }

    private func isDaemon(_ socket: FrameSocket) throws -> Bool {
        let peer = try socket.peer()
        guard let app = ListenerCheck.containingApp, ListenerCheck.isRunning(app, behind: peer)
        else {
            let code = ListenerCheck.runningCode(behind: peer)?.description ?? "gone"
            log.error(
                "pid \(peer.val.5) answers for the daemon but is not this app: \(code, privacy: .public)")
            return false
        }
        return true
    }

    private func readLoop(_ socket: FrameSocket) {
        while let frame = try? socket.read() {
            queue.async { self.receive(frame) }
        }
        queue.async { self.finish(reason: "disconnected") }
    }

    /// Events wait for the next reply: nothing here can push to the extension's scripts.
    private func receive(_ frame: [String: Any]) {
        guard let id = frame["id"] as? Int else {
            events.append(frame)
            return
        }
        guard let reply = waiting.removeValue(forKey: id) else {
            return
        }
        updateIdleFlag()
        armIdleTimerIfNeeded()
        reply(["frames": drainEvents() + [frame]])
    }

    private func finish(reason: String) {
        guard closedReason == nil else {
            return
        }
        cancelIdleTimer()
        closedReason = reason
        log.info("connection closed: \(reason, privacy: .public)")
        socket?.shutdown()
        socket = nil
        let abandoned = waiting.values
        waiting = [:]
        updateIdleFlag()
        for reply in abandoned {
            reply(closedReply())
        }
        onClose()
    }

    private func updateIdleFlag() {
        let idle = waiting.isEmpty
        stateLock.withLock { _isIdle = idle }
    }

    private func cancelIdleTimer() {
        idleWork?.cancel()
        idleWork = nil
    }

    private func armIdleTimerIfNeeded() {
        guard closedReason == nil, waiting.isEmpty else {
            return
        }
        cancelIdleTimer()
        let work = DispatchWorkItem { [weak self] in
            guard let self, self.closedReason == nil, self.waiting.isEmpty else {
                return
            }
            self.finish(reason: Self.idleReason)
        }
        idleWork = work
        queue.asyncAfter(deadline: .now() + Self.idleTimeoutSeconds, execute: work)
    }

    private func closedReply() -> [String: Any] {
        ["closed": closedReason ?? "disconnected", "frames": drainEvents()]
    }

    private func drainEvents() -> [Any] {
        defer { events = [] }
        return events
    }

    private static func sharedFolder() throws -> URL {
        guard
            let group = Bundle.main.object(forInfoDictionaryKey: "VaultkeeperAppGroup") as? String,
            let container = FileManager.default
                .containerURL(forSecurityApplicationGroupIdentifier: group)
        else {
            throw FrameError.noContainer
        }
        return container.appendingPathComponent("ipc")
    }
}
