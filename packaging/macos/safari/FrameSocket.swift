import Foundation

enum FrameError: Error {
    case noContainer
    case switchedOff
    case pathTooLong
    case tooLarge
    case notAnObject
    case system(String, Int32)
}

/// The daemon's framing: a little-endian u32 length, then that many bytes of JSON.
final class FrameSocket {
    /// `BROWSER_MAX_FRAME` in crates/ipc.
    private static let maxFrame = 64 * 1024

    private let descriptor: Int32

    init(path: String) throws {
        descriptor = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else {
            throw FrameError.system("socket", errno)
        }
        // A throw from here on still runs `deinit`, which closes the descriptor.
        try connect(to: path)
    }

    /// Runs only once the reader thread has let go, so its descriptor is never reused under it.
    deinit {
        if descriptor >= 0 {
            Darwin.close(descriptor)
        }
    }

    /// Wakes a reader blocked in `read`.
    func shutdown() {
        Darwin.shutdown(descriptor, SHUT_RDWR)
    }

    /// The process that last used the other end; before the daemon accepts, the one listening.
    func peer() throws -> audit_token_t {
        var token = audit_token_t()
        var size = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(descriptor, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &size) == 0 else {
            throw FrameError.system("peer", errno)
        }
        return token
    }

    func write(_ object: [String: Any]) throws {
        let body = try JSONSerialization.data(withJSONObject: object)
        guard body.count <= Self.maxFrame else {
            throw FrameError.tooLarge
        }
        let header = withUnsafeBytes(of: UInt32(body.count).littleEndian) { Data($0) }
        try writeAll(header + body)
    }

    /// `nil` once the daemon has closed the connection.
    func read() throws -> [String: Any]? {
        guard let header = try readExactly(4) else {
            return nil
        }
        let length = header.reversed().reduce(0) { $0 << 8 | Int($1) }
        guard length <= Self.maxFrame else {
            throw FrameError.tooLarge
        }
        guard let body = try readExactly(length) else {
            return nil
        }
        guard let object = try JSONSerialization.jsonObject(with: body) as? [String: Any] else {
            throw FrameError.notAnObject
        }
        return object
    }

    private func connect(to path: String) throws {
        // Without it a write to a daemon that quit would kill the extension process.
        var on: Int32 = 1
        setsockopt(
            descriptor, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: address.sun_path) else {
            throw FrameError.pathTooLong
        }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
        let size = socklen_t(MemoryLayout<sockaddr_un>.size)
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(descriptor, $0, size)
            }
        }
        guard result == 0 else {
            throw FrameError.system("connect", errno)
        }
    }

    private func writeAll(_ data: Data) throws {
        try data.withUnsafeBytes { buffer in
            var sent = 0
            while sent < buffer.count {
                let count = Darwin.write(
                    descriptor, buffer.baseAddress! + sent, buffer.count - sent)
                if count < 0 && errno == EINTR {
                    continue
                }
                guard count > 0 else {
                    throw FrameError.system("write", errno)
                }
                sent += count
            }
        }
    }

    private func readExactly(_ length: Int) throws -> Data? {
        var data = Data(count: length)
        let complete = try data.withUnsafeMutableBytes { buffer -> Bool in
            var received = 0
            while received < length {
                let count = Darwin.read(
                    descriptor, buffer.baseAddress! + received, length - received)
                if count < 0 && errno == EINTR {
                    continue
                }
                guard count >= 0 else {
                    throw FrameError.system("read", errno)
                }
                if count == 0 {
                    return false
                }
                received += count
            }
            return true
        }
        return complete ? data : nil
    }
}
