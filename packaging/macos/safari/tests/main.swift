import Foundation
import os

// Built by scripts/test-safari-listener.sh together with the extension's own sources.
let log = Logger(subsystem: "org.vaultkeeper.safari.tests", category: "listener")

/// Accepts one connection and answers it like the daemon does.
func serve(_ path: String) throws {
    let listener = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
    var address = sockaddr_un()
    address.sun_family = sa_family_t(AF_UNIX)
    withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: Array(path.utf8)) }
    let bound = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.bind(listener, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
    guard bound == 0, listen(listener, 1) == 0 else {
        throw FrameError.system("listen", errno)
    }
    let client = accept(listener, nil, nil)
    let body = Data(#"{"ok":true}"#.utf8)
    let header = withUnsafeBytes(of: UInt32(body.count).littleEndian) { Data($0) }
    _ = (header + body).withUnsafeBytes { Darwin.write(client, $0.baseAddress, $0.count) }
    // Until the client hangs up.
    var byte: UInt8 = 0
    _ = Darwin.read(client, &byte, 1)
}

func answersAs(_ cdhash: String, at path: String) throws -> Bool {
    let socket = try FrameSocket(path: path)
    guard try socket.read() != nil else {
        throw FrameError.system("welcome", 0)
    }
    let digits = Array(cdhash)
    let expected = stride(from: 0, to: digits.count, by: 2).compactMap {
        UInt8(String(digits[$0...$0 + 1]), radix: 16)
    }
    let peer = try socket.peer()
    let code = ListenerCheck.runningCode(behind: peer)?.description ?? "errno \(errno)"
    FileHandle.standardError.write(Data("  pid \(peer.val.5): \(code)\n".utf8))
    return ListenerCheck.isRunning(Data(expected), behind: peer)
}

let arguments = CommandLine.arguments
switch arguments[1] {
case "serve":
    try serve(arguments[2])
case "cdhash":
    let cdhash = ListenerCheck.cdhash(at: URL(fileURLWithPath: arguments[2]))
    print(cdhash?.map { String(format: "%02x", $0) }.joined() ?? "none")
default:
    print(try answersAs(arguments[3], at: arguments[2]) ? "daemon" : "stranger")
}
