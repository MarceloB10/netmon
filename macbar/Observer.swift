// Observer: which server each app really connects to, and its latency (as macOS measures it on that connection).
import Foundation

final class AppObserver {
    struct Flow { let proc: String; let proto: String; let ip: String; let port: Int; let bytes: Int; let rtt: Double? }
    struct Rule {
        let id: String
        let procs: [String]             // process name prefixes; empty = any
        let match: (Flow) -> Bool
        var preferPort: Int? = nil
    }

    // Published ranges: Anthropic (API and claude.ai) and Google Meet media servers.
    static let anthropic = ["160.79.104.0/23", "2607:6bc0::/48"]
    static let meet = ["74.125.250.0/24", "74.125.247.128/32", "142.250.82.0/24",
                       "2001:4860:4864:5::/64", "2001:4860:4864:6::/64"]
    static let meetPorts: Set<Int> = [443, 3478, 19302, 19303, 19304, 19305, 19306, 19307, 19308, 19309]

    static let rules: [Rule] = [
        // Messaging websocket (TCP); Chromium's QUIC traffic goes to the API, not to messaging.
        Rule(id: "slack_app", procs: ["Slack"], match: { $0.proto == "tcp" && $0.port == 443 }),
        Rule(id: "whatsapp", procs: ["WhatsApp"], match: { $0.proto == "tcp" && ($0.port == 5222 || $0.port == 443) },
             preferPort: 5222),
        Rule(id: "claude", procs: ["Claude", "claude"], match: { f in anthropic.contains { inCIDR(f.ip, $0) } }),
        Rule(id: "zoom_meetings", procs: ["zoom.us", "CptHost", "aomhost"], match: { (8801...8810).contains($0.port) }),
        Rule(id: "meet_media", procs: [], match: { f in meetPorts.contains(f.port) && meet.contains { inCIDR(f.ip, $0) } }),
    ]

    private let url: URL
    private let token: String
    private let queue = DispatchQueue(label: "observer", qos: .utility)
    private var timer: DispatchSourceTimer?

    init(server: URL, token: String) {
        url = server.appendingPathComponent("api/observed")
        self.token = token
    }

    func start() {
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + 5, repeating: 15, leeway: .seconds(3))
        t.setEventHandler { [weak self] in self?.tick() }
        t.resume()
        timer = t
    }

    private func tick() {
        let obs = Self.observe(Self.flows())
        guard !obs.isEmpty, let body = try? JSONSerialization.data(withJSONObject: ["obs": obs]) else { return }
        var req = URLRequest(url: url, timeoutInterval: 5)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue(token, forHTTPHeaderField: "X-Netmon-Token")
        req.httpBody = body
        URLSession.shared.dataTask(with: req).resume()
    }

    /// Per app, the busiest connection (or the one on the preferred port) that matches its rule.
    static func observe(_ flows: [Flow]) -> [[String: Any]] {
        rules.compactMap { r in
            var m = flows.filter { f in (r.procs.isEmpty || r.procs.contains { f.proc.hasPrefix($0) }) && r.match(f) }
            if let p = r.preferPort, m.contains(where: { $0.port == p }) { m = m.filter { $0.port == p } }
            guard let f = m.max(by: { $0.bytes < $1.bytes }) else { return nil }
            var o: [String: Any] = ["id": r.id, "ip": f.ip, "port": f.port, "proto": f.proto]
            if let rtt = f.rtt { o["rtt"] = rtt }
            return o
        }
    }

    /// Live connections of all apps from nettop (no admin rights needed; ~20 ms).
    static func flows() -> [Flow] {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/nettop")
        p.arguments = ["-L", "1", "-n", "-x", "-J", "state,bytes_in,bytes_out,rtt_avg"]
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return [] }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return parse(String(decoding: data, as: UTF8.self))
    }

    static func parse(_ text: String) -> [Flow] {
        var out: [Flow] = []
        var proc = ""
        for line in text.split(separator: "\n") {
            let cols = line.split(separator: ",", omittingEmptySubsequences: false).map(String.init)
            guard cols.count >= 5, !cols[0].isEmpty else { continue }
            let head = cols[0]
            let kinds = ["tcp", "udp", "quic"]
            guard let kind = kinds.first(where: { head.hasPrefix($0 + "4 ") || head.hasPrefix($0 + "6 ") }) else {
                if let dot = head.lastIndex(of: ".") { proc = String(head[..<dot]) }  // "Name.pid"
                continue
            }
            guard let arrow = head.range(of: "<->") else { continue }
            let remote = String(head[arrow.upperBound...])
            let v6 = head.hasPrefix(kind + "6")
            guard let sep = remote.lastIndex(of: v6 ? "." : ":"), let port = Int(remote[remote.index(after: sep)...])
            else { continue }
            let ip = String(remote[..<sep]).components(separatedBy: "%")[0]
            guard ip != "*", isGlobal(ip) else { continue }
            let bytes = (Int(cols[2]) ?? 0) + (Int(cols[3]) ?? 0)
            let rtt = Double(cols[4].replacingOccurrences(of: " ms", with: ""))
            out.append(Flow(proc: proc, proto: kind, ip: ip, port: port, bytes: bytes, rtt: rtt))
        }
        return out
    }

    // MARK: - addresses

    static func bytes(_ ip: String) -> [UInt8]? {
        if ip.contains(":") {
            var a = in6_addr()
            guard inet_pton(AF_INET6, ip, &a) == 1 else { return nil }
            return withUnsafeBytes(of: &a) { Array($0) }
        }
        var a = in_addr()
        guard inet_pton(AF_INET, ip, &a) == 1 else { return nil }
        return withUnsafeBytes(of: &a) { Array($0) }
    }

    static func inCIDR(_ ip: String, _ cidr: String) -> Bool {
        let parts = cidr.split(separator: "/")
        guard parts.count == 2, let bits = Int(parts[1]), let a = bytes(ip), let b = bytes(String(parts[0])),
              a.count == b.count else { return false }
        for i in 0..<a.count {
            let n = min(8, max(0, bits - i * 8))
            if n == 0 { break }
            let mask = UInt8(truncatingIfNeeded: 0xFF << (8 - n))
            if a[i] & mask != b[i] & mask { return false }
        }
        return true
    }

    static func isGlobal(_ ip: String) -> Bool {
        let local = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
                     "100.64.0.0/10", "fe80::/10", "fc00::/7", "::1/128"]
        return bytes(ip) != nil && !local.contains { inCIDR(ip, $0) }
    }
}
