// Data: reads the Raspberry Pi (incremental api/live, api/history for 1 h and 24 h) and measures from the Mac
// its Wi-Fi, its traffic, the ping to the router and the speed test (networkQuality).
import AppKit
import CoreWLAN
import SystemConfiguration

struct Ping: Decodable {
    let name: String
    let kind: String
    let host: String?
    let last: Double?
    let avg5: Double?
    let jitter5: Double?
    let loss5: Double?
    let avg24: Double?
    let observed: Observed?  // server the app really uses (reported by the Mac observer)
    let via: String?         // how the Pi measures it: "ping" or "TCP 443"
}
struct Observed: Decodable {
    let ip: String
    let port: Int
    let proto: String
    let seen: Double
    let rttMac: Double?
    enum CodingKeys: String, CodingKey { case ip, port, proto, seen, rttMac = "rtt_mac" }
}
struct Diag: Decodable, Hashable { let level: String; let text: String }
struct Day: Decodable, Hashable { let date: String; let letter: String; let reasons: [String] }
struct Grade: Decodable {
    let letter: String
    let reasons: [String]
    let bloat_ms: Double?
    let bloat_src: String?
    let days: [Day]?
}
struct Outage: Decodable { let since: Double; let cause: String }
struct Usage: Decodable { let rx: Double; let tx: Double }
struct SpeedTest: Decodable, Hashable {
    let ts: Double
    let dl_bps: Double
    let ul_bps: Double
    let rpm: Double?
    let base_rtt: Double?
    let loaded_rtt: Double?
    let iface: String?
    let source: String?
    var extra: Double? { loaded_rtt.flatMap { l in base_rtt.map { l - $0 } } }
}
struct Snapshot: Decodable {
    let ts: Double
    let rx_bps: Double?
    let tx_bps: Double?
    let plan_down_mbps: Double?
    let ping: [String: Ping]
    let dns_ms: Double?
    let outage: Outage?
    let today: Usage
    let month: Usage
    let devices_online: Int?
    let diagnosis: [Diag]
    let grade: Grade?
    let router_name: String?
    let speedtest: SpeedTest?
}
private struct SeriesPayload: Decodable {
    struct S: Decodable { let wan: [[Double]]; let ping: [String: [[Double?]]] }
    let series: S
}
private struct HistoryPayload: Decodable {
    let bucket: Double
    let wan: [[Double?]]
    let ping: [String: [[Double?]]]
}

/// One sample: v nil = no reply (loss).
struct Pt { let t: Double; let v: Double? }

struct WiFiInfo {
    let standard: String?
    let band: String?
    let rssi: Int
    let noise: Int
    let rate: Double
    var label: String { [standard, band].compactMap { $0 }.joined(separator: " · ") }
    var quality: String { rssi >= -60 ? "good" : rssi >= -70 ? "fair" : "weak" }
}

/// Per-minute averages of the Mac's series, for the 1 h and 24 h ranges.
private struct MinuteAgg { var sum = 0.0; var n = 0; var lost = 0 }

/// Notifies the menu bar only when Pi data arrives (every 2 s). macOS redraws a copy of each item per
/// screen and Space on every change; observing the whole model refreshed it several times per second.
final class BarTick: ObservableObject {}

final class Model: ObservableObject {
    static let keep: Double = 900  // 15 min of fine-grained data in memory

    let server: URL
    let bar = BarTick()
    @Published var snap: Snapshot?
    @Published var connected = false
    @Published var lastOK: Date?
    @Published var down: [Pt] = []
    @Published var up: [Pt] = []
    @Published var pings: [String: [Pt]] = [:]
    @Published var macDown: [Pt] = []
    @Published var macUp: [Pt] = []
    @Published var macPing: [Pt] = []
    @Published var wifiRate: [Pt] = []
    @Published var wifi: WiFiInfo?
    @Published var iface: String?
    @Published var popoverHeight: CGFloat = 820
    @Published var speedRunning = false
    @Published var speedError: String?
    @Published var speedHistory: [SpeedTest] = []
    @Published var span: Double = UserDefaults.standard.object(forKey: "span") as? Double ?? 180 {
        didSet { UserDefaults.standard.set(span, forKey: "span"); histAt = 0; if span > Model.keep { fetchHistory() } }
    }
    @Published var compact: Bool = UserDefaults.standard.bool(forKey: "compact") {
        didSet { UserDefaults.standard.set(compact, forKey: "compact") }
    }
    /// Hours between automatic tests; 0 turns them off.
    var speedtestHours: Double { UserDefaults.standard.object(forKey: "speedtestHours") as? Double ?? 12 }

    // Raspberry Pi history for 1 h and 24 h
    @Published private(set) var hist: (range: String, bucket: Double, down: [Pt], up: [Pt], ping: [String: [Pt]])?
    private var histAt: Double = 0
    private var histInflight = false

    private var since: Double = 0
    private var failures = 0
    private var inflight = false
    private let pinger = ICMPPinger()
    private var ifPrev: (t: Double, rx: UInt32, tx: UInt32)?
    private var net: (iface: String?, router: String?, at: Double) = (nil, nil, 0)
    private let store = SCDynamicStoreCreate(nil, "homenetwork" as CFString, nil, nil)
    private var minutes: [String: [Int: MinuteAgg]] = [:]
    private var nextAutoCheck: Double = 0

    init(server: URL) {
        self.server = server
        pinger.onResult = { [weak self] t, rtt in
            guard let self else { return }
            self.macPing.append(Pt(t: t, v: rtt))
            self.macPing.sort { $0.t < $1.t }
            self.addMinute("macPing", t, rtt)
        }
        loadSpeedHistory()
    }

    // MARK: Raspberry Pi
    private func get(_ path: String, _ query: [String: String] = [:], done: @escaping (Data?) -> Void) {
        var c = URLComponents(url: server.appendingPathComponent(path), resolvingAgainstBaseURL: false)!
        if !query.isEmpty { c.queryItems = query.map { URLQueryItem(name: $0.key, value: $0.value) } }
        var req = URLRequest(url: c.url!)
        req.timeoutInterval = 6
        req.cachePolicy = .reloadIgnoringLocalCacheData
        URLSession.shared.dataTask(with: req) { data, resp, _ in
            let ok = (resp as? HTTPURLResponse)?.statusCode == 200
            DispatchQueue.main.async { done(ok ? data : nil) }
        }.resume()
    }

    func poll() {
        guard !inflight else { return }
        inflight = true
        get("api/live", ["since": String(format: "%.3f", since)]) { [weak self] data in
            let s = data.flatMap { try? JSONDecoder().decode(Snapshot.self, from: $0) }
            let p = data.flatMap { try? JSONDecoder().decode(SeriesPayload.self, from: $0) }
            self?.apply(s, p)
        }
        if span > Model.keep, Date().timeIntervalSince1970 - histAt > 60 { fetchHistory() }
    }

    private func apply(_ s: Snapshot?, _ p: SeriesPayload?) {
        inflight = false
        defer { bar.objectWillChange.send() }
        guard let s, let p else {
            failures += 1
            if failures >= 3 { connected = false }  // tolerate brief Wi-Fi or mDNS drops
            return
        }
        failures = 0
        connected = true
        lastOK = Date()
        if s.speedtest?.ts != snap?.speedtest?.ts { loadSpeedHistory() }
        snap = s
        let cutoff = s.ts - Model.keep
        merge(&down, p.series.wan.compactMap { $0.count >= 3 ? Pt(t: $0[0], v: $0[1]) : nil }, cutoff)
        merge(&up, p.series.wan.compactMap { $0.count >= 3 ? Pt(t: $0[0], v: $0[2]) : nil }, cutoff)
        var all = pings
        for (id, rows) in p.series.ping {
            var arr = all[id] ?? []
            merge(&arr, rows.compactMap { r in (r.first ?? nil).map { Pt(t: $0, v: r.count > 1 ? r[1] : nil) } }, cutoff)
            all[id] = arr
        }
        pings = all
        // 5 s overlap: a lost ping is recorded with its send time, up to 2 s later.
        since = s.ts - 5
    }

    /// Appends new points without duplicating the overlap and drops old ones.
    private func merge(_ arr: inout [Pt], _ new: [Pt], _ cutoff: Double) {
        let recent = Set(arr.suffix(40).map { Int($0.t * 1000) })
        var added = false
        for p in new where !recent.contains(Int(p.t * 1000)) {
            arr.append(p)
            added = true
        }
        if added { arr.sort { $0.t < $1.t } }
        if let i = arr.firstIndex(where: { $0.t >= cutoff }), i > 0 { arr.removeFirst(i) }
    }

    func fetchHistory() {
        guard !histInflight else { return }
        let range = span <= 3600 ? "1h" : "24h"
        histInflight = true
        get("api/history", ["range": range, "services": "1"]) { [weak self] data in
            guard let self else { return }
            self.histInflight = false
            guard let h = data.flatMap({ try? JSONDecoder().decode(HistoryPayload.self, from: $0) }) else { return }
            self.histAt = Date().timeIntervalSince1970
            let pts = { (i: Int) in h.wan.compactMap { r in (r.first ?? nil).map { Pt(t: $0, v: r.count > i ? r[i] : nil) } } }
            var ping: [String: [Pt]] = [:]
            for (id, rows) in h.ping {
                ping[id] = rows.compactMap { r in (r.first ?? nil).map { Pt(t: $0, v: r.count > 1 ? r[1] : nil) } }
            }
            self.hist = (range, h.bucket, pts(1), pts(2), ping)
        }
    }

    // MARK: series for the selected range
    private var useHist: Bool { span > Model.keep && hist?.range == (span <= 3600 ? "1h" : "24h") }

    func wanSeries() -> (down: [Pt], up: [Pt], interval: Double) {
        if useHist, let h = hist { return (h.down, h.up, h.bucket) }
        return (down, up, 2)
    }
    func piSeries(_ id: String, interval: Double) -> ([Pt], Double) {
        if useHist, let h = hist { return (h.ping[id] ?? [], h.bucket) }
        return (pings[id] ?? [], interval)
    }
    func macSeries(_ key: String) -> ([Pt], Double) {
        if span > Model.keep { return (minuteSeries(key), 60) }
        switch key {
        case "macPing": return (macPing, 1)
        case "macDown": return (macDown, 1)
        case "macUp": return (macUp, 1)
        default: return (wifiRate, 1)
        }
    }

    private func addMinute(_ key: String, _ t: Double, _ v: Double?) {
        let m = Int(t / 60) * 60
        var a = minutes[key]?[m] ?? MinuteAgg()
        if let v { a.sum += v; a.n += 1 } else { a.lost += 1 }
        minutes[key, default: [:]][m] = a
    }
    private func minuteSeries(_ key: String) -> [Pt] {
        (minutes[key] ?? [:]).sorted { $0.key < $1.key }
            .map { Pt(t: Double($0.key), v: $0.value.n > 0 ? $0.value.sum / Double($0.value.n) : nil) }
    }

    // MARK: Mac
    func sampleLocal() {
        let now = Date().timeIntervalSince1970
        if now - net.at > 10 { refreshNet(now) }
        if let name = net.iface, let (rx, tx) = ifBytes(name) {
            if let prev = ifPrev, now > prev.t {
                let dt = now - prev.t
                let drx = Double(rx &- prev.rx), dtx = Double(tx &- prev.tx)  // 32-bit counters
                if dt < 5 {
                    macDown.append(Pt(t: now, v: drx * 8 / dt))
                    macUp.append(Pt(t: now, v: dtx * 8 / dt))
                    addMinute("macDown", now, drx * 8 / dt)
                    addMinute("macUp", now, dtx * 8 / dt)
                }
            }
            ifPrev = (now, rx, tx)
        }
        wifi = currentWiFi()
        if let w = wifi {
            wifiRate.append(Pt(t: now, v: w.rate * 1e6))
            addMinute("wifiRate", now, w.rate * 1e6)
        }
        pinger.tick(target: net.router)
        let cutoff = now - Model.keep
        for kp in [\Model.macDown, \Model.macUp, \Model.macPing, \Model.wifiRate] as [ReferenceWritableKeyPath<Model, [Pt]>] {
            if let i = self[keyPath: kp].firstIndex(where: { $0.t >= cutoff }), i > 0 { self[keyPath: kp].removeFirst(i) }
        }
        if now >= nextAutoCheck {
            nextAutoCheck = now + 60
            let old = Int(now / 60) * 60 - 86400
            for k in minutes.keys { minutes[k] = minutes[k]?.filter { $0.key >= old } }
            autoSpeedTest(now)
        }
    }

    private func refreshNet(_ now: Double) {
        let v = store.flatMap { SCDynamicStoreCopyValue($0, "State:/Network/Global/IPv4" as CFString) } as? [String: Any]
        let name = v?["PrimaryInterface"] as? String
        if name != net.iface { ifPrev = nil }
        net = (name, v?["Router"] as? String, now)
        iface = name
    }

    private func currentWiFi() -> WiFiInfo? {
        guard let i = CWWiFiClient.shared().interface(), i.powerOn(), i.rssiValue() != 0,
              net.iface == nil || i.interfaceName == net.iface else { return nil }
        let band: String?
        switch i.wlanChannel()?.channelBand {
        case .band6GHz?: band = "6 GHz"
        case .band5GHz?: band = "5 GHz"
        case .band2GHz?: band = "2.4 GHz"
        default: band = nil
        }
        let std: String?
        switch i.activePHYMode().rawValue {
        case 7: std = "Wi-Fi 7"
        case 6: std = band == "6 GHz" ? "Wi-Fi 6E" : "Wi-Fi 6"
        case 5: std = "Wi-Fi 5"
        case 4: std = "Wi-Fi 4"
        default: std = nil
        }
        return WiFiInfo(standard: std, band: band, rssi: i.rssiValue(), noise: i.noiseMeasurement(), rate: i.transmitRate())
    }

    // MARK: this Mac's Wi-Fi diagnosis
    func localDiagnosis() -> [Diag] {
        var out: [Diag] = []
        let now = Date().timeIntervalSince1970
        let w = macPing.reversed().prefix { $0.t >= now - 60 }
        let ok = w.compactMap(\.v)
        let loss = w.isEmpty ? 0 : 1 - Double(ok.count) / Double(w.count)
        let mac = ok.isEmpty ? nil : ok.reduce(0, +) / Double(ok.count)
        if connected, let wired = snap?.ping["router"]?.avg5, wired < 5, w.count >= 20,
           (mac ?? 999) > 30 || loss > 0.05 {
            let detail = mac.map { "takes \(Fmt.ms($0)) to answer this Mac" } ?? "does not answer this Mac"
            out.append(Diag(level: "warning", text: "Wi-Fi is the bottleneck: the router \(detail)"
                + (loss > 0.05 ? " (\(Fmt.pct(loss * 100)) packet loss)" : "") + " versus \(Fmt.ms(wired)) over cable."))
        }
        if let wf = wifi {
            if wf.rssi < -70 {
                out.append(Diag(level: "warning", text: "Weak Wi-Fi signal on this Mac (\(wf.rssi) dBm). Move closer to the router or switch to 5 GHz."))
            } else if wf.band == "2.4 GHz" {
                out.append(Diag(level: "info", text: "This Mac is on 2.4 GHz (\(Int(wf.rate)) Mbps link). 5 GHz is usually faster."))
            }
            if wf.noise != 0, wf.rssi - wf.noise < 20 {
                out.append(Diag(level: "warning", text: "Heavy Wi-Fi interference: the signal is only \(wf.rssi - wf.noise) dB above the noise."))
            }
        }
        return out
    }

    // MARK: speed test (macOS networkQuality)
    private func loadSpeedHistory() {
        get("api/speedtests", ["limit": "8"]) { [weak self] data in
            if let rows = data.flatMap({ try? JSONDecoder().decode([SpeedTest].self, from: $0) }) { self?.speedHistory = rows }
        }
    }

    private func autoSpeedTest(_ now: Double) {
        let hours = speedtestHours
        guard hours > 0, connected, !speedRunning, let s = snap else { return }
        let last = max(s.speedtest?.ts ?? 0, UserDefaults.standard.double(forKey: "lastSpeedTs"))
        guard now - last > hours * 3600 else { return }
        // Only when the network is quiet: the test saturates the link for about 10 s.
        let plan = (s.plan_down_mbps ?? 600) * 1e6
        let busy = down.suffix(15).contains { ($0.v ?? 0) > 0.1 * plan } || up.suffix(15).contains { ($0.v ?? 0) > 0.05 * plan }
        if !busy { runSpeedTest(auto: true) }
    }

    func runSpeedTest(auto: Bool = false) {
        guard !speedRunning else { return }
        speedRunning = true
        speedError = nil
        let w = wifi
        UserDefaults.standard.set(Date().timeIntervalSince1970, forKey: "lastSpeedTs")
        DispatchQueue.global(qos: .utility).async {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/networkQuality")
            p.arguments = ["-c", "-M", "10"]
            let out = Pipe()
            p.standardOutput = out
            p.standardError = FileHandle.nullDevice
            var json: [String: Any]?
            if (try? p.run()) != nil {
                let data = out.fileHandleForReading.readDataToEndOfFile()
                p.waitUntilExit()
                json = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
            }
            DispatchQueue.main.async { self.finishSpeedTest(json, wifi: w, auto: auto) }
        }
    }

    private func finishSpeedTest(_ j: [String: Any]?, wifi w: WiFiInfo?, auto: Bool) {
        speedRunning = false
        guard let j, let dl = j["dl_throughput"] as? Double, let ul = j["ul_throughput"] as? Double else {
            speedError = "The test did not finish. Check the connection and try again."
            return
        }
        // The computer name tells tests from different Macs apart.
        let mac = (SCDynamicStoreCopyComputerName(nil, nil) as String?) ?? "Mac"
        var body: [String: Any] = ["ts": Date().timeIntervalSince1970, "dl_bps": dl, "ul_bps": ul,
                                   "source": mac + (auto ? ", automatic" : "") + (w != nil ? " (Wi-Fi)" : "")]
        body["rpm"] = j["responsiveness"] as? Double
        body["base_rtt"] = j["base_rtt"] as? Double
        body["iface"] = j["interface_name"] as? String
        body["endpoint"] = j["test_endpoint"] as? String
        if let w { body["wifi_rssi"] = w.rssi; if w.rate > 0 { body["wifi_rate"] = w.rate } }
        var req = URLRequest(url: server.appendingPathComponent("api/speedtests"))
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try? JSONSerialization.data(withJSONObject: body)
        req.timeoutInterval = 6
        URLSession.shared.dataTask(with: req) { [weak self] _, resp, _ in
            DispatchQueue.main.async {
                if (resp as? HTTPURLResponse)?.statusCode != 200 { self?.speedError = "Test done, but the Raspberry Pi did not save it." }
                self?.loadSpeedHistory()
            }
        }.resume()
    }

    // MARK: queries for the views
    func series(_ id: String) -> [Pt] { pings[id] ?? [] }
    func ping(_ id: String) -> Ping? { snap?.ping[id] }
    var services: [(id: String, p: Ping)] {
        (snap?.ping ?? [:]).filter { $0.value.kind == "service" }
            .map { ($0.key, $0.value) }.sorted { $0.p.name < $1.p.name }
    }
    var internetIds: [String] {
        (snap?.ping ?? [:]).filter { $0.value.kind == "internet" }.map(\.key).sorted()
    }
}

/// Average of the replies in the last `secs` seconds.
func recentAvg(_ pts: [Pt], _ secs: Double, now: Double = Date().timeIntervalSince1970) -> Double? {
    let xs = pts.reversed().prefix { $0.t >= now - secs }.compactMap(\.v)
    return xs.isEmpty ? nil : xs.reduce(0, +) / Double(xs.count)
}

func lastValue(_ pts: [Pt]) -> Double? { pts.last?.v }

private func ifBytes(_ name: String) -> (UInt32, UInt32)? {
    var head: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&head) == 0 else { return nil }
    defer { freeifaddrs(head) }
    var p = head
    while let cur = p {
        let a = cur.pointee
        if let addr = a.ifa_addr, addr.pointee.sa_family == UInt8(AF_LINK),
           String(cString: a.ifa_name) == name, let data = a.ifa_data {
            let d = data.assumingMemoryBound(to: if_data.self).pointee
            return (d.ifi_ibytes, d.ifi_obytes)
        }
        p = a.ifa_next
    }
    return nil
}

/// Unprivileged ICMP ping (SOCK_DGRAM) from the Mac to the router, once per second.
/// Sends and receives on its own queue so latency doesn't include main-thread waits.
final class ICMPPinger {
    var onResult: ((Double, Double?) -> Void)?
    private let q = DispatchQueue(label: "icmp", qos: .userInteractive)
    private var fd: Int32 = -1
    private var source: DispatchSourceRead?
    private var seq: UInt16 = 0
    private let ident = UInt16(truncatingIfNeeded: getpid())
    private var pending: [UInt16: (mono: UInt64, wall: Double)] = [:]

    init() {
        fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)
        guard fd >= 0 else { return }
        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: q)
        src.setEventHandler { [weak self] in self?.receive() }
        src.resume()
        source = src
    }

    private static func mono() -> UInt64 { clock_gettime_nsec_np(CLOCK_UPTIME_RAW) }

    func tick(target: String?) {
        q.async { self.send(target) }
    }

    private func deliver(_ wall: Double, _ rtt: Double?) {
        DispatchQueue.main.async { self.onResult?(wall, rtt) }
    }

    private func send(_ target: String?) {
        let now = Self.mono()
        for (s, p) in pending where now - p.mono > 2_000_000_000 {
            pending[s] = nil
            deliver(p.wall, nil)
        }
        guard fd >= 0, let target else { return }
        seq &+= 1
        var pkt = [UInt8](repeating: 0, count: 24)
        pkt[0] = 8
        pkt[4] = UInt8(ident >> 8); pkt[5] = UInt8(ident & 0xFF)
        pkt[6] = UInt8(seq >> 8); pkt[7] = UInt8(seq & 0xFF)
        var sum: UInt32 = 0
        for i in stride(from: 0, to: pkt.count, by: 2) { sum += UInt32(pkt[i]) << 8 | UInt32(pkt[i + 1]) }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        let ck = ~UInt16(sum)
        pkt[2] = UInt8(ck >> 8); pkt[3] = UInt8(ck & 0xFF)
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        guard inet_pton(AF_INET, target, &addr.sin_addr) == 1 else { return }
        let sent = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                sendto(fd, pkt, pkt.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        let wall = Date().timeIntervalSince1970
        if sent > 0 { pending[seq] = (Self.mono(), wall) } else { deliver(wall, nil) }
    }

    private func receive() {
        var buf = [UInt8](repeating: 0, count: 1500)
        let n = recv(fd, &buf, buf.count, 0)
        guard n >= 8 else { return }
        let ihl = buf[0] >> 4 == 4 ? Int(buf[0] & 0x0F) * 4 : 0  // macOS includes the IP header
        guard n >= ihl + 8, buf[ihl] == 0 else { return }
        let id = UInt16(buf[ihl + 4]) << 8 | UInt16(buf[ihl + 5])
        let sq = UInt16(buf[ihl + 6]) << 8 | UInt16(buf[ihl + 7])
        guard id == ident, let p = pending.removeValue(forKey: sq) else { return }
        deliver(p.wall, Double(Self.mono() - p.mono) / 1e6)
    }
}
