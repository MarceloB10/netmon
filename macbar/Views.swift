// Views: menu bar items and popover (path, summary, speed test and monitors).
import SwiftUI

// MARK: - Hop state (shared by the menu bar and the popover)
struct Links {
    let mac, isp, inet: Health
    let macMs, ispMs, inetMs: Double?
    let macHist, ispHist, inetHist: [Health]

    init(_ m: Model) {
        let now = Date().timeIntervalSince1970
        let router = m.series("router"), hop = m.series("isp")
        let inetIds = m.internetIds
        let inetPts = inetIds.first.map { m.series($0) } ?? []
        mac = assess(m.macPing, since: now - 20, .lan)
        isp = m.connected ? assess(hop, since: now - 20, .isp) : .unknown
        if !m.connected {
            inet = .unknown
        } else if m.snap?.outage != nil {
            inet = .bad
        } else {  // one healthy internet target is enough
            let hs = inetIds.map { assess(m.series($0), since: now - 20, .internet) }
            inet = hs.contains(.good) ? .good : hs.contains(.fair) ? .fair : hs.first ?? .unknown
        }
        let r = recentAvg(router, 15), h = recentAvg(hop, 15), i = recentAvg(inetPts, 15)
        macMs = recentAvg(m.macPing, 10)
        ispMs = h.map { max(0, $0 - (r ?? 0)) }
        inetMs = i.map { max(0, $0 - (h ?? r ?? 0)) }
        macHist = history(m.macPing, .lan)
        ispHist = history(hop, .isp)
        inetHist = history(inetPts, .internet)
    }
}

// MARK: - Menu bar
struct TrafficLabel: View {
    let m: Model
    @ObservedObject private var bar: BarTick
    init(m: Model) { self.m = m; bar = m.bar }

    var body: some View {
        HStack(spacing: 5) {
            VStack(alignment: .trailing, spacing: -1.5) {
                line(m.connected ? m.snap?.tx_bps : nil, "arrow.up")
                line(m.connected ? m.snap?.rx_bps : nil, "arrow.down")
            }
            MiniGraph(down: Array(m.down.suffix(36)), up: Array(m.up.suffix(36)))
                .frame(width: 38, height: 17)
                .opacity(m.connected ? 1 : 0.35)
        }
        .padding(.horizontal, 5)
        .frame(maxHeight: .infinity)
    }

    private func line(_ bps: Double?, _ arrow: String) -> some View {
        let (v, u) = Fmt.rate(bps)
        return HStack(spacing: 2) {
            Text(v).font(.system(size: 11, weight: .semibold).monospacedDigit()).frame(width: 33, alignment: .trailing)
            Text(u).font(.system(size: 8, weight: .medium)).frame(width: 22, alignment: .leading)
            Image(systemName: arrow).font(.system(size: 8, weight: .bold))
        }
    }
}

struct PathLabel: View {
    let m: Model
    @ObservedObject private var bar: BarTick
    init(m: Model) { self.m = m; bar = m.bar }

    var body: some View {
        let l = Links(m)
        let letter = m.connected ? m.snap?.grade?.letter : nil
        HStack(spacing: 4) {
            icon("laptopcomputer"); dot(l.mac)
            icon("wifi.router"); dot(l.isp)
            icon("building.2"); dot(l.inet)
            icon("globe")
            Text(letter ?? "?")
                .font(.system(size: 13, weight: .heavy, design: .rounded))
                .foregroundStyle(Palette.grade(letter))
                .padding(.leading, 2)
        }
        .padding(.horizontal, 5)
        .frame(maxHeight: .infinity)
    }

    private func icon(_ name: String) -> some View {
        Image(systemName: name).font(.system(size: 12, weight: .regular))
    }
    private func dot(_ h: Health) -> some View {
        Circle().fill(h.color).frame(width: 6, height: 6)
    }
}

/// Single item: download and upload in Mb/s, the worst hop and the grade.
struct CompactLabel: View {
    let m: Model
    @ObservedObject private var bar: BarTick
    init(m: Model) { self.m = m; bar = m.bar }

    var body: some View {
        let l = Links(m)
        let all = [l.mac, l.isp, l.inet]
        let worst: Health = all.contains(.bad) ? .bad : all.contains(.fair) ? .fair : m.connected ? .good : .unknown
        let letter = m.connected ? m.snap?.grade?.letter : nil
        let mb = { (b: Double?) in b.map { Fmt.num($0 / 1e6, $0 < 1e7 ? 1 : 0) } ?? "–" }
        HStack(spacing: 4) {
            Text("↓\(mb(m.connected ? m.snap?.rx_bps : nil)) ↑\(mb(m.connected ? m.snap?.tx_bps : nil))")
                .font(.system(size: 11.5, weight: .semibold).monospacedDigit())
                .frame(width: 74, alignment: .trailing)
            Circle().fill(worst.color).frame(width: 6, height: 6)
            Text(letter ?? "?").font(.system(size: 12.5, weight: .heavy, design: .rounded))
                .foregroundStyle(Palette.grade(letter))
        }
        .padding(.horizontal, 5)
        .frame(maxHeight: .infinity)
    }
}

// MARK: - Popover
struct PopoverView: View {
    @ObservedObject var m: Model
    let openDashboard: () -> Void
    let quit: () -> Void
    var scrollable = true
    @AppStorage("expanded") private var expandedRaw = "wan,mac,macping,isp,internet,wifi"

    var body: some View {
        let links = Links(m)
        VStack(spacing: 0) {
            header
            Divider().opacity(0.4)
            if scrollable { ScrollView { content(links) } } else { content(links) }
            Divider().opacity(0.4)
            footer
        }
        .frame(width: 680, height: scrollable ? m.popoverHeight : nil)
    }

    private func content(_ links: Links) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            if !m.connected { offline }
            section("Path to the internet")
            PathCard(m: m, links: links)
            section("Summary")
            SummaryCard(m: m)
            section("Speed test")
            SpeedCard(m: m)
            section("Monitors")
            MonitorsGrid(monitors: monitors(links), span: m.span, expanded: expandedBinding)
        }
        .padding(16)
    }

    private var expandedBinding: Binding<Set<String>> {
        Binding(get: { Set(expandedRaw.split(separator: ",").map(String.init)) },
                set: { expandedRaw = $0.sorted().joined(separator: ",") })
    }

    private var header: some View {
        HStack(spacing: 10) {
            Text("Home Network").font(.system(size: 15, weight: .semibold))
            HStack(spacing: 5) {
                Circle().fill(m.connected ? Palette.good : Palette.bad).frame(width: 7, height: 7)
                Text(m.connected ? "Live" : "Offline").font(.system(size: 12)).foregroundStyle(.secondary)
            }
            Spacer()
            Picker("", selection: $m.span) {
                Text("3 min").tag(180.0)
                Text("15 min").tag(900.0)
                Text("1 h").tag(3600.0)
                Text("24 h").tag(86400.0)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .frame(width: 240)
        }
        .padding(.horizontal, 16).padding(.vertical, 10)
    }

    private var offline: some View {
        HStack(spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Palette.fair)
            Text("No reply from the Raspberry Pi (\(m.server.host ?? "")). This Mac's data is still live.")
                .font(.system(size: 12))
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 10).fill(Palette.bad.opacity(0.15)))
    }

    private func section(_ title: String) -> some View {
        Text(title).font(.system(size: 13, weight: .semibold)).foregroundStyle(.secondary).padding(.bottom, -6)
    }

    private var footer: some View {
        HStack(spacing: 12) {
            Button(action: openDashboard) { Label("Open dashboard", systemImage: "chart.xyaxis.line") }
                .buttonStyle(.borderless)
            Toggle("Compact menu bar", isOn: $m.compact)
                .toggleStyle(.switch).controlSize(.mini)
            Spacer()
            if let t = m.lastOK {
                Text("Updated \(Fmt.time(t.timeIntervalSince1970, seconds: true))")
                    .font(.system(size: 11).monospacedDigit()).foregroundStyle(.secondary)
            }
            Button(action: quit) { Image(systemName: "power") }
                .buttonStyle(.borderless)
                .help("Quit")
        }
        .font(.system(size: 12))
        .padding(.horizontal, 16).padding(.vertical, 9)
    }

    private func monitors(_ links: Links) -> [Monitor] {
        let now = Date().timeIntervalSince1970
        let wan = m.wanSeries()
        let (md, mi) = m.macSeries("macDown"), (mu, _) = m.macSeries("macUp")
        let (mp, pi) = m.macSeries("macPing"), (wr, wi) = m.macSeries("wifiRate")
        var out: [Monitor] = [
            Monitor(id: "wan", title: "Whole home", icon: "house", subtitle: "The whole network, from the router",
                    health: m.connected ? .good : .unknown, kind: .traffic(down: wan.down, up: wan.up, interval: wan.interval)),
            Monitor(id: "mac", title: "This Mac", icon: "laptopcomputer", subtitle: m.iface,
                    health: m.macDown.isEmpty ? .unknown : .good, kind: .traffic(down: md, up: mu, interval: mi)),
            Monitor(id: "macping", title: "Mac → Router", icon: "wifi", subtitle: "Ping from this Mac",
                    health: links.mac, kind: .latency(mp, .lan, interval: pi)),
        ]
        if let w = m.wifi {
            let h: Health = w.rssi >= -60 ? .good : w.rssi >= -70 ? .fair : .bad
            out.append(Monitor(id: "wifi", title: "This Mac's Wi-Fi", icon: "wifi", subtitle: "Link rate; \(w.quality) signal",
                               health: h, kind: .link(wr, interval: wi, rssi: w.rssi)))
        }
        if let p = m.ping("isp") {
            let (pts, iv) = m.piSeries("isp", interval: 1)
            out.append(Monitor(id: "isp", title: "Router → ISP", icon: "building.2", subtitle: p.host,
                               health: links.isp, kind: .latency(pts, .isp, interval: iv)))
        }
        for id in m.internetIds {
            let (pts, iv) = m.piSeries(id, interval: 1)
            out.append(Monitor(id: id == m.internetIds.first ? "internet" : id,
                               title: "Internet · " + (m.ping(id)?.name.components(separatedBy: " ").first ?? id),
                               icon: "globe", subtitle: m.ping(id)?.host,
                               health: m.snap?.outage != nil ? .bad : assess(m.series(id), since: now - 20, .internet),
                               kind: .latency(pts, .internet, interval: iv)))
        }
        for (id, p) in m.services {
            let (pts, iv) = m.piSeries(id, interval: 5)
            out.append(Monitor(id: id, title: p.name, icon: serviceIcon(id), subtitle: serviceSubtitle(p, now: now),
                               health: assess(m.series(id), since: now - 30, .service),
                               kind: .latency(pts, .service, interval: iv), logo: id))
        }
        return out
    }

    /// Measured server; if a Mac app uses it, when it was seen and the latency macOS measures on that connection.
    private func serviceSubtitle(_ p: Ping, now: Double) -> String {
        var s = p.host ?? ""
        if let o = p.observed {
            let ago = max(0, now - o.seen)
            s = o.ip + " · in use " + (ago < 60 ? "now" : ago < 3600 ? "\(Int(ago / 60)) min ago"
                                         : ago < 86400 ? "\(Int(ago / 3600)) h ago" : "\(Int(ago / 86400)) d ago")
            if let r = o.rttMac { s += " · app " + Fmt.ms(r) }
        }
        if let v = p.via { s += " · " + v }
        if let a = p.avg24 { s += " · 24 h: " + Fmt.ms(a) }
        return s
    }

    private func serviceIcon(_ id: String) -> String {
        switch id {
        case "google", "google_search": return "magnifyingglass"
        case "github", "gitlab": return "chevron.left.forwardslash.chevron.right"
        case "youtube": return "play.rectangle.fill"
        case "slack", "slack_app": return "number"
        case "claude": return "sparkles"
        case "amazon": return "cart.fill"
        case "meet", "meet_media": return "video.fill"
        case "jira": return "checklist"
        case "gmail": return "envelope.fill"
        case "whatsapp": return "message.fill"
        case "chatgpt": return "sparkles"
        case "linkedin": return "person.2.fill"
        case "instagram": return "camera.fill"
        case "facebook": return "person.3.fill"
        case "zoom", "zoom_meetings": return "video.fill"
        case "drive": return "folder.fill"
        case "calendar": return "calendar"
        case "aws": return "cloud.fill"
        default: return "globe"
        }
    }
}

// MARK: - Path to the internet
struct PathCard: View {
    @ObservedObject var m: Model
    let links: Links

    var body: some View {
        let s = m.connected ? m.snap : nil
        let inet = m.internetIds.compactMap { s?.ping[$0] }
        let lat = avg(inet.compactMap(\.avg5)), loss = avg(inet.compactMap(\.loss5))
        HStack(alignment: .top, spacing: 0) {
            node("laptopcomputer", "This Mac", m.wifi?.label ?? (m.iface == nil ? "No network" : "Ethernet"),
                 rates(lastValue(m.macDown), lastValue(m.macUp)))
            link(links.macMs, links.mac, links.macHist)
            node("wifi.router", "Router", s?.router_name ?? "–", rates(s?.rx_bps, s?.tx_bps))
            link(links.ispMs, links.isp, links.ispHist)
            node("building.2", "ISP", s?.ping["isp"]?.host ?? "–",
                 AnyView(VStack(alignment: .leading, spacing: 1) {
                     metric(s.map { Fmt.bytes($0.today.rx + $0.today.tx) } ?? "–", "today")
                     metric(s.map { Fmt.bytes($0.month.rx + $0.month.tx) } ?? "–", "this month")
                 }))
            link(links.inetMs, links.inet, links.inetHist)
            node("globe", "Internet", inet.map { $0.name.components(separatedBy: " ").first ?? "" }.joined(separator: " · "),
                 AnyView(VStack(alignment: .leading, spacing: 1) {
                     metric(Fmt.ms(lat), "latency")
                     metric(Fmt.pct(loss), "loss")
                 }))
        }
        .padding(14)
        .background(RoundedRectangle(cornerRadius: 14).fill(Palette.card))
    }

    private func avg(_ xs: [Double]) -> Double? { xs.isEmpty ? nil : xs.reduce(0, +) / Double(xs.count) }

    private func node(_ icon: String, _ title: String, _ sub: String, _ values: AnyView) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Image(systemName: icon).font(.system(size: 24, weight: .light)).foregroundStyle(Palette.icon)
                .frame(height: 30)
            Text(title).font(.system(size: 12, weight: .semibold))
            Text(sub).font(.system(size: 10.5)).foregroundStyle(.secondary).lineLimit(1).truncationMode(.tail)
            values.padding(.top, 3)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func rates(_ d: Double?, _ u: Double?) -> AnyView {
        AnyView(VStack(alignment: .leading, spacing: 1) {
            rate(d, "arrow.down", Palette.down)
            rate(u, "arrow.up", Palette.up)
        })
    }
    private func rate(_ bps: Double?, _ arrow: String, _ color: Color) -> some View {
        let (v, u) = Fmt.rate(bps)
        return HStack(alignment: .firstTextBaseline, spacing: 2) {
            Text(v).font(.system(size: 15, weight: .semibold).monospacedDigit())
            Text(u).font(.system(size: 9)).foregroundStyle(.secondary)
            Image(systemName: arrow).font(.system(size: 9, weight: .bold)).foregroundStyle(color)
        }
        .lineLimit(1).fixedSize()
    }
    private func metric(_ v: String, _ label: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 4) {
            Text(v).font(.system(size: 13, weight: .semibold).monospacedDigit())
            Text(label).font(.system(size: 9)).foregroundStyle(.secondary)
        }
        .lineLimit(1).fixedSize()
    }

    private func link(_ ms: Double?, _ h: Health, _ hist: [Health]) -> some View {
        VStack(spacing: 5) {
            SegmentBar(states: hist)
            Text(ms.map { $0 < 2 ? "<2 ms" : Fmt.ms($0) } ?? "–")
                .font(.system(size: 15, weight: .semibold).monospacedDigit())
                .foregroundStyle(h == .unknown ? Color.secondary : h.color)
            Capsule().fill(h.color).frame(height: 2)
        }
        .frame(width: 74)
        .padding(.top, 9)
        .padding(.horizontal, 6)
        .help("Last 5 min, one segment every 15 s")
    }
}

// MARK: - Summary
struct SummaryCard: View {
    @ObservedObject var m: Model

    var body: some View {
        let s = m.connected ? m.snap : nil
        let letter = s?.grade?.letter
        let color = Palette.grade(letter)
        let frac: CGFloat = ["A": 1, "B": 0.8, "C": 0.6, "D": 0.4, "F": 0.2][letter ?? ""] ?? 0
        let local = m.localDiagnosis()
        let wifiProblem = local.contains { $0.level == "warning" }
        // With a Wi-Fi problem on this Mac, the Pi's "All good" does not apply to this Mac.
        let remote = (s?.diagnosis ?? []).filter { !(wifiProblem && $0.level == "good") }
        let diag = local.filter { $0.level == "warning" } + remote + local.filter { $0.level != "warning" }
        HStack(alignment: .top, spacing: 16) {
            ZStack {
                Circle().stroke(color.opacity(0.22), lineWidth: 5)
                Circle().trim(from: 0, to: frac).stroke(color, style: StrokeStyle(lineWidth: 5, lineCap: .round))
                    .rotationEffect(.degrees(-90))
                Text(letter ?? "?").font(.system(size: 28, weight: .heavy, design: .rounded)).foregroundStyle(color)
            }
            .frame(width: 62, height: 62)
            .help("Connection grade: the worst of packet loss, latency, jitter, latency under load and outages")
            VStack(alignment: .leading, spacing: 7) {
                ForEach(diag, id: \.self) { d in
                    HStack(alignment: .firstTextBaseline, spacing: 7) {
                        Image(systemName: icon(d.level)).foregroundStyle(levelColor(d.level)).font(.system(size: 12))
                        Text(d.text).font(.system(size: d == diag.first ? 13.5 : 12.5, weight: d == diag.first ? .semibold : .regular))
                            .foregroundStyle(d.level == "info" ? .secondary : .primary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                if let r = s?.grade?.reasons, !r.isEmpty {
                    Text("Why \(letter ?? ""): " + r.joined(separator: " · "))
                        .font(.system(size: 11)).foregroundStyle(.secondary)
                }
                trend(s?.grade?.days ?? [])
                chips(s)
            }
            Spacer(minLength: 0)
        }
        .padding(14)
        .background(RoundedRectangle(cornerRadius: 14).fill(Palette.card))
    }

    private static let dayIn: DateFormatter = { let f = DateFormatter(); f.dateFormat = "yyyy-MM-dd"; return f }()
    private static let dayOut: DateFormatter = {
        let f = DateFormatter(); f.locale = Locale(identifier: "en_GB"); f.dateFormat = "EEE d"; return f
    }()

    @ViewBuilder
    private func trend(_ days: [Day]) -> some View {
        if !days.isEmpty {
            HStack(spacing: 5) {
                Text("By day").font(.system(size: 11)).foregroundStyle(.secondary)
                ForEach(days, id: \.self) { d in
                    HStack(spacing: 3) {
                        Text(Self.dayIn.date(from: d.date).map { Self.dayOut.string(from: $0) } ?? d.date)
                            .font(.system(size: 10.5)).foregroundStyle(.secondary)
                        Text(d.letter).font(.system(size: 11.5, weight: .heavy, design: .rounded)).foregroundStyle(Palette.grade(d.letter))
                    }
                    .padding(.horizontal, 6).padding(.vertical, 2)
                    .background(Capsule().fill(Color.white.opacity(0.07)))
                    .help(d.reasons.isEmpty ? "No issues" : d.reasons.joined(separator: " · "))
                }
            }
        }
    }

    private func chips(_ s: Snapshot?) -> some View {
        let inet = m.internetIds.compactMap { s?.ping[$0] }
        let jit = inet.compactMap(\.jitter5)
        var items: [String] = []
        if !jit.isEmpty { items.append("Jitter " + Fmt.ms(jit.reduce(0, +) / Double(jit.count))) }
        if let d = s?.dns_ms { items.append("DNS " + Fmt.ms(d)) }
        if let n = s?.devices_online { items.append("\(n) devices") }
        if let w = m.wifi { items.append("Wi-Fi \(w.quality) (\(w.rssi) dBm)") }
        return HStack(spacing: 6) {
            ForEach(items, id: \.self) { t in
                Text(t).font(.system(size: 11).monospacedDigit())
                    .padding(.horizontal, 7).padding(.vertical, 3)
                    .background(Capsule().fill(Color.white.opacity(0.07)))
            }
        }
        .padding(.top, 2)
    }

    private func icon(_ level: String) -> String {
        switch level {
        case "critical": return "xmark.octagon.fill"
        case "warning": return "exclamationmark.triangle.fill"
        case "good": return "checkmark.circle.fill"
        default: return "info.circle"
        }
    }
    private func levelColor(_ level: String) -> Color {
        switch level {
        case "critical": return Palette.bad
        case "warning": return Palette.fair
        case "good": return Palette.good
        default: return .secondary
        }
    }
}

// MARK: - Speed test
struct SpeedCard: View {
    @ObservedObject var m: Model

    var body: some View {
        let last = m.speedHistory.first ?? m.snap?.speedtest
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 18) {
                if let t = last {
                    big(t.dl_bps, "arrow.down", Palette.down, "download")
                    big(t.ul_bps, "arrow.up", Palette.up, "upload")
                    VStack(alignment: .leading, spacing: 2) {
                        Text(t.extra.map { "+" + Fmt.ms($0) } ?? "–")
                            .font(.system(size: 19, weight: .semibold).monospacedDigit())
                            .foregroundStyle(extraHealth(t.extra).color)
                        Text("extra latency under load").font(.system(size: 10)).foregroundStyle(.secondary)
                    }
                    .help(t.rpm.map { "Responsiveness under load: \(Int($0)) RPM (macOS networkQuality)" } ?? "")
                } else {
                    Text("No tests yet.").font(.system(size: 13)).foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    m.runSpeedTest()
                } label: {
                    if m.speedRunning {
                        HStack(spacing: 6) { ProgressView().controlSize(.small); Text("Testing…") }
                    } else {
                        Label("Run test", systemImage: "speedometer")
                    }
                }
                .disabled(m.speedRunning)
            }
            if let t = last {
                Text(caption(t)).font(.system(size: 11)).foregroundStyle(.secondary)
            }
            if let e = m.speedError {
                Text(e).font(.system(size: 11)).foregroundStyle(Palette.fair)
            }
            if m.speedHistory.count > 1 {
                VStack(alignment: .leading, spacing: 3) {
                    ForEach(Array(m.speedHistory.dropFirst().prefix(5)), id: \.self) { t in
                        HStack(spacing: 10) {
                            Text(when(t.ts)).frame(width: 92, alignment: .leading)
                            Text("↓ " + Fmt.rateText(t.dl_bps)).frame(width: 86, alignment: .leading)
                            Text("↑ " + Fmt.rateText(t.ul_bps)).frame(width: 86, alignment: .leading)
                            Text(t.extra.map { "+" + Fmt.ms($0) + " under load" } ?? "")
                        }
                        .font(.system(size: 11).monospacedDigit())
                        .foregroundStyle(.secondary)
                    }
                }
            }
            Text(autoNote).font(.system(size: 10.5)).foregroundStyle(.tertiary)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: 14).fill(Palette.card))
    }

    private var autoNote: String {
        let h = m.speedtestHours
        let auto = h > 0 ? "Runs automatically every \(Fmt.num(h, 0)) h when the network is quiet. " : "Automatic test is off. "
        return auto + "Runs from this Mac with macOS networkQuality; each test uses about 0.8 GB."
    }

    private func extraHealth(_ x: Double?) -> Health {
        guard let x else { return .unknown }
        return x > 75 ? .bad : x > 30 ? .fair : .good
    }

    private func big(_ bps: Double, _ arrow: String, _ color: Color, _ label: String) -> some View {
        let (v, u) = Fmt.rate(bps)
        return VStack(alignment: .leading, spacing: 2) {
            HStack(alignment: .firstTextBaseline, spacing: 3) {
                Text(v).font(.system(size: 22, weight: .semibold).monospacedDigit())
                Text(u).font(.system(size: 10)).foregroundStyle(.secondary)
                Image(systemName: arrow).font(.system(size: 10, weight: .bold)).foregroundStyle(color)
            }
            Text(label).font(.system(size: 10)).foregroundStyle(.secondary)
        }
    }

    private func when(_ ts: Double) -> String {
        let d = Date(timeIntervalSince1970: ts)
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_GB")
        f.dateFormat = Calendar.current.isDateInToday(d) ? "'today' HH:mm" : "EEE d HH:mm"
        return f.string(from: d)
    }

    private func caption(_ t: SpeedTest) -> String {
        var parts = [when(t.ts)]
        if let s = t.source { parts.append(s) }
        if let r = t.rpm { parts.append("\(Int(r)) RPM") }
        if let b = t.base_rtt { parts.append("server " + Fmt.ms(b) + " away") }
        return parts.joined(separator: " · ")
    }
}

// MARK: - Monitors
/// Optional site logos, served by the Pi at /logos/<id>.png. Each id is requested once, hit or miss (a 404 is not
/// retried); without a logo the monitor shows its SF Symbol.
final class LogoStore: ObservableObject {
    static let shared = LogoStore()
    @Published private(set) var images: [String: NSImage] = [:]
    private var requested: Set<String> = []
    var server: URL?

    func image(_ id: String) -> NSImage? {
        if let img = images[id] { return img }
        if let server, !requested.contains(id) {
            requested.insert(id)
            URLSession.shared.dataTask(with: server.appendingPathComponent("logos/\(id).png")) { [weak self] data, resp, _ in
                guard let data, (resp as? HTTPURLResponse)?.statusCode == 200, let img = NSImage(data: data) else { return }
                DispatchQueue.main.async { self?.images[id] = img }
            }.resume()
        }
        return nil
    }

    func prefetch(_ ids: [String]) { for id in ids { _ = image(id) } }
}

struct Monitor: Identifiable {
    enum Kind {
        case traffic(down: [Pt], up: [Pt], interval: Double)
        case latency([Pt], Limits, interval: Double)
        case link([Pt], interval: Double, rssi: Int)
    }
    let id: String
    let title: String
    let icon: String
    let subtitle: String?
    let health: Health
    let kind: Kind
    var logo: String? = nil  // site logo id
}

struct MonitorsGrid: View {
    @ObservedObject private var logos = LogoStore.shared
    let monitors: [Monitor]
    let span: Double
    @Binding var expanded: Set<String>

    var body: some View {
        let cols = [GridItem(.flexible(), spacing: 10, alignment: .top), GridItem(.flexible(), spacing: 10, alignment: .top)]
        VStack(spacing: 10) {
            LazyVGrid(columns: cols, spacing: 10) {
                ForEach(monitors.filter { expanded.contains($0.id) }) { card($0, open: true) }
            }
            LazyVGrid(columns: cols, spacing: 8) {
                ForEach(monitors.filter { !expanded.contains($0.id) }) { card($0, open: false) }
            }
        }
    }

    private func card(_ mon: Monitor, open: Bool) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Button {
                if open { expanded.remove(mon.id) } else { expanded.insert(mon.id) }
            } label: {
                HStack(spacing: 7) {
                    Image(systemName: "chevron.right").font(.system(size: 9, weight: .bold)).foregroundStyle(.secondary)
                        .rotationEffect(.degrees(open ? 90 : 0))
                    Circle().fill(mon.health.color).frame(width: 7, height: 7)
                    if let id = mon.logo, let img = logos.image(id) {
                        Image(nsImage: img).resizable().interpolation(.high).frame(width: 16, height: 16)
                            .clipShape(RoundedRectangle(cornerRadius: 3.5))
                    } else {
                        Image(systemName: mon.icon).font(.system(size: 12)).foregroundStyle(Palette.icon).frame(width: 16)
                    }
                    Text(mon.title).font(.system(size: 12.5, weight: .medium)).lineLimit(1)
                    Spacer(minLength: 4)
                    value(mon).lineLimit(1).fixedSize()
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help(mon.subtitle ?? "")
            if open { chart(mon).frame(height: 88) }
        }
        .padding(.horizontal, 10).padding(.vertical, 8)
        .background(RoundedRectangle(cornerRadius: 11).fill(Palette.card))
    }

    @ViewBuilder
    private func value(_ mon: Monitor) -> some View {
        switch mon.kind {
        case let .traffic(down, up, _):
            HStack(spacing: 8) {
                small(Fmt.rateText(lastValue(down)), "arrow.down", Palette.down)
                small(Fmt.rateText(lastValue(up)), "arrow.up", Palette.up)
            }
        case let .latency(pts, _, interval):
            let v = recentAvg(pts, max(10, interval * 3))
            Text(v == nil && !pts.isEmpty && interval < 60 ? "no reply" : Fmt.ms(v ?? lastValue(pts)))
                .font(.system(size: 12, weight: .semibold).monospacedDigit())
                .foregroundStyle(mon.health == .unknown ? Color.secondary : mon.health.color)
        case let .link(pts, _, rssi):
            Text("\(rssi) dBm · " + Fmt.rateText(lastValue(pts)))
                .font(.system(size: 12, weight: .semibold).monospacedDigit())
                .foregroundStyle(mon.health.color)
        }
    }

    private func small(_ t: String, _ arrow: String, _ c: Color) -> some View {
        HStack(spacing: 2) {
            Text(t).font(.system(size: 11.5, weight: .semibold).monospacedDigit())
            Image(systemName: arrow).font(.system(size: 8, weight: .bold)).foregroundStyle(c)
        }
    }

    @ViewBuilder
    private func chart(_ mon: Monitor) -> some View {
        switch mon.kind {
        case let .traffic(down, up, interval):
            TimeChart(id: mon.id, lines: [
                ChartLine(id: "d", name: "Download", points: down, color: Palette.down, fill: true, interval: interval),
                ChartLine(id: "u", name: "Upload", points: up, color: Palette.up, fill: true, interval: interval),
            ], span: span, unit: .bps, minTop: 1e6)
        case let .latency(pts, lim, interval):
            TimeChart(id: mon.id, lines: [ChartLine(id: "l", name: "Latency", points: pts, color: Palette.good, interval: interval)],
                      span: span, unit: .ms, limits: lim, minTop: max(5, lim.good / 3))
        case let .link(pts, interval, _):
            TimeChart(id: mon.id, lines: [ChartLine(id: "w", name: "Link", points: pts, color: Palette.icon, fill: true, interval: interval)],
                      span: span, unit: .bps, minTop: 1e8)
        }
    }
}
