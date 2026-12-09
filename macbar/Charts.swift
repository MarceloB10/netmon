// Formatting, colors and charts (Canvas): time series with gradient fill and the menu bar mini graph.
import SwiftUI

enum Palette {
    static let down = Color(red: 0x3C / 255, green: 0xD3 / 255, blue: 0xFE / 255)  // download: cyan
    static let up = Color(red: 0x0A / 255, green: 0x84 / 255, blue: 0xFF / 255)    // upload: blue
    static let icon = Color(red: 0x3B / 255, green: 0xD4 / 255, blue: 0xFF / 255)
    static let good = Color(red: 0x32 / 255, green: 0xD0 / 255, blue: 0x57 / 255)
    static let fair = Color(red: 0xE5 / 255, green: 0xC4 / 255, blue: 0x53 / 255)
    static let bad = Color(red: 0xEB / 255, green: 0x62 / 255, blue: 0x63 / 255)
    static let unknown = Color.white.opacity(0.25)
    static let card = Color.white.opacity(0.06)
    static let grid = Color.white.opacity(0.14)
    static let axis = Color.white.opacity(0.5)

    static func grade(_ l: String?) -> Color {
        switch l {
        case "A": return good
        case "B": return Color(red: 0x8E / 255, green: 0xC6 / 255, blue: 0x46 / 255)
        case "C": return fair
        case "D": return Color(red: 0xF0 / 255, green: 0x90 / 255, blue: 0x4F / 255)
        case "F": return bad
        default: return unknown
        }
    }
}

enum Fmt {
    private static func make(_ d: Int) -> NumberFormatter {
        let f = NumberFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.minimumFractionDigits = d
        f.maximumFractionDigits = d
        f.usesGroupingSeparator = false
        return f
    }
    private static let f0 = make(0), f1 = make(1)
    private static let hm: DateFormatter = { let f = DateFormatter(); f.dateFormat = "HH:mm"; return f }()
    private static let hms: DateFormatter = { let f = DateFormatter(); f.dateFormat = "HH:mm:ss"; return f }()

    static func num(_ v: Double, _ d: Int) -> String { (d == 0 ? f0 : f1).string(from: NSNumber(value: v)) ?? "–" }

    /// (value, unit) in bits per second.
    static func rate(_ bps: Double?) -> (String, String) {
        guard let b = bps, b.isFinite else { return ("–", "Mb/s") }
        let (v, u): (Double, String) = b >= 1e9 ? (b / 1e9, "Gb/s") : b >= 1e6 ? (b / 1e6, "Mb/s") : (b / 1e3, "Kb/s")
        return (num(v, v < 100 ? 1 : 0), u)
    }
    static func rateText(_ bps: Double?) -> String { let (v, u) = rate(bps); return "\(v) \(u)" }
    static func ms(_ v: Double?) -> String {
        guard let v, v.isFinite else { return "–" }
        return num(v, v < 10 ? 1 : 0) + " ms"
    }
    /// Signed change, e.g. "+352 ms" or "−8.4 ms".
    static func delta(_ v: Double?) -> String {
        guard let v, v.isFinite else { return "–" }
        return (v < 0 ? "−" : "+") + ms(abs(v))
    }
    static func pct(_ v: Double?) -> String { v.map { num($0, $0 < 10 && $0 > 0 ? 1 : 0) + "%" } ?? "–" }
    static func bytes(_ b: Double) -> String { b >= 1e9 ? num(b / 1e9, 1) + " GB" : num(b / 1e6, 0) + " MB" }
    static func time(_ t: Double, seconds: Bool = false) -> String {
        (seconds ? hms : hm).string(from: Date(timeIntervalSince1970: t))
    }
}

enum Health {
    case good, fair, bad, unknown
    var color: Color {
        switch self {
        case .good: return Palette.good
        case .fair: return Palette.fair
        case .bad: return Palette.bad
        case .unknown: return Palette.unknown
        }
    }
}

/// Latency thresholds: green up to `good`, red from `bad`.
struct Limits { let good: Double; let bad: Double }

extension Limits {
    static let lan = Limits(good: 15, bad: 60)
    static let isp = Limits(good: 10, bad: 40)
    static let internet = Limits(good: 60, bad: 150)
    static let service = Limits(good: 120, bad: 250)
}

func assess(_ pts: [Pt], since: Double, _ lim: Limits) -> Health {
    let w = pts.reversed().prefix { $0.t >= since }
    guard !w.isEmpty else { return .unknown }
    let ok = w.compactMap(\.v)
    let loss = 1 - Double(ok.count) / Double(w.count)
    if ok.isEmpty || loss > 0.2 { return .bad }
    let avg = ok.reduce(0, +) / Double(ok.count)
    if avg > lim.bad { return .bad }
    if avg > lim.good || loss > 0.03 { return .fair }
    return .good
}

func niceCeil(_ v: Double) -> Double {
    guard v > 0 else { return 1 }
    let e = pow(10, floor(log10(v)))
    for m in [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10] where m * e >= v { return m * e }
    return 10 * e
}

enum ChartUnit {
    case bps, ms
    func label(_ v: Double) -> String {
        switch self {
        case .bps: return Fmt.rateText(v).replacingOccurrences(of: ".0 ", with: " ")
        case .ms: return Fmt.num(v, 0) + " ms"
        }
    }
}

/// Pointer position per chart. No @State: Command Line Tools don't ship the SwiftUI macros plugin.
final class HoverStore: ObservableObject {
    static let shared = HoverStore()
    @Published var points: [String: CGPoint] = [:]
}

struct ChartLine: Identifiable {
    let id: String
    let name: String
    let points: [Pt]
    let color: Color
    var fill = false
    var interval: Double = 1  // seconds between samples, to break the line at gaps
}

/// Time series: dotted grid, labels inside the plot on the right, and a crosshair with details on hover.
struct TimeChart: View {
    let id: String
    let lines: [ChartLine]
    let span: Double
    let unit: ChartUnit
    var limits: Limits?
    var minTop: Double = 1
    @ObservedObject private var store = HoverStore.shared
    private var hover: CGPoint? { store.points[id] }

    private let gutter: CGFloat = 50, xAxis: CGFloat = 13

    var body: some View {
        GeometryReader { geo in
            let now = Date().timeIntervalSince1970
            let t0 = now - span
            let plot = CGRect(x: 0, y: 6, width: max(10, geo.size.width - gutter), height: max(10, geo.size.height - xAxis - 6))
            let visible = lines.map { l in (l, Array(l.points.reversed().prefix { $0.t >= t0 - l.interval * 2 }.reversed())) }
            let peak = visible.flatMap { $0.1.compactMap(\.v) }.max() ?? 0
            let top = niceCeil(max(peak * 1.08, minTop))
            ZStack(alignment: .topLeading) {
                Canvas { ctx, size in
                    draw(&ctx, size: size, plot: plot, t0: t0, top: top, visible: visible)
                }
                if let h = hover, h.x >= plot.minX, h.x <= plot.maxX {
                    tooltip(at: h, plot: plot, t0: t0, visible: visible, size: geo.size)
                }
            }
            .contentShape(Rectangle())
            .onContinuousHover { phase in
                switch phase {
                case .active(let p): store.points[id] = p
                case .ended: store.points[id] = nil
                }
            }
        }
    }

    private func x(_ t: Double, _ plot: CGRect, _ t0: Double) -> CGFloat {
        plot.minX + CGFloat((t - t0) / span) * plot.width
    }
    private func y(_ v: Double, _ plot: CGRect, _ top: Double) -> CGFloat {
        plot.maxY - CGFloat(min(v, top) / top) * plot.height
    }

    private func draw(_ ctx: inout GraphicsContext, size: CGSize, plot: CGRect, t0: Double, top: Double,
                      visible: [(ChartLine, [Pt])]) {
        // Grid and Y-axis labels
        for f in [0.5, 1.0] {
            let yy = y(top * f, plot, top)
            var g = Path()
            g.move(to: CGPoint(x: plot.minX, y: yy))
            g.addLine(to: CGPoint(x: plot.maxX, y: yy))
            ctx.stroke(g, with: .color(Palette.grid), style: StrokeStyle(lineWidth: 1, dash: [1.5, 3]))
            ctx.draw(Text(unit.label(top * f)).font(.system(size: 9).monospacedDigit()).foregroundColor(Palette.axis),
                     at: CGPoint(x: size.width - 2, y: yy), anchor: .trailing)
        }
        var base = Path()
        base.move(to: CGPoint(x: plot.minX, y: plot.maxY))
        base.addLine(to: CGPoint(x: plot.maxX, y: plot.maxY))
        ctx.stroke(base, with: .color(Palette.grid), lineWidth: 1)
        // X axis: ticks on round minutes
        let step: Double = span <= 240 ? 60 : span <= 1200 ? 300 : span <= 3600 ? 900 : 14400
        let off = Double(TimeZone.current.secondsFromGMT())  // ticks on round local hours
        var tick = ((t0 + off) / step).rounded(.up) * step - off
        while tick < t0 + span {
            let xx = x(tick, plot, t0)
            if xx > plot.minX + 16 && xx < plot.maxX - 16 {
                ctx.draw(Text(Fmt.time(tick)).font(.system(size: 9).monospacedDigit()).foregroundColor(Palette.axis),
                         at: CGPoint(x: xx, y: size.height), anchor: .bottom)
            }
            tick += step
        }
        // Series
        var layer = ctx
        layer.clip(to: Path(plot.insetBy(dx: 0, dy: -2)))
        for (l, pts) in visible {
            let segs = segments(pts, plot: plot, t0: t0, top: top, maxGap: l.interval * 3.5)
            for seg in segs where !seg.isEmpty {
                var line = Path()
                line.addLines(seg.count == 1 ? [seg[0], CGPoint(x: seg[0].x + 1, y: seg[0].y)] : seg)
                if l.fill {
                    var area = line
                    area.addLine(to: CGPoint(x: seg.last!.x, y: plot.maxY))
                    area.addLine(to: CGPoint(x: seg[0].x, y: plot.maxY))
                    area.closeSubpath()
                    layer.fill(area, with: .linearGradient(
                        Gradient(colors: [l.color.opacity(0.42), l.color.opacity(0.02)]),
                        startPoint: CGPoint(x: 0, y: plot.minY), endPoint: CGPoint(x: 0, y: plot.maxY)))
                }
                let shading: GraphicsContext.Shading
                if let lim = limits {
                    shading = .linearGradient(latencyGradient(lim, top), startPoint: CGPoint(x: 0, y: plot.maxY),
                                              endPoint: CGPoint(x: 0, y: plot.minY))
                } else {
                    shading = .color(l.color)
                }
                layer.stroke(line, with: shading, style: StrokeStyle(lineWidth: 1.5, lineCap: .round, lineJoin: .round))
            }
            // Losses: red tick at the bottom
            if limits != nil {
                for p in pts where p.v == nil {
                    let xx = x(p.t, plot, t0)
                    layer.fill(Path(CGRect(x: xx - 1, y: plot.maxY - 6, width: 2, height: 6)), with: .color(Palette.bad))
                }
            }
        }
    }

    private func latencyGradient(_ lim: Limits, _ top: Double) -> Gradient {
        let g = min(1, lim.good / top), b = min(1, lim.bad / top)
        if g >= 1 { return Gradient(colors: [Palette.good, Palette.good]) }
        return Gradient(stops: [
            .init(color: Palette.good, location: 0),
            .init(color: Palette.good, location: g),
            .init(color: Palette.fair, location: min(1, (g + b) / 2 + 0.0001)),
            .init(color: Palette.bad, location: min(1, max(b, (g + b) / 2 + 0.0002))),
        ])
    }

    private func segments(_ pts: [Pt], plot: CGRect, t0: Double, top: Double, maxGap: Double) -> [[CGPoint]] {
        var segs: [[CGPoint]] = [], cur: [CGPoint] = []
        var lastT: Double?
        for p in pts {
            guard let v = p.v else {
                if !cur.isEmpty { segs.append(cur); cur = [] }
                lastT = nil
                continue
            }
            if let lt = lastT, p.t - lt > maxGap, !cur.isEmpty { segs.append(cur); cur = [] }
            cur.append(CGPoint(x: x(p.t, plot, t0), y: y(v, plot, top)))
            lastT = p.t
        }
        if !cur.isEmpty { segs.append(cur) }
        return segs
    }

    @ViewBuilder
    private func tooltip(at h: CGPoint, plot: CGRect, t0: Double, visible: [(ChartLine, [Pt])], size: CGSize) -> some View {
        let t = t0 + Double((h.x - plot.minX) / plot.width) * span
        let rows: [(ChartLine, Pt)] = visible.compactMap { l, pts in
            pts.min { abs($0.t - t) < abs($1.t - t) }.flatMap { abs($0.t - t) <= max(l.interval * 1.5, 2) ? (l, $0) : nil }
        }
        if let first = rows.first {
            let xx = x(first.1.t, plot, t0)
            Path { p in p.move(to: CGPoint(x: xx, y: plot.minY)); p.addLine(to: CGPoint(x: xx, y: plot.maxY)) }
                .stroke(Color.white.opacity(0.35), lineWidth: 1)
            VStack(alignment: .leading, spacing: 2) {
                Text(Fmt.time(first.1.t, seconds: span <= 900)).font(.system(size: 10)).foregroundStyle(.secondary)
                ForEach(Array(rows.enumerated()), id: \.offset) { _, row in
                    let (l, p) = row
                    HStack(spacing: 5) {
                        RoundedRectangle(cornerRadius: 1).fill(limits == nil ? l.color : Palette.good).frame(width: 8, height: 2)
                        if rows.count > 1 { Text(l.name).font(.system(size: 11)).foregroundStyle(.secondary) }
                        Text(p.v.map { unit == .ms ? Fmt.ms($0) : Fmt.rateText($0) } ?? "no reply")
                            .font(.system(size: 11, weight: .semibold).monospacedDigit())
                    }
                }
            }
            .padding(.horizontal, 8).padding(.vertical, 5)
            .background(RoundedRectangle(cornerRadius: 7).fill(Color(white: 0.16).opacity(0.95)))
            .overlay(RoundedRectangle(cornerRadius: 7).stroke(Color.white.opacity(0.1)))
            .fixedSize()
            .alignmentGuide(.leading) { d in xx > size.width * 0.6 ? d.width - xx + 8 : -xx - 8 }
            .alignmentGuide(.top) { _ in 0 }
        }
    }
}

/// Menu bar mini graph: upload upward and download downward from a shared baseline.
struct MiniGraph: View {
    let down: [Pt]
    let up: [Pt]
    var slots = 36

    var body: some View {
        Canvas { ctx, size in
            let base = (size.height * 0.32).rounded()
            let step = size.width / CGFloat(slots - 1)
            func area(_ pts: [Pt], room: CGFloat, dir: CGFloat) -> Path {
                let maxv = max(pts.compactMap(\.v).max() ?? 0, 1e6)
                let start = slots - pts.count
                var p = Path()
                p.move(to: CGPoint(x: CGFloat(start) * step, y: base))
                for (i, pt) in pts.enumerated() {
                    p.addLine(to: CGPoint(x: CGFloat(start + i) * step, y: base + dir * CGFloat((pt.v ?? 0) / maxv) * room))
                }
                p.addLine(to: CGPoint(x: size.width, y: base))
                p.closeSubpath()
                return p
            }
            ctx.fill(area(down, room: size.height - base, dir: 1), with: .linearGradient(
                Gradient(colors: [Palette.up.opacity(0.9), Palette.down]),
                startPoint: CGPoint(x: 0, y: base), endPoint: CGPoint(x: 0, y: size.height)))
            ctx.fill(area(up, room: base, dir: -1), with: .color(Palette.up))
            ctx.fill(Path(CGRect(x: 0, y: base - 0.5, width: size.width, height: 1)), with: .color(Palette.up))
        }
    }
}

/// Segmented bar: a hop's recent history, one color per interval.
struct SegmentBar: View {
    let states: [Health]
    var body: some View {
        HStack(spacing: 1.5) {
            ForEach(states.indices, id: \.self) { i in
                RoundedRectangle(cornerRadius: 1).fill(states[i].color.opacity(states[i] == .unknown ? 1 : 0.85))
            }
        }
        .frame(height: 7)
    }
}

func history(_ pts: [Pt], buckets: Int = 20, span: Double = 300, _ lim: Limits) -> [Health] {
    let now = Date().timeIntervalSince1970
    let w = span / Double(buckets)
    return (0..<buckets).map { i in
        let a = now - span + Double(i) * w
        let slice = pts.filter { $0.t >= a && $0.t < a + w }
        return slice.isEmpty ? .unknown : assess(slice, since: a, lim)
    }
}
