// Home Network: menu bar app for netmon (Raspberry Pi). Build with build.sh.
import AppKit
import Combine
import SwiftUI

/// SwiftUI view inside the menu bar button that passes clicks through to the button.
final class PassThroughHostingView<Content: View>: NSHostingView<Content> {
    override func hitTest(_ point: NSPoint) -> NSView? { nil }
}

final class AppDelegate: NSObject, NSApplicationDelegate, NSPopoverDelegate {
    let model = Model(server: URL(string: UserDefaults.standard.string(forKey: "server") ?? "http://netmon.local")!)
    private var items: [NSStatusItem] = []
    private let popover = NSPopover()
    private var timers: [Timer] = []
    private var activity: NSObjectProtocol?
    private var compactSub: AnyCancellable?
    private var observer: AppObserver?

    func applicationDidFinishLaunching(_ notification: Notification) {
        // No App Nap: in the background macOS delays timers and the ping reads high.
        activity = ProcessInfo.processInfo.beginActivity(options: .userInitiatedAllowingIdleSystemSleep,
                                                         reason: "Live network monitoring")
        LogoStore.shared.server = model.server
        if let token = UserDefaults.standard.string(forKey: "observerToken") {
            observer = AppObserver(server: model.server, token: token)
            observer?.start()
        }
        compactSub = model.$compact.removeDuplicates().sink { [weak self] c in
            DispatchQueue.main.async { self?.buildItems(compact: c) }
        }

        popover.delegate = self
        popover.behavior = .transient
        popover.appearance = NSAppearance(named: .darkAqua)

        timers.append(Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.model.poll() }
        })
        timers.append(Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.model.sampleLocal() }
        })
        for t in timers { t.tolerance = 0.2 }
        model.poll()
        model.sampleLocal()
    }

    func popoverDidClose(_ notification: Notification) {
        popover.contentViewController = nil
    }

    private func buildItems(compact: Bool) {
        if popover.isShown { popover.performClose(nil) }
        for i in items { NSStatusBar.system.removeStatusItem(i) }
        items = []
        if compact {
            items.append(makeItem(CompactLabel(m: model), name: "Home Network"))
        } else {  // the last item created goes leftmost: traffic | path and grade
            items.append(makeItem(PathLabel(m: model), name: "Path to the internet"))
            items.append(makeItem(TrafficLabel(m: model), name: "Home traffic"))
        }
    }

    private func makeItem<V: View>(_ view: V, name: String) -> NSStatusItem {
        let width = ceil(NSHostingView(rootView: view.fixedSize()).fittingSize.width) + 4  // natural width, fixed
        let item = NSStatusBar.system.statusItem(withLength: width)
        guard let button = item.button else { return item }
        let host = PassThroughHostingView(rootView: view)
        host.sizingOptions = []  // fixed size, no Auto Layout: each refresh only redraws
        host.frame = button.bounds
        host.autoresizingMask = [.width, .height]
        button.addSubview(host)
        button.setAccessibilityLabel(name)
        button.target = self
        button.action = #selector(toggle(_:))
        return item
    }

    @objc private func toggle(_ sender: NSStatusBarButton) {
        if popover.isShown {
            popover.performClose(sender)
            return
        }
        LogoStore.shared.prefetch(model.services.map(\.id))
        model.popoverHeight = min(880, (sender.window?.screen?.visibleFrame.height ?? 900) - 24)
        // The popover is built on open and released on close, so a closed popover doesn't recompute charts.
        let hc = NSHostingController(rootView: PopoverView(
            m: model,
            openDashboard: { [weak self] in
                guard let self else { return }
                self.popover.performClose(nil)
                NSWorkspace.shared.open(self.model.server)
            },
            quit: { NSApp.terminate(nil) }))
        hc.sizingOptions = [.preferredContentSize]
        popover.contentViewController = hc
        NSApp.activate(ignoringOtherApps: true)
        popover.show(relativeTo: sender.bounds, of: sender, preferredEdge: .minY)
    }
}

/// `HomeNetwork --snapshot <dir>`: waits for data, saves PNGs of the menu bar and the popover, and exits. For design review.
@MainActor func snapshot(_ dir: String, _ model: Model) {
    func save<V: View>(_ v: V, _ name: String) {
        let r = ImageRenderer(content: v.environment(\.colorScheme, .dark))
        r.scale = 2
        guard let cg = r.cgImage else { return }
        let rep = NSBitmapImageRep(cgImage: cg)
        try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: dir + "/" + name))
    }
    save(HStack(spacing: 0) { TrafficLabel(m: model).fixedSize(); PathLabel(m: model).fixedSize() }
            .frame(height: 24).background(Color.black), "menubar.png")
    save(CompactLabel(m: model).fixedSize().frame(height: 24).background(Color.black), "menubar-compact.png")
    save(PopoverView(m: model, openDashboard: {}, quit: {}, scrollable: false).background(Color(white: 0.13)), "popover.png")
}

/// `HomeNetwork --observe`: prints the server detected for each app and exits (sends nothing).
if CommandLine.arguments.contains("--observe") {
    let obs = AppObserver.observe(AppObserver.flows())
    if let d = try? JSONSerialization.data(withJSONObject: obs, options: [.prettyPrinted, .sortedKeys]) {
        print(String(decoding: d, as: UTF8.self))
    }
    exit(0)
}

if let i = CommandLine.arguments.firstIndex(of: "--snapshot"), i + 1 < CommandLine.arguments.count {
    let dir = CommandLine.arguments[i + 1]
    let model = Model(server: URL(string: UserDefaults.standard.string(forKey: "server") ?? "http://netmon.local")!)
    LogoStore.shared.server = model.server
    var n = 0
    Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { t in
        MainActor.assumeIsolated {
            if n % 2 == 0 { model.poll() }
            if n == 10 { LogoStore.shared.prefetch(model.services.map(\.id)) }
            model.sampleLocal()
            n += 1
            if n == 25 { snapshot(dir, model); exit(0) }
        }
    }
    RunLoop.main.run()
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()
