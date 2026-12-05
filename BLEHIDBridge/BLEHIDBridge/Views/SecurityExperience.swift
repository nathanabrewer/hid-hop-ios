//
// SecurityExperience.swift
// HID-HOP — the always-available product experience: Home (multi-tool),
// How it works, Activity log, Proof/tests, and Options (approval, Face ID,
// notifications, app PIN). Reuses the existing remote-control and key views.
//

import SwiftUI
import CryptoKit
import LocalAuthentication
import UserNotifications
import Security

// MARK: - Shared card chrome

struct HopCard<Content: View>: View {
    var content: Content
    init(@ViewBuilder content: () -> Content) { self.content = content() }
    var body: some View {
        content
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 18, style: .continuous)
                    .fill(Color(.secondarySystemBackground))
            )
    }
}

struct StatusChip: View {
    var text: String
    var systemImage: String
    var on: Bool
    var body: some View {
        HStack(spacing: 6) {
            Image(systemName: systemImage)
            Text(text)
        }
        .font(.system(.caption, design: .rounded).weight(.semibold))
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(
            Capsule().fill((on ? Color.hopCyan : Color.secondary).opacity(0.18))
        )
        .foregroundStyle(on ? Color.hopCyan : Color.secondary)
    }
}

// MARK: - Root

#if targetEnvironment(simulator)
/// Simulator builds only: `-shot <screen>` opens one screen at launch, for
/// screenshots on a simulator that cannot be tapped from a script. Screens:
/// remote, activity, securityKey, settings, accessPin, accessPinRemove,
/// accessPinChange, securityKeyPin, dongleAndRemote.
enum SimulatorShot {
    static let screen: String? = {
        let arguments = ProcessInfo.processInfo.arguments
        guard let i = arguments.firstIndex(of: "-shot"), i + 1 < arguments.count else { return nil }
        return arguments[i + 1]
    }()
    static let settingsScreens: Set<String> = ["accessPin", "accessPinRemove", "securityKeyPin", "dongleAndRemote"]
}
#endif

struct HIDHopRootView: View {
    @EnvironmentObject var bleManager: BLEManager
    @EnvironmentObject var vault: VaultSession
    @StateObject private var approval = ApprovalSettings()
    // The vault is the first screen for everyone, with or without a vault or
    // a dongle: it is the one part of the app that works with no hardware,
    // and finding a password is what the app is opened for most. The restore
    // screen (-vaultShowRestore) hangs off the vault welcome, so it relies on
    // this too.
    @State private var tab = 4
    @State private var didPickDefault = false
    /// Dongles already checked for the factory Bluetooth access PIN since the
    /// app was opened. The reminder is a prompt, not a gate: it comes back on
    /// the next launch, never on every reconnect.
    @State private var factoryPinChecked: Set<UUID> = []
    @State private var factoryPinReminder = false
    @State private var changingAccessPin = false

    var body: some View {
        // Each tab's label is the title of the screen it opens.
        TabView(selection: $tab) {
            VaultTab()
                .tabItem { Label("Vault", systemImage: "lock.rectangle.stack.fill") }
                .tag(4)

            RemoteControlView()
                .tabItem { Label("Remote", systemImage: "hand.point.up.left.fill") }
                .tag(0)

            ActivityLogView()
                .tabItem { Label("Activity", systemImage: "list.bullet.rectangle.portrait.fill") }
                .tag(1)

            // The only route to the security-key screen.
            NavigationStack { SecurityKeysView(keys: bleManager.securityKeys) }
                .tabItem { Label("Security key", systemImage: "key.fill") }
                .tag(2)

            OptionsView()
                .environmentObject(approval)
                .tabItem { Label("Settings", systemImage: "slider.horizontal.3") }
                .tag(3)
        }
        .tint(.hopPurple)
        .onAppear {
            if !didPickDefault {
                didPickDefault = true
                #if targetEnvironment(simulator)
                if BLEManager.secureElementDemo { tab = 2 }
                switch SimulatorShot.screen {
                case "remote": tab = 0
                case "activity": tab = 1
                case "securityKey": tab = 2
                case "settings": tab = 3
                case "accessPinChange": changingAccessPin = true
                case let screen? where SimulatorShot.settingsScreens.contains(screen): tab = 3
                default: break
                }
                #endif
            }
            // A dongle can unlock before this view exists (a background
            // relaunch, then the app is opened).
            checkFactoryPin()
        }
        // A file to import, or a tap on a fill notification, belongs to the vault.
        .onChange(of: vault.pendingImportURL) { _, url in if url != nil { tab = 4 } }
        .onChange(of: vault.pendingSetupLink) { _, link in if link != nil { tab = 4 } }
        .onChange(of: vault.browser?.context.element) { _, element in
            if element != nil, vault.browser?.context.matches.isEmpty == false, vault.state != .noVault { tab = 4 }
        }
        .sheet(isPresented: $bleManager.showPinPrompt) {
            PinEntryView().environmentObject(bleManager)
        }
        .onChange(of: bleManager.isAuthenticated) { _, _ in checkFactoryPin() }
        .onChange(of: bleManager.activeDongleID) { _, _ in checkFactoryPin() }
        .alert("Factory Bluetooth access PIN", isPresented: $factoryPinReminder) {
            Button("Change it") { changingAccessPin = true }
            Button("Not now", role: .cancel) {}
        } message: {
            Text("\(bleManager.connectedDeviceName ?? "This dongle") still has the Bluetooth access PIN every new dongle comes with. Anyone who knows it and can connect to the dongle could use it. Choose one of your own.")
        }
        .sheet(isPresented: $changingAccessPin) {
            AccessPinSheet().environmentObject(bleManager)
        }
    }

    /// Once per dongle per launch, remind the person when the PIN that
    /// unlocked it is the factory one. The dongle does not require a change
    /// (that would need firmware), so this only asks.
    private func checkFactoryPin() {
        guard bleManager.isConnected, bleManager.isAuthenticated,
              let id = bleManager.activeDongleID, !factoryPinChecked.contains(id) else { return }
        factoryPinChecked.insert(id)
        guard bleManager.activeDongleHasFactoryPin() else { return }
        #if targetEnvironment(simulator)
        // A screen opened for a screenshot stays uncovered.
        if SimulatorShot.screen != nil { return }
        #endif
        // The PIN sheet may still be closing; an alert asked for during that
        // animation is dropped by SwiftUI.
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) {
            if bleManager.isAuthenticated { factoryPinReminder = true }
        }
    }
}

// MARK: - Remote control (the existing HID bridge, kept first-class)

struct RemoteControlView: View {
    @EnvironmentObject var bleManager: BLEManager
    @State private var mode = 0

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                ConnectionStatusBar()
                if bleManager.isConnected && bleManager.isAuthenticated {
                    Picker("", selection: $mode) {
                        Text("Pad").tag(0)
                        Text("Keyboard").tag(1)
                        Text("Shortcuts").tag(2)
                    }
                    .pickerStyle(.segmented)
                    .padding(.horizontal).padding(.top, 8)

                    switch mode {
                    case 0: TouchpadView()
                    case 1: KeyboardView()
                    default: QuickActionsView()
                    }
                } else if bleManager.isConnected {
                    AuthenticatingView()
                } else {
                    DeviceScanView()
                }
            }
            .navigationTitle("Remote")
            .navigationBarTitleDisplayMode(.inline)
        }
    }
}

// MARK: - How it works (HOP Guard voice)

struct HowItWorksView: View {
    private struct Item: Identifiable {
        let id = UUID(); let icon: String; let tint: Color; let title: String; let body: String
    }
    private let items: [Item] = [
        .init(icon: "signature", tint: .hopPurple, title: "My secret stamp",
              body: "When you sign up to a site, I make a brand-new secret stamp just for it. The stamp never leaves me — the site only gets a picture of it. A thief who steals that picture can't fake my mark, because you can't make a stamp from a photo of one."),
        .init(icon: "checkmark.shield.fill", tint: .hopPink, title: "Fake sites can't fool me",
              body: "Your browser always tells me the real name of the site asking. A look-alike like \u{201C}wellsfarg0.com\u{201D} gets a different name, so I have no stamp for it and I just say no. You don't have to spot the fake — I check the name, every time."),
        .init(icon: "hand.tap.fill", tint: .hopGold, title: "Why you touch me",
              body: "Before I stamp anything important, I wait for you to press my button. That proves a real person is here. A virus can't press a physical button, so it can't sign in as you while you're away."),
        .init(icon: "character.bubble.fill", tint: .hopCyan, title: "How I talk: CTAP",
              body: "Your computer and I speak a language called CTAP over USB. \u{201C}Make a stamp\u{201D} is signing up. \u{201C}Stamp this\u{201D} is signing in. Tiny notes back and forth, and nothing secret ever travels the internet."),
        .init(icon: "lock.rotation", tint: .hopPurple, title: "A PIN only you know",
              body: "CTAP 2.1 lets me ask for a PIN I check myself — it never leaves me. Guessing doesn't work: a few wrong tries and I lock up. Now using me means me plus a number in your head."),
        .init(icon: "person.badge.key.fill", tint: .hopPink, title: "Passkeys I remember",
              body: "I can store your accounts so you sign in with no username at all — just plug in, touch, and your PIN. These are what sites call passkeys."),
        .init(icon: "externaldrive.fill.badge.checkmark", tint: .hopCyan, title: "I can unlock disks too",
              body: "Ask me the same question and I give the same secret answer every time, but only I can make it. Computers use that to unlock encrypted drives — the same trick, a different job."),
        .init(icon: "keyboard.fill", tint: .hopGold, title: "I'm also your keyboard",
              body: "Don't forget my day job: I'm a wireless keyboard, mouse, touchpad and controller for any USB computer. The security key is extra on top of all that."),
    ]

    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                HopCard {
                    HStack(spacing: 12) {
                        Image("hopguy").resizable().scaledToFit().frame(width: 54, height: 54)
                        VStack(alignment: .leading) {
                            Text("Hi, I'm HOP Guard").font(.system(.headline, design: .rounded))
                            Text("Here's what I actually do, in plain words.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
                ForEach(items) { item in
                    HopCard {
                        VStack(alignment: .leading, spacing: 8) {
                            Label(item.title, systemImage: item.icon)
                                .font(.system(.headline, design: .rounded))
                                .foregroundStyle(item.tint)
                            Text(item.body).font(.callout).foregroundStyle(.secondary)
                        }
                    }
                }
                HopCard {
                    VStack(alignment: .leading, spacing: 8) {
                        Label("Being honest with you", systemImage: "hand.raised.fill")
                            .font(.system(.headline, design: .rounded)).foregroundStyle(.orange)
                        Text("I keep my keys in regular memory, not in a secure element. Register a backup key next to me, and keep a spare — good advice for any security key. The HID-HOP Pro has a secure element chip, but it doesn't hold your sign-in keys yet.")
                            .font(.callout).foregroundStyle(.secondary)
                    }
                }
            }
            .padding()
        }
        .navigationTitle("How it works")
        .navigationBarTitleDisplayMode(.inline)
    }
}

// MARK: - Activity log (sample preview)

enum SignInResult: String {
    case approved = "Approved"
    case denied = "Denied"
    case timeout = "Timed out"
    case deleted = "Deleted by you"
    var color: Color {
        switch self {
        case .approved: return .hopCyan
        case .denied: return .hopPink
        case .timeout: return .orange
        case .deleted: return .secondary
        }
    }
    var icon: String {
        switch self {
        case .approved: return "checkmark.circle.fill"
        case .denied: return "xmark.circle.fill"
        case .timeout: return "clock.badge.exclamationmark.fill"
        case .deleted: return "minus.circle.fill"
        }
    }
}

struct AuditEntry: Identifiable {
    let id = UUID()
    var site: String
    var identity: String
    var result: SignInResult
    var date: Date
    var isRegister: Bool
}

// Resolve a known rpIdHash (SHA-256 of the domain) to a readable site name.
enum RPResolver {
    static let known: [Data: String] = {
        var domains = ["webauthn.io", "token2.com", "github.com", "google.com",
                       "cloudflare.com", "microsoft.com", "apple.com", "fido2.ch",
                       "demo.yubico.com", "login.gov", "gitlab.com", "facebook.com",
                       "amazon.com", "x.com", "nintendo.com"]
        #if targetEnvironment(simulator)
        // The domains reserved for examples, so screenshots made with
        // invented data show names instead of hashes.
        domains += ["example.com", "example.org", "example.net"]
        #endif
        var m = [Data: String]()
        for d in domains { m[Data(SHA256.hash(data: Data(d.utf8)))] = d }
        return m
    }()
    static func name(_ hash: Data) -> String {
        // Settings > Show site names (on unless turned off).
        let resolve = UserDefaults.standard.object(forKey: "resolveNames") as? Bool ?? true
        if resolve, let d = known[hash] { return d }
        let hex = hash.prefix(4).map { String(format: "%02x", $0) }.joined()
        return "site (\(hex)\u{2026})"
    }
    /// A record with no site (a PIN change, a reset) holds zeros there.
    static func isSite(_ hash: Data) -> Bool { hash.contains { $0 != 0 } }
}

/// Plain words for what the key's log says. Everything here says only what
/// the bytes say; the firmware's layouts are in docs/AUDIT-LOG-TOUCHLESS.md
/// in the firmware repository.
enum RecordWording {
    static func title(_ op: UInt8) -> String {
        switch op {
        case 1: return "Registered"
        case 2: return "Signed in"
        case 3: return "Signing session"
        case 5: return "Token approved on your phone"
        case 6: return "Passkey deleted"
        case 7: return "Passkey names changed"
        case 8: return "Security key PIN set"
        case 9: return "Security key PIN changed"
        case 10: return "Key reset"
        default: return "Log entry (kind \(op))"
        }
    }

    static func notification(_ r: StoredRecord) -> String {
        let outcome = r.result == 0 ? "" : " (not approved)"
        let site = RPResolver.isSite(r.rpIdHash) ? RPResolver.name(r.rpIdHash) : nil
        switch r.op {
        case 1: return "Registered with \(site ?? "a site")\(outcome)"
        case 2: return "Signed in to \(site ?? "a site")\(outcome)"
        default: return "\(title(r.op))\(site.map { ": \($0)" } ?? "")\(outcome)"
        }
    }

    /// The lines a version 2 record adds: what allowed it, what was signed,
    /// what was folded into it, how a session went.
    static func details(_ r: StoredRecord) -> [String] {
        var out: [String] = []
        switch r.authorisedBy {
        case 1: out.append("Allowed with a press")
        case 2: out.append("Allowed on your phone")
        case 3: out.append("Allowed with a PIN token")
        case 4: out.append("Allowed with a token approved on your phone")
        default: break
        }
        if let bits = r.signedBits, bits != 0 {
            let present = bits & 0x01 != 0, verified = bits & 0x02 != 0
            switch (present, verified) {
            case (true, true): out.append("Signed as present and verified")
            case (true, false): out.append("Signed as present")
            default: out.append("Signed as verified, not present")
            }
        }
        if let n = r.furtherCount, n > 0 {
            out.append(r.op == 3 ? "\(n) request\(n == 1 ? "" : "s") signed in this session"
                                 : "Also answered for \(n) more account\(n == 1 ? "" : "s") on this site")
        }
        if r.op == 3 {
            switch r.sessionState {
            case 1: out.append("Session open")
            case 2: out.append("Session closed")
            case 3: out.append("Session reached its time limit")
            case 4: out.append("Session ended when the key lost power")
            case 5: out.append("Session ended when the log came round to it")
            default: break
            }
        }
        if let c = r.foldedChecks, c > 0 {
            out.append("Just before: \(c) check\(c == 1 ? "" : "s") that found no passkey")
        }
        if let c = r.foldedSilent, c > 0 {
            out.append("Just before: \(c) signature\(c == 1 ? "" : "s") without a press for this site")
        }
        return out
    }
}

/// Plain words for a burst (3.2 of the firmware's note).
enum BurstWording {
    /// The kinds of request a burst counts, by bit of its `ops`.
    static let kinds: [(bit: UInt16, name: String)] = [
        (0, "registrations"), (1, "sign-ins that failed"), (2, "checks that found no passkey"),
        (3, "signatures without a press"), (4, "signatures with a PIN token"), (5, "further assertions"),
        (6, "PIN tokens issued"), (7, "wrong PINs"), (8, "PIN blocked"), (9, "passkeys listed"),
        (10, "requests that timed out"), (11, "requests cancelled"), (12, "requests refused"),
    ]

    static func kinds(_ ops: UInt16) -> [String] {
        kinds.filter { ops & (1 << $0.bit) != 0 }.map(\.name)
    }

    /// No signature without a press is counted anywhere in the burst, and
    /// its list was read.
    static func signedNothing(_ b: StoredBurst) -> Bool {
        b.sitesUnavailable != true && !b.signedSomething
    }

    static func site(_ s: StoredBurst.Site) -> String {
        var parts = ["\(RPResolver.name(s.site)) \u{00d7} \(s.count)"]
        if s.userVerified { parts.append("marked verified") }
        if s.token { parts.append("used a PIN token") }
        return parts.joined(separator: " \u{00b7} ")
    }
}

struct ActivityLogView: View {
    @EnvironmentObject var bleManager: BLEManager

    private func result(_ r: UInt8) -> SignInResult {
        switch r {
        case 0: return .approved
        case 0x2e: return .denied   // NO_CREDENTIALS
        case 0x2f: return .timeout
        default: return .denied
        }
    }

    var body: some View {
        NavigationStack {
            List {
                if bleManager.activity.isEmpty && bleManager.dongles.allSatisfy({ $0.state != .connected }) {
                    Section {
                        Label("Connect your dongle to sync its sign-in log over Bluetooth.",
                              systemImage: "dot.radiowaves.left.and.right")
                            .font(.subheadline).foregroundStyle(.secondary)
                    }
                    formatSection
                } else if bleManager.activity.isEmpty {
                    Section {
                        VStack(alignment: .leading, spacing: 6) {
                            Label(bleManager.fidoLogSyncing ? "Syncing\u{2026}" : "No sign-ins recorded yet",
                                  systemImage: bleManager.fidoLogSyncing ? "arrow.triangle.2.circlepath" : "clock.badge.questionmark")
                                .font(.system(.subheadline, design: .rounded).weight(.semibold))
                            Text("When your dongle records a sign-in, it appears here \u{2014} the site, which credential, and the result. Pulled straight from the dongle's own log; nothing is shown until it's real.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    formatSection
                } else {
                    Section {
                        HStack(spacing: 10) {
                            Image(systemName: "checkmark.seal.fill").foregroundStyle(Color.hopCyan)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(summaryLine)
                                    .font(.system(.subheadline, design: .rounded).weight(.semibold))
                                Text("Newest first. Times come from your phone's clock, synced to the dongle each time they connect; a sign-in from a time no phone was connected shows the window it happened in.")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                    formatSection
                    // No delete action: hiding a row on screen while the stored
                    // record stays (and returns on the next sync) would make the
                    // log look edited when it is not. Deleting comes back only
                    // together with a stored deletion marker.
                    ForEach(bleManager.activity) { entry in
                        switch entry {
                        case .record(let rec): row(rec)
                        case .burst(let burst): burstRow(burst)
                        case .otherFirmware(let note): otherFirmwareRow(note)
                        case .restart(let mark): restartRow(mark)
                        }
                    }
                }
            }
            .navigationTitle("Activity")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button { bleManager.fetchFidoLog() } label: { Image(systemName: "arrow.clockwise") }
                        .disabled(bleManager.dongles.allSatisfy({ $0.state != .connected }) || bleManager.fidoLogSyncing)
                }
            }
            .refreshable { bleManager.fetchFidoLog() }
            .onAppear { bleManager.fetchFidoLog() }
        }
    }

    private var summaryLine: String {
        let records = bleManager.fidoLog.count
        let bursts = bleManager.activity.filter { if case .burst = $0 { return true }; return false }.count
        var text = "\(records) record\(records == 1 ? "" : "s")"
        if bursts > 0 { text += " and \(bursts) burst\(bursts == 1 ? "" : "s")" }
        return text + " from \(dongleCount == 1 ? "your dongle" : "\(dongleCount) dongles")"
    }

    /// What each dongle's firmware can and cannot show about requests made
    /// without a press. Older firmware is said once per dongle, so an empty
    /// list of bursts is never taken for none.
    @ViewBuilder private var formatSection: some View {
        let older = bleManager.logHeaders.filter { $0.logFormat == 1 }
        let totals = bleManager.logHeaders.filter { ($0.seen?.shownTotals.requests ?? 0) > 0 }
        // What this phone doesn't know about a key's log, said rather than
        // shown as an empty list.
        let notes = bleManager.logHeaders.compactMap { header -> (DongleLogHeader, String)? in
            if header.syncGaveUp {
                return (header, "This phone couldn't read this key's log at the last try: the key said it wasn't ready, or didn't answer. It tries again at the next connection.")
            }
            switch header.logFormat {
            case nil: return (header, "Requests made without a press: not yet read from this key.")
            case 1?, 2?: return nil
            default: return (header, "This key's log uses a format this app does not read, so requests made without a press are not shown.")
            }
        }
        if !older.isEmpty || !totals.isEmpty || !notes.isEmpty {
            Section {
                ForEach(notes, id: \.0.id) { header, text in
                    Label {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(text).font(.subheadline)
                            if bleManager.logHeaders.count > 1 {
                                Text(header.name).font(.caption2).foregroundStyle(.secondary)
                            }
                        }
                    } icon: {
                        Image(systemName: "questionmark.circle").foregroundStyle(.orange)
                    }
                }
                ForEach(older) { header in
                    Label {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("This key's firmware does not separate requests made without a press.")
                                .font(.subheadline)
                            if bleManager.logHeaders.count > 1 {
                                Text(header.name).font(.caption2).foregroundStyle(.secondary)
                            }
                        }
                    } icon: {
                        Image(systemName: "info.circle").foregroundStyle(.orange)
                    }
                }
                ForEach(totals) { header in
                    if let seen = header.seen {
                        let t = seen.shownTotals
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Without a press, as the key counts them")
                                .font(.system(.subheadline, design: .rounded).weight(.semibold))
                            Text("\(t.requests) request\(t.requests == 1 ? "" : "s") \u{00b7} \(t.silent) signed \u{00b7} \(t.bursts) burst\(t.bursts == 1 ? "" : "s"), since its log began. Bursts the key no longer holds still count here.")
                                .font(.caption).foregroundStyle(.secondary)
                            if seen.countsLost != nil {
                                Text("Up to a minute of counts was lost to a power cut.")
                                    .font(.caption2).foregroundStyle(.secondary)
                            }
                            if bleManager.logHeaders.count > 1 {
                                Text(header.name).font(.caption2).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }
        }
    }

    /// What this phone saw that made it start a new list, in plain words.
    /// Restarts saved before reasons were kept get the sentence that covers
    /// every reason.
    static func restartText(_ reason: RestartReason?) -> String {
        let kept = " Everything below is what this phone saw before, kept as it was."
        switch reason {
        case .idChanged?:
            return "The key reports a different log from here, as after an erase." + kept
        case .idGone?:
            return "The key stopped saying which log it keeps, as when older firmware is put back, so this phone can't tell it is the same one." + kept
        case .numbersBack?:
            return "Its record numbers went back, as after an erase or a change of firmware, or it answered before its log was ready." + kept
        case .totalDown?:
            return "One of the totals it keeps went down, as after an erase or a change of firmware." + kept
        case nil:
            return "Its record numbers or totals went back, as after an erase or a change of firmware, or it answered before its log was ready." + kept
        }
    }

    /// Where the dongle's log started again. Everything below it is the log
    /// this phone held before, kept as it was.
    @ViewBuilder private func restartRow(_ mark: LogRestart) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "exclamationmark.arrow.triangle.2.circlepath").foregroundStyle(.orange)
            VStack(alignment: .leading, spacing: 2) {
                Text("The key's log restarted here")
                    .font(.system(.subheadline, design: .rounded).weight(.semibold))
                Text(Self.restartText(mark.reason))
                    .font(.caption).foregroundStyle(.secondary)
                Text("Noticed \(mark.seen.formatted(date: .abbreviated, time: .shortened))\(dongleCount > 1 ? " \u{00b7} \(mark.dongleName)" : "")")
                    .font(.caption2).foregroundStyle(.secondary)
            }
        }
    }

    /// The key ran other firmware, which logs requests made without a press
    /// in the same list as everything else.
    @ViewBuilder private func otherFirmwareRow(_ row: OtherFirmwareRow) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "cpu").foregroundStyle(.orange)
            VStack(alignment: .leading, spacing: 2) {
                Text("Other firmware wrote to this key's log")
                    .font(.system(.subheadline, design: .rounded).weight(.semibold))
                Text("The records it wrote are in this list with the rest. That firmware did not separate requests made without a press, so some of them may be.")
                    .font(.caption).foregroundStyle(.secondary)
                Text("Noticed \(row.note.seen.formatted(date: .abbreviated, time: .shortened))\(dongleCount > 1 ? " \u{00b7} \(row.dongleName)" : "")")
                    .font(.caption2).foregroundStyle(.secondary)
            }
        }
    }

    /// Requests that came one after another without a press: how many, which
    /// sites were signed for, when, and whether a PIN token or the verified
    /// flag was involved. Counts are the key's own; the sites a computer
    /// named are shown as its claims.
    @ViewBuilder private func burstRow(_ row: BurstRow) -> some View {
        let b = row.burst
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: "hand.raised.slash.fill").foregroundStyle(.orange)
            VStack(alignment: .leading, spacing: 3) {
                Text("Requests without a press\(row.stillOpen ? " \u{00b7} still going at the last sync" : "")")
                    .font(.system(.subheadline, design: .rounded).weight(.semibold))
                Text(countsLine(b)).font(.caption)
                let signed = b.signedCount(stillOpen: row.stillOpen)
                let unreadable = b.sitesUnavailable == true
                // A burst that signed without a press but lost its list gets
                // the same orange line as any other, never less.
                if signed != nil || !b.sites.isEmpty || (unreadable && b.signedSomething) {
                    Text("Signed without a press:\(signed.map { " \($0.count)" } ?? "")")
                        .font(.caption).foregroundStyle(.orange)
                    ForEach(Array(b.sites.enumerated()), id: \.offset) { _, site in
                        Text(BurstWording.site(site)).font(.caption)
                    }
                    if unreadable, b.sites.isEmpty {
                        Text("Sites not available: the key could not read its list.")
                            .font(.caption).foregroundStyle(.orange)
                    }
                }
                if unreadable, !b.sites.isEmpty {
                    Text("The key's list is incomplete, so there may be more sites.")
                        .font(.caption2).foregroundStyle(.secondary)
                } else if let signed {
                    Text(signed.fromKeyTotal ? "So far, as of the last sync."
                                             : "Added up from the sites; after a power cut it can fall short by up to the last minute.")
                        .font(.caption2).foregroundStyle(.secondary)
                } else if !unreadable, BurstWording.signedNothing(b) {
                    Text("Nothing was signed.").font(.caption).foregroundStyle(.secondary)
                }
                let kinds = BurstWording.kinds(b.ops)
                if !kinds.isEmpty {
                    Text("Kinds: \(kinds.joined(separator: ", "))").font(.caption2).foregroundStyle(.secondary)
                }
                Text(spanText(row.first, row.latest) + (b.powerCycles > 1 ? " \u{00b7} across \(b.powerCycles) power-ups" : ""))
                    .font(.caption2).foregroundStyle(isExact(row.latest) ? .primary : .secondary)
                if RPResolver.isSite(b.firstSite) || RPResolver.isSite(b.latestSite) {
                    Text(claimedSites(b)).font(.caption2).foregroundStyle(.secondary)
                }
                if b.closed {
                    Text("Ended at the next press or approval on the key").font(.caption2).foregroundStyle(.secondary)
                }
                if dongleCount > 1 {
                    Text(row.dongleName).font(.caption2).foregroundStyle(.secondary)
                }
            }
        }
    }

    private func countsLine(_ b: StoredBurst) -> String {
        var parts = ["\(b.answered) answered"]
        if b.refused > 0 { parts.append("\(b.refused) refused") }
        if b.pinRequests > 0 { parts.append("\(b.pinRequests) PIN token request\(b.pinRequests == 1 ? "" : "s")") }
        return parts.joined(separator: " \u{00b7} ")
    }

    private func claimedSites(_ b: StoredBurst) -> String {
        let first = RPResolver.isSite(b.firstSite) ? RPResolver.name(b.firstSite) : nil
        let latest = RPResolver.isSite(b.latestSite) ? RPResolver.name(b.latestSite) : nil
        switch (first, latest) {
        case let (f?, l?) where f == l: return "Site the computer named: \(f)"
        case let (f?, l?): return "Sites the computer named: first \(f), latest \(l)"
        case let (f?, nil): return "Site the computer named first: \(f)"
        case let (nil, l?): return "Site the computer named last: \(l)"
        default: return ""
        }
    }

    @ViewBuilder private func row(_ rec: FIDORecord) -> some View {
        let res = result(rec.result)
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: res.icon).foregroundStyle(res.color)
            VStack(alignment: .leading, spacing: 2) {
                Text(RecordWording.title(rec.op))
                    .font(.system(.subheadline, design: .rounded).weight(.semibold))
                if RPResolver.isSite(rec.rpIdHash) {
                    Text(RPResolver.name(rec.rpIdHash)).font(.caption)
                }
                Text(timeText(rec.time))
                    .font(.caption2).foregroundStyle(isExact(rec.time) ? .primary : .secondary)
                Text("\(rec.slot == 0xff ? "no slot" : "Slot \(rec.slot + 1)") \u{00b7} \(res.rawValue)\(dongleCount > 1 ? " \u{00b7} \(rec.dongleName)" : "")")
                    .font(.caption2).foregroundStyle(.secondary)
                ForEach(RecordWording.details(rec.stored), id: \.self) { line in
                    Text(line).font(.caption2).foregroundStyle(.secondary)
                }
                if rec.fromOlderFirmware {
                    Text("Written by older firmware").font(.caption2).foregroundStyle(.secondary)
                }
                if !rec.changedOnKey.isEmpty {
                    Label("Changed on the key", systemImage: "exclamationmark.triangle.fill")
                        .font(.caption.weight(.semibold)).foregroundStyle(.orange)
                    Text(changedText(rec)).font(.caption2).foregroundStyle(.secondary)
                }
            }
            Spacer()
            Text("#\(rec.seq)").font(.caption2).foregroundStyle(.tertiary)
        }
    }

    /// What differs in the versions the key reported later, in words.
    private func changedText(_ rec: FIDORecord) -> String {
        var fields: [String] = []
        for v in rec.changedOnKey {
            for f in rec.stored.fixedDifferences(from: v) where !fields.contains(f) { fields.append(f) }
        }
        // No fixed field differs: a rewrite of the free bytes no firmware
        // makes, or an older copy read back a second time.
        let what = fields.isEmpty ? "details its firmware never rewrites" : "a different \(fields.joined(separator: ", "))"
        let n = rec.changedOnKey.count
        let kept = n >= DongleLogStore.changedVersionsKept
            ? "the first later versions and the latest, \(n) in all, are kept beside it"
            : "the later version\(n == 1 ? " is" : "s are") kept beside it"
        return "The key later reported this record with \(what). Shown is what this phone saw first; \(kept)."
    }

    /// Dongles with something on the list.
    private var dongleCount: Int {
        let ids = bleManager.activity.map { entry -> UUID in
            switch entry {
            case .record(let r): return r.dongleID
            case .burst(let b): return b.dongleID
            case .otherFirmware(let n): return n.dongleID
            case .restart(let m): return m.dongleID
            }
        }
        return max(1, Set(ids).count)
    }

    private func isExact(_ t: RecordTime) -> Bool {
        if case .exact = t { return true }
        return false
    }

    private static func stamp(_ d: Date) -> String {
        let cal = Calendar.current
        let time = d.formatted(date: .omitted, time: .shortened)
        if cal.isDateInToday(d) { return "Today \(time)" }
        if cal.isDateInYesterday(d) { return "Yesterday \(time)" }
        return d.formatted(.dateTime.month(.abbreviated).day().hour().minute())
    }

    private func timeText(_ t: RecordTime) -> String {
        switch t {
        case .exact(let d):
            return Self.stamp(d)
        case .window(let after?, let before?):
            return "Between \(Self.stamp(after)) and \(Self.stamp(before))"
        case .window(nil, let before?):
            return "Before \(Self.stamp(before))"
        case .window(let after?, nil):
            return "After \(Self.stamp(after))"
        case .window(nil, nil):
            return "Time unknown"
        }
    }

    /// From the first request of a burst to its latest.
    private func spanText(_ first: RecordTime, _ latest: RecordTime) -> String {
        if case .exact(let a) = first, case .exact(let b) = latest {
            return Self.stamp(a) == Self.stamp(b) ? Self.stamp(a) : "\(Self.stamp(a)) to \(Self.stamp(b))"
        }
        let start: Date?
        switch first {
        case .exact(let d): start = d
        case .window(let after, _): start = after
        }
        switch (start, latest.sortDate) {
        case let (s?, e?): return "Between \(Self.stamp(s)) and \(Self.stamp(e))"
        case let (nil, e?): return "Before \(Self.stamp(e))"
        case let (s?, nil): return "After \(Self.stamp(s))"
        default: return "Time unknown"
        }
    }
}

// MARK: - Proof / tests (real results)

/// A record of one dated bench test, not a reading of the stick in hand: the
/// app has no live capability data, so everything here is labelled with the
/// day and the hardware it was seen on.
struct ProofView: View {
    // As reported by that firmware's GetInfo during the test. The passkey
    // count is the firmware's discoverable-credential capacity (32).
    private let capabilities: [(String, Bool)] = [
        ("FIDO2 (CTAP 2.0)", true),
        ("CTAP 2.1", true),
        ("PIN (clientPin)", true),
        ("Discoverable passkeys · 32 slots", true),
        ("Credential management", true),
        ("credProtect extension", true),
        ("hmac-secret (disk unlock)", true),
        ("User-presence button", true),
        ("ES256 signatures", true),
    ]

    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                HopCard {
                    VStack(alignment: .leading, spacing: 8) {
                        Label("Tested on real hardware", systemImage: "checkmark.seal.fill")
                            .font(.system(.headline, design: .rounded)).foregroundStyle(Color.hopCyan)
                        Text("Tested on 8 Nov 2026 on the earlier HID-HOP dongle, with that day's development firmware. Not yet repeated on the HID-HOP Pro.")
                            .font(.caption).foregroundStyle(.secondary)
                        proofLine("Register + sign-in with python-fido2 — signature verified")
                        proofLine("Silent probe returned user-present = 0 (no fake presence)")
                        proofLine("A credential for another site was rejected (NO_CREDENTIALS)")
                        proofLine("token2.com demo: registered and logged in with a PIN")
                        proofLine("webauthn.io: registered and logged in")
                    }
                }

                HopCard {
                    VStack(alignment: .leading, spacing: 10) {
                        Label("What was tested", systemImage: "info.circle.fill")
                            .font(.system(.headline, design: .rounded)).foregroundStyle(Color.hopPurple)
                        Text("What that dongle reported in the 8 Nov 2026 test. This list is not read from the stick you have.")
                            .font(.caption).foregroundStyle(.secondary)
                        ForEach(capabilities, id: \.0) { cap in
                            HStack {
                                Image(systemName: cap.1 ? "checkmark.circle.fill" : "circle")
                                    .foregroundStyle(cap.1 ? Color.hopCyan : .secondary)
                                Text(cap.0).font(.callout)
                                Spacer()
                            }
                        }
                        Text("GetInfo: versions FIDO_2_0 + FIDO_2_1 · PIN protocols 2 and 1.")
                            .font(.caption2).foregroundStyle(.tertiary)
                    }
                }

                HopCard {
                    VStack(alignment: .leading, spacing: 8) {
                        Label("Try it yourself", systemImage: "safari.fill")
                            .font(.system(.headline, design: .rounded)).foregroundStyle(Color.hopGold)
                        Text("Plug the dongle into this iPhone with a USB-A → USB-C adapter, then open one of these in Safari and sign in with a button press.")
                            .font(.callout).foregroundStyle(.secondary)
                        Link(destination: URL(string: "https://webauthn.io")!) {
                            Label("Open webauthn.io", systemImage: "arrow.up.right.square")
                        }
                        Link(destination: URL(string: "https://www.token2.com/tools/fido2-demo")!) {
                            Label("Open token2.com FIDO2 demo", systemImage: "arrow.up.right.square")
                        }
                    }
                }
            }
            .padding()
        }
        .navigationTitle("Proof")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func proofLine(_ text: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "checkmark.circle.fill").foregroundStyle(Color.hopCyan)
            Text(text).font(.callout).foregroundStyle(.secondary)
        }
    }
}

// MARK: - Options

final class ApprovalSettings: ObservableObject {
    @AppStorage("auditLogEnabled") var auditLogEnabled = true
    @AppStorage("overwriteWhenFull") var overwriteWhenFull = true
    @AppStorage("resolveNames") var resolveNames = true
    @AppStorage("clearAfterSync") var clearAfterSync = false
    @AppStorage("requirePhoneNearby") var requirePhoneNearby = false
    @AppStorage("notifyOnSignin") var notifyOnSignin = false
    @AppStorage("approveWithFaceID") var approveWithFaceID = false
    @AppStorage("requireAppPinToApprove") var requireAppPinToApprove = false

    @Published var lastApprovalMessage: String?

    // MARK: Notifications
    func requestNotifications(_ enable: Bool) {
        guard enable else { return }
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { granted, _ in
            DispatchQueue.main.async {
                if !granted { self.notifyOnSignin = false }
            }
        }
    }

    func sendDemoNotification() {
        let content = UNMutableNotificationContent()
        content.title = "Sign-in requested"
        content.body = "Notifications are on. Real sign-in alerts will appear here."
        content.sound = .default
        let req = UNNotificationRequest(identifier: UUID().uuidString, content: content,
                                        trigger: UNTimeIntervalNotificationTrigger(timeInterval: 1, repeats: false))
        UNUserNotificationCenter.current().add(req)
    }

    // MARK: Face ID
    func approveWithBiometrics(reason: String, completion: @escaping (Bool, String) -> Void) {
        let ctx = LAContext()
        var err: NSError?
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) else {
            completion(false, "Face ID isn't available on this device.")
            return
        }
        ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { ok, e in
            DispatchQueue.main.async {
                completion(ok, ok ? "Approved with Face ID." : (e?.localizedDescription ?? "Denied."))
            }
        }
    }
}

struct OptionsView: View {
    @EnvironmentObject var approval: ApprovalSettings
    @EnvironmentObject var bleManager: BLEManager
    @State private var showAppPinSheet = false
    @State private var approvalResult: String?
    #if targetEnvironment(simulator)
    @State private var shotOpen = SimulatorShot.settingsScreens.contains(SimulatorShot.screen ?? "")
    #endif

    var body: some View {
        NavigationStack {
            Form {
                Section("Security key") {
                    NavigationLink {
                        FidoPinView()
                    } label: {
                        Label {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Security key PIN")
                                Text("The PIN your browser asks for")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        } icon: {
                            Image(systemName: "key.horizontal.fill")
                        }
                    }
                    NavigationLink {
                        CardDemoView()
                    } label: {
                        Label("Try a FIDO2 card on this phone", systemImage: "wave.3.right.circle.fill")
                    }
                }

                // The dongle's Bluetooth access PIN sits right under the
                // security key PIN, so the two are seen as different things.
                Section("Dongle") {
                    NavigationLink {
                        AccessPinView()
                    } label: {
                        Label {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Bluetooth access PIN")
                                Text("The PIN the dongle asks this phone for")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        } icon: {
                            Image(systemName: "iphone.radiowaves.left.and.right")
                        }
                    }
                    NavigationLink {
                        SettingsView()
                    } label: {
                        Label("Dongle and remote", systemImage: "dot.radiowaves.left.and.right")
                    }
                }

                Section {
                    Toggle("Show site names", isOn: $approval.resolveNames)
                        .onChange(of: approval.resolveNames) { _, _ in bleManager.fetchFidoLog() }
                } header: {
                    Text("Activity log")
                } footer: {
                    Text("The stick records each sign-in and keeps the most recent 64. This phone keeps what it has synced. With names off, sites show as a short code.")
                }

                Section("When a sign-in happens") {
                    Toggle("Notify me", isOn: $approval.notifyOnSignin)
                        .onChange(of: approval.notifyOnSignin) { _, on in approval.requestNotifications(on) }
                    if approval.notifyOnSignin {
                        Button("Send a demo notification") { approval.sendDemoNotification() }
                            .font(.callout)
                    }
                    Toggle("Approve with Face ID", isOn: $approval.approveWithFaceID)
                        .onChange(of: approval.approveWithFaceID) { _, on in
                            // Asks arrive as notifications when the app isn't open.
                            if on { approval.requestNotifications(true) }
                            bleManager.setPhoneVerification(on)
                        }
                    if approval.approveWithFaceID {
                        Button("Approve a demo sign-in") {
                            approval.approveWithBiometrics(reason: "Test Face ID approval") { _, msg in
                                approvalResult = msg
                            }
                        }
                        .font(.callout)
                    }
                    if let approvalResult {
                        Text(approvalResult).font(.caption).foregroundStyle(.secondary)
                    }
                    Label("With \u{201C}Approve with Face ID\u{201D} on, a browser that would ask for the security key PIN asks this phone instead: look at it, then press the stick's button. This works only while this phone is connected to the stick; otherwise the browser asks for the PIN as before. The button is needed either way. The stick takes this app's word that Face ID passed. Seen working in Chrome on the earlier dongle; not yet confirmed on the HID-HOP Pro.",
                          systemImage: "info.circle")
                        .font(.caption2).foregroundStyle(.tertiary)
                }

                Section("Planned") {
                    ForEach(["Turn the dongle's sign-in log off, or clear it after syncing",
                             "Stop signing when the log is full (strict mode)",
                             "Only work when your phone is nearby",
                             "Ask for a phone approval PIN before approving"], id: \.self) { item in
                        Label(item, systemImage: "clock").font(.callout).foregroundStyle(.secondary)
                    }
                }

                Section("Learn") {
                    NavigationLink { HowItWorksView() } label: {
                        Label("How it works", systemImage: "sparkles")
                    }
                    NavigationLink { ProofView() } label: {
                        Label("Proof it works", systemImage: "checkmark.seal.fill")
                    }
                }

                Section("About") {
                    LabeledContent("FIDO2", value: "CTAP 2.0 + 2.1")
                    LabeledContent("This build", value: "Developer key — keep a backup")
                }
            }
            .navigationTitle("Settings")
            #if targetEnvironment(simulator)
            .navigationDestination(isPresented: $shotOpen) {
                switch SimulatorShot.screen {
                case "securityKeyPin": FidoPinView()
                case "dongleAndRemote": SettingsView()
                default: AccessPinView()
                }
            }
            #endif
            .sheet(isPresented: $showAppPinSheet) {
                AppPinSheet { approval.requireAppPinToApprove = AppPinStore.hasPin }
            }
        }
    }
}

// MARK: - App-level approval PIN (Keychain, this device only)

enum AppPinStore {
    private static let service = "com.brewer.hidhop.approval-pin"
    private static let account = "approval"

    static var hasPin: Bool { read() != nil }

    static func setPin(_ pin: String) {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: service,
                                kSecAttrAccount as String: account]
        SecItemDelete(q as CFDictionary)
        var item = q
        item[kSecValueData as String] = Data(pin.utf8)
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        SecItemAdd(item as CFDictionary, nil)
    }

    static func read() -> String? {
        var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: service,
                                kSecAttrAccount as String: account]
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: AnyObject?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess,
              let data = out as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static func verify(_ pin: String) -> Bool { read() == pin }

    static func clear() {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: service,
                                kSecAttrAccount as String: account]
        SecItemDelete(q as CFDictionary)
    }
}

struct AppPinSheet: View {
    var onDone: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var pin = ""
    @State private var confirm = ""
    @State private var error: String?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    SecureField("New phone approval PIN", text: $pin).keyboardType(.numberPad)
                    SecureField("The same PIN again", text: $confirm).keyboardType(.numberPad)
                } footer: {
                    Text("4–8 digits. You'll enter this on your phone to approve a sign-in. It's stored only on this phone.")
                }
                if let error { Text(error).foregroundStyle(.red).font(.caption) }
                if AppPinStore.hasPin {
                    Section {
                        Button("Remove phone approval PIN", role: .destructive) {
                            AppPinStore.clear(); onDone(); dismiss()
                        }
                    }
                }
            }
            .navigationTitle("Phone approval PIN")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { onDone(); dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        guard pin.allSatisfy(\.isNumber), (4...8).contains(pin.count) else {
                            error = "PIN must be 4–8 digits."; return
                        }
                        guard pin == confirm else { error = "PINs do not match."; return }
                        AppPinStore.setPin(pin); onDone(); dismiss()
                    }.disabled(pin.isEmpty)
                }
            }
        }
    }
}
