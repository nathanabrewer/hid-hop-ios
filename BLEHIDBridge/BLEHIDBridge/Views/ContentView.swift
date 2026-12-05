/*
 * HID-HOP - Main Content View: the root, the Bluetooth access PIN prompt,
 * the connection bar, the dongle list and the search for dongles
 */

import SwiftUI

// MARK: - Brand colours

extension Color {
    static let hopPurple = Color(red: 0.6, green: 0.2, blue: 0.8)
    static let hopGold = Color(red: 1.0, green: 0.84, blue: 0.0)
    static let hopPink = Color(red: 1.0, green: 0.4, blue: 0.6)
    static let hopCyan = Color(red: 0.0, green: 0.9, blue: 0.9)
    static let hopDark = Color(red: 0.1, green: 0.1, blue: 0.15)
}

struct ContentView: View {
    @EnvironmentObject var bleManager: BLEManager

    var body: some View {
        HIDHopRootView()
    }
}

// MARK: - Authenticating View (shown while auto-verifying saved PIN)

struct AuthenticatingView: View {
    @EnvironmentObject var bleManager: BLEManager
    @State private var pulseScale: CGFloat = 1.0

    var body: some View {
        VStack(spacing: 24) {
            Spacer()

            ZStack {
                Circle()
                    .fill(Color.hopPurple.opacity(0.2))
                    .frame(width: 120, height: 120)
                    .scaleEffect(pulseScale)

                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 50))
                    .foregroundStyle(
                        LinearGradient(
                            colors: [.hopPurple, .hopPink],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        )
                    )
            }
            .onAppear {
                withAnimation(.easeInOut(duration: 1).repeatForever(autoreverses: true)) {
                    pulseScale = 1.2
                }
            }

            Text("Unlocking the dongle\u{2026}")
                .font(.system(size: 20, weight: .semibold, design: .rounded))
                .foregroundColor(.secondary)

            Spacer()
        }
    }
}

// MARK: - PIN Entry View

struct PinEntryView: View {
    @EnvironmentObject var bleManager: BLEManager
    @State private var pin: String = ""
    @State private var showError: Bool = false
    @FocusState private var pinFieldFocused: Bool

    var body: some View {
        NavigationStack {
            VStack(spacing: 24) {
                Spacer()

                // Lock icon
                ZStack {
                    Circle()
                        .fill(LinearGradient(
                            colors: [.hopPurple.opacity(0.3), .hopPink.opacity(0.3)],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        ))
                        .frame(width: 100, height: 100)

                    Image(systemName: "lock.shield.fill")
                        .font(.system(size: 44))
                        .foregroundStyle(
                            LinearGradient(
                                colors: [.hopPurple, .hopPink],
                                startPoint: .topLeading,
                                endPoint: .bottomTrailing
                            )
                        )
                }

                // No PIN is printed here. The factory PIN is the same on every
                // dongle, and showing it at the prompt makes keeping it the
                // easy path. A dongle still on it gets a reminder to change it
                // once unlocked (HIDHopRootView).
                VStack(spacing: 8) {
                    Text("Bluetooth access PIN")
                        .font(.system(size: 24, weight: .bold, design: .rounded))

                    Text("\(bleManager.connectedDeviceName ?? "The dongle") asks for this PIN before this phone can use it. Once it works, this phone remembers it for this dongle.")
                        .font(.system(.footnote, design: .rounded))
                        .foregroundColor(.secondary)
                        .multilineTextAlignment(.center)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.horizontal, 32)

                    Text("It is not the security key PIN your browser asks for.")
                        .font(.system(.caption, design: .rounded))
                        .foregroundColor(.secondary)
                        .multilineTextAlignment(.center)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.horizontal, 32)
                }

                // PIN field
                SecureField("PIN", text: $pin)
                    .keyboardType(.numberPad)
                    .textContentType(.oneTimeCode)
                    .font(.system(size: 24, weight: .medium, design: .monospaced))
                    .multilineTextAlignment(.center)
                    .padding()
                    .background(Color(.systemGray6))
                    .cornerRadius(12)
                    .padding(.horizontal, 40)
                    .focused($pinFieldFocused)

                // Attempts remaining
                if bleManager.pinAttemptsRemaining < 3 {
                    Text(bleManager.pinAttemptsRemaining == 1 ? "1 try left" : "\(bleManager.pinAttemptsRemaining) tries left")
                        .font(.system(.caption, design: .rounded))
                        .foregroundColor(.red)
                }

                if showError {
                    Text("That PIN isn\u{2019}t right")
                        .font(.system(.subheadline, design: .rounded))
                        .foregroundColor(.red)
                }

                Spacer()

                // Verify button
                Button(action: verifyPin) {
                    HStack {
                        Image(systemName: "checkmark.shield.fill")
                        Text("Unlock")
                            .fontWeight(.bold)
                    }
                    .frame(maxWidth: .infinity)
                    .padding()
                    .background(
                        LinearGradient(
                            colors: [.hopPurple, .hopPink],
                            startPoint: .leading,
                            endPoint: .trailing
                        )
                    )
                    .foregroundColor(.white)
                    .cornerRadius(16)
                }
                .disabled(pin.count < 4)
                .opacity(pin.count < 4 ? 0.5 : 1)
                .padding(.horizontal, 24)
                .padding(.bottom, 24)
            }
            .navigationTitle("Unlock the dongle")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button("Disconnect") {
                        bleManager.disconnect()
                    }
                    .foregroundColor(.red)
                }
            }
            .onAppear {
                pinFieldFocused = true
            }
            .onChange(of: bleManager.isAuthenticated) { _, authenticated in
                if authenticated {
                    showError = false
                    // Save the PIN that worked for future connections
                    if !pin.isEmpty {
                        bleManager.savePinForCurrentDevice(pin)
                    }
                }
            }
            .onChange(of: bleManager.pinAttemptsRemaining) { oldVal, newVal in
                if newVal < oldVal {
                    showError = true
                    pin = ""
                }
            }
        }
        .interactiveDismissDisabled(true)
    }

    private func verifyPin() {
        guard pin.count >= 4 else { return }
        showError = false
        bleManager.verifyPin(pin)
    }
}

// MARK: - Connection Status Bar

struct ConnectionStatusBar: View {
    @EnvironmentObject var bleManager: BLEManager
    @State private var pulseAnimation = false
    @State private var showAddDongle = false
    @State private var showManageDongles = false

    var body: some View {
        HStack {
            // Animated status indicator
            ZStack {
                Circle()
                    .fill(statusColor.opacity(0.3))
                    .frame(width: 20, height: 20)
                    .scaleEffect(pulseAnimation ? 1.5 : 1.0)
                    .opacity(pulseAnimation ? 0 : 0.5)

                Circle()
                    .fill(statusColor)
                    .frame(width: 10, height: 10)
            }
            .onAppear {
                if bleManager.connectionState == .scanning || bleManager.connectionState == .connecting {
                    withAnimation(.easeInOut(duration: 1).repeatForever(autoreverses: true)) {
                        pulseAnimation = true
                    }
                }
            }
            .onChange(of: bleManager.connectionState) { _, newState in
                if newState == .scanning || newState == .connecting {
                    withAnimation(.easeInOut(duration: 1).repeatForever(autoreverses: true)) {
                        pulseAnimation = true
                    }
                } else {
                    pulseAnimation = false
                }
            }

            Text(statusText)
                .font(.system(.caption, design: .rounded))
                .fontWeight(.medium)
                .foregroundColor(.secondary)

            Spacer()

            if !bleManager.dongles.isEmpty {
                Menu {
                    DongleMenuItems(showAddDongle: $showAddDongle, showManageDongles: $showManageDongles)
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "rectangle.stack.badge.person.crop")
                        Text("\(bleManager.dongles.filter { $0.state == .connected }.count)/\(bleManager.dongles.count)")
                            .font(.system(.caption, design: .rounded)).monospacedDigit()
                    }
                    .foregroundColor(.hopPurple)
                }
                .accessibilityLabel("Dongles")
            }

            if bleManager.isConnected {
                Button(action: {
                    bleManager.disconnect()
                }) {
                    Text("Disconnect")
                        .font(.system(.caption, design: .rounded))
                        .fontWeight(.bold)
                        .foregroundColor(.white)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 4)
                        .background(
                            Capsule()
                                .fill(Color.red.gradient)
                        )
                }
            }
        }
        .padding(.horizontal)
        .sheet(isPresented: $showAddDongle, onDismiss: { bleManager.stopScanning() }) {
            AddDongleSheet()
        }
        .sheet(isPresented: $showManageDongles) {
            ManageDonglesSheet()
        }
        .padding(.vertical, 8)
        .background(
            LinearGradient(
                colors: [Color(.systemBackground), Color(.systemBackground).opacity(0.95)],
                startPoint: .top,
                endPoint: .bottom
            )
        )
    }

    private var statusColor: Color {
        switch bleManager.connectionState {
        case .connected:
            return .hopCyan
        case .connecting:
            return .hopGold
        case .disconnected:
            return .hopPink
        case .scanning:
            return .hopPurple
        }
    }

    private var statusText: String {
        switch bleManager.connectionState {
        case .connected:
            return "Connected to \(bleManager.connectedDeviceName ?? "the dongle")"
        case .connecting:
            return "Connecting\u{2026}"
        case .disconnected:
            return "Not connected"
        case .scanning:
            return "Searching\u{2026}"
        }
    }
}

/// The remembered dongles, to pick the one that types, plus adding and
/// managing them. Shared by the remote's connection bar and the vault's
/// strip, so the list is reachable from either.
struct DongleMenuItems: View {
    @EnvironmentObject var bleManager: BLEManager
    @Binding var showAddDongle: Bool
    @Binding var showManageDongles: Bool

    var body: some View {
        ForEach(bleManager.dongles) { d in
            Button {
                bleManager.setActive(d.id)
            } label: {
                Label("\(d.name) \u{00b7} \(status(d))",
                      systemImage: d.id == bleManager.activeDongleID ? "checkmark.circle.fill" : "circle")
            }
        }
        if !bleManager.dongles.isEmpty { Divider() }
        Button { showAddDongle = true } label: { Label("Add a dongle\u{2026}", systemImage: "plus") }
        if !bleManager.dongles.isEmpty {
            Button { showManageDongles = true } label: { Label("Manage dongles\u{2026}", systemImage: "list.bullet") }
        }
    }

    private func status(_ d: DongleSummary) -> String {
        switch d.state {
        case .connected: return d.authenticated ? "connected" : (d.needsPin ? "needs its Bluetooth access PIN" : "unlocking")
        case .connecting: return "not in range"
        case .scanning, .disconnected: return "off"
        }
    }
}

// MARK: - Add another dongle

/// The dongles this phone remembers, with a way to forget one.
///
/// The phone keeps reconnecting to every remembered dongle, so an entry for a
/// dongle that no longer exists (reflashed, renamed, given away) costs
/// battery and clutters the list. Forgetting one stops the reconnecting and
/// removes what this phone kept for it: its saved access PIN and its copy of
/// that dongle's activity log. It does not touch the dongle, and it does not
/// remove the Bluetooth pairing, which iOS owns (Settings, Bluetooth).
struct ManageDonglesSheet: View {
    @EnvironmentObject private var bleManager: BLEManager
    @Environment(\.dismiss) private var dismiss
    @State private var forgetting: DongleSummary?

    var body: some View {
        NavigationStack {
            List {
                Section {
                    ForEach(bleManager.dongles) { d in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(d.name)
                                Text(status(d))
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            if d.id == bleManager.activeDongleID {
                                Image(systemName: "checkmark.circle.fill")
                                    .foregroundColor(.hopPurple)
                                    .accessibilityLabel("Active")
                            }
                        }
                        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                            Button(role: .destructive) { forgetting = d } label: {
                                Label("Forget", systemImage: "trash")
                            }
                        }
                    }
                } footer: {
                    Text("Swipe a dongle to the left to forget it. This phone stops reconnecting to it and removes its saved Bluetooth access PIN and its copy of that dongle\u{2019}s activity log. To remove the Bluetooth pairing as well, forget it in Settings, Bluetooth.")
                }
            }
            .overlay {
                if bleManager.dongles.isEmpty {
                    ContentUnavailableView("No dongles remembered", systemImage: "rectangle.stack")
                }
            }
            .navigationTitle("Dongles")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } }
            }
            .confirmationDialog(
                forgetting.map { "Forget \($0.name)?" } ?? "",
                isPresented: Binding(get: { forgetting != nil }, set: { if !$0 { forgetting = nil } }),
                titleVisibility: .visible
            ) {
                Button("Forget", role: .destructive) {
                    if let d = forgetting { bleManager.forget(d.id) }
                    forgetting = nil
                }
                Button("Cancel", role: .cancel) { forgetting = nil }
            } message: {
                Text("Its saved Bluetooth access PIN and this phone\u{2019}s copy of its activity log are removed. The dongle itself is not changed.")
            }
        }
    }

    private func status(_ d: DongleSummary) -> String {
        switch d.state {
        case .connected: return d.authenticated ? "Connected" : (d.needsPin ? "Connected, needs its Bluetooth access PIN" : "Connected, unlocking")
        case .connecting: return "Not in range"
        case .scanning, .disconnected: return "Off"
        }
    }
}

/// Scan for and connect one more dongle; the others stay connected.
struct AddDongleSheet: View {
    @EnvironmentObject var bleManager: BLEManager
    @Environment(\.dismiss) private var dismiss
    @State private var startCount = 0

    var body: some View {
        NavigationStack {
            DeviceScanView(searchAtOnce: true)
                .navigationTitle("Add a dongle")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) { Button("Done") { dismiss() } }
                }
        }
        .onAppear { startCount = bleManager.dongles.filter { $0.state == .connected }.count }
        .onChange(of: bleManager.dongles.filter { $0.state == .connected }.count) { _, n in
            if n > startCount { dismiss() }
        }
    }
}

// MARK: - Device Scan View

struct DeviceScanView: View {
    @EnvironmentObject var bleManager: BLEManager
    /// Search as soon as the screen opens, even on a phone that has never been
    /// asked about Bluetooth. True where the person chose "Add a dongle". The
    /// Remote tab opening is not that choice, so there the first Bluetooth
    /// question waits for the search button.
    var searchAtOnce = false
    @State private var rotationAngle: Double = 0

    var body: some View {
        VStack(spacing: 24) {
            Spacer()

            // Animated icon
            ZStack {
                // Outer ring
                Circle()
                    .stroke(
                        AngularGradient(
                            colors: [.hopPurple, .hopPink, .hopGold, .hopCyan, .hopPurple],
                            center: .center
                        ),
                        lineWidth: 4
                    )
                    .frame(width: 120, height: 120)
                    .rotationEffect(.degrees(rotationAngle))

                Image("hopguy")
                    .resizable()
                    .scaledToFit()
                    .frame(width: 70, height: 70)
            }
            .onAppear {
                withAnimation(.linear(duration: 3).repeatForever(autoreverses: false)) {
                    rotationAngle = 360
                }
            }

            VStack(spacing: 8) {
                Text("Connect a dongle")
                    .font(.system(size: 28, weight: .black, design: .rounded))
                    .foregroundStyle(
                        LinearGradient(
                            colors: [.hopPurple, .hopPink],
                            startPoint: .leading,
                            endPoint: .trailing
                        )
                    )

                Text("Plug your HID-HOP dongle into a computer, then search for it here.")
                    .font(.system(.subheadline, design: .rounded))
                    .foregroundColor(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 40)

                if bleManager.bluetoothDenied {
                    Text("Bluetooth is off for HID-HOP. Turn it on in Settings, then search again.")
                        .font(.system(.footnote, design: .rounded))
                        .foregroundColor(.orange)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 40)
                } else if !bleManager.bluetoothAnswered {
                    Text("When you search, iOS asks whether HID-HOP may use Bluetooth. It is used only to talk to your dongle.")
                        .font(.system(.footnote, design: .rounded))
                        .foregroundColor(.secondary)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 40)
                }
                if !searchAtOnce && bleManager.dongles.isEmpty {
                    Text("No dongle? The vault works without one.")
                        .font(.system(.footnote, design: .rounded))
                        .foregroundColor(.secondary)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 40)
                }
            }

            if bleManager.isScanning {
                HStack(spacing: 8) {
                    ForEach(0..<3) { i in
                        Circle()
                            .fill(Color.hopPurple)
                            .frame(width: 8, height: 8)
                            .scaleEffect(bleManager.isScanning ? 1.0 : 0.5)
                            .animation(
                                .easeInOut(duration: 0.6)
                                .repeatForever()
                                .delay(Double(i) * 0.2),
                                value: bleManager.isScanning
                            )
                    }
                }
                .padding()
            }

            // Device list
            if !bleManager.discoveredDevices.isEmpty {
                ScrollView {
                    VStack(spacing: 12) {
                        ForEach(bleManager.discoveredDevices) { device in
                            DeviceRow(device: device)
                        }
                    }
                    .padding(.horizontal)
                }
            }

            Spacer()

            Button(action: {
                if bleManager.isScanning {
                    bleManager.stopScanning()
                } else {
                    bleManager.startScanning()
                }
            }) {
                HStack(spacing: 8) {
                    Image(systemName: bleManager.isScanning ? "stop.fill" : "magnifyingglass")
                        .font(.system(size: 18, weight: .bold))
                    Text(bleManager.isScanning ? "Stop searching" : "Search for dongles")
                        .font(.system(.headline, design: .rounded))
                        .fontWeight(.bold)
                }
                .frame(maxWidth: .infinity)
                .padding()
                .background(
                    bleManager.isScanning ?
                    AnyShapeStyle(Color.hopPink.gradient) :
                    AnyShapeStyle(LinearGradient(
                        colors: [.hopPurple, .hopPink],
                        startPoint: .leading,
                        endPoint: .trailing
                    ))
                )
                .foregroundColor(.white)
                .cornerRadius(16)
                .shadow(color: bleManager.isScanning ? .hopPink.opacity(0.4) : .hopPurple.opacity(0.4), radius: 8, y: 4)
            }
            .padding(.horizontal, 24)
            .padding(.bottom, 24)
        }
        .onAppear {
            if searchAtOnce || bleManager.bluetoothAnswered { bleManager.startScanning() }
        }
    }
}

struct DeviceRow: View {
    @EnvironmentObject var bleManager: BLEManager
    let device: DiscoveredDevice

    var body: some View {
        Button(action: {
            bleManager.connect(to: device)
        }) {
            HStack {
                // Signal strength indicator
                ZStack {
                    Circle()
                        .fill(signalColor.opacity(0.2))
                        .frame(width: 44, height: 44)

                    Image(systemName: "wave.3.right")
                        .font(.system(size: 20))
                        .foregroundColor(signalColor)
                }

                VStack(alignment: .leading, spacing: 2) {
                    Text(device.name)
                        .font(.system(.headline, design: .rounded))
                        .foregroundColor(.primary)

                    Text("Signal: \(signalStrength)")
                        .font(.system(.caption, design: .rounded))
                        .foregroundColor(.secondary)
                }

                Spacer()

                Image(systemName: "chevron.right.circle.fill")
                    .font(.system(size: 24))
                    .foregroundStyle(
                        LinearGradient(
                            colors: [.hopPurple, .hopPink],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        )
                    )
            }
            .padding()
            .background(
                RoundedRectangle(cornerRadius: 16)
                    .fill(Color(.systemGray6))
                    .overlay(
                        RoundedRectangle(cornerRadius: 16)
                            .stroke(
                                LinearGradient(
                                    colors: [.hopPurple.opacity(0.3), .hopPink.opacity(0.3)],
                                    startPoint: .topLeading,
                                    endPoint: .bottomTrailing
                                ),
                                lineWidth: 1
                            )
                    )
            )
        }
    }

    private var signalStrength: String {
        if device.rssi >= -50 { return "Strong" }
        if device.rssi >= -70 { return "Good" }
        if device.rssi >= -85 { return "Fair" }
        return "Weak"
    }

    private var signalColor: Color {
        if device.rssi >= -50 { return .hopCyan }
        if device.rssi >= -70 { return .hopGold }
        if device.rssi >= -85 { return .hopPink }
        return .gray
    }
}

#Preview {
    ContentView()
        .environmentObject(BLEManager())
}
