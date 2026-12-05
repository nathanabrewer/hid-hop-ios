/*
 * HID-HOP - Dongle and remote settings, and the Bluetooth access PIN
 */

import SwiftUI
import HIDHopStatusLight

struct SettingsView: View {
    @EnvironmentObject var bleManager: BLEManager
    @AppStorage("touchpadSensitivity") private var touchpadSensitivity: Double = 1.5
    @AppStorage("scrollSensitivity") private var scrollSensitivity: Double = 1.0
    @AppStorage("accelerometerSensitivity") private var accelerometerSensitivity: Double = 1.0
    @AppStorage("accelerometerDeadZone") private var accelerometerDeadZone: Double = 0.02
    @AppStorage("hapticFeedback") private var hapticFeedback: Bool = true

    // Device configuration state
    @State private var deviceName: String = ""
    @State private var showingNameSheet: Bool = false

    // Track the previous name to detect changes
    @State private var previousDeviceName: String = ""

    var body: some View {
        Form {
            // Device info section
            Section("Connected Device") {
                if bleManager.isConnected {
                    HStack {
                        Text("Name")
                        Spacer()
                        Text(bleManager.connectedDeviceName ?? "Unknown")
                            .foregroundColor(.secondary)
                        // Show checkmark briefly when name changes
                        if bleManager.connectedDeviceName != previousDeviceName && !previousDeviceName.isEmpty {
                            Image(systemName: "checkmark.circle.fill")
                                .foregroundColor(.green)
                        }
                    }
                    .onChange(of: bleManager.connectedDeviceName) { oldValue, newValue in
                        if let old = oldValue, let new = newValue, old != new {
                            previousDeviceName = old
                            // Clear the checkmark after a delay
                            DispatchQueue.main.asyncAfter(deadline: .now() + 2) {
                                previousDeviceName = new
                            }
                        }
                    }

                    Button(role: .destructive) {
                        bleManager.disconnect()
                    } label: {
                        Text("Disconnect")
                    }
                } else {
                    Text("Not connected")
                        .foregroundColor(.secondary)
                }
            }

            // Device configuration section. The security-key screen has one
            // route, its tab, and the Bluetooth access PIN has its own screen
            // under Settings.
            Section("Device Configuration") {
                Button {
                    deviceName = bleManager.connectedDeviceName ?? ""
                    showingNameSheet = true
                } label: {
                    HStack {
                        Text("Change Device Name")
                        Spacer()
                        Image(systemName: "chevron.right")
                            .foregroundColor(.secondary)
                    }
                }
                .disabled(!bleManager.isConnected)
            }

            // The dongle's own light (only for a dongle that has the settings)
            StatusLightSection()

            // Sensitivity settings
            Section("Touch Mode") {
                VStack(alignment: .leading) {
                    HStack {
                        Text("Cursor Sensitivity")
                        Spacer()
                        Text(String(format: "%.1fx", touchpadSensitivity))
                            .foregroundColor(.secondary)
                    }
                    Slider(value: $touchpadSensitivity, in: 0.5...3.0, step: 0.1)
                }

                VStack(alignment: .leading) {
                    HStack {
                        Text("Scroll Sensitivity")
                        Spacer()
                        Text(String(format: "%.1fx", scrollSensitivity))
                            .foregroundColor(.secondary)
                    }
                    Slider(value: $scrollSensitivity, in: 0.5...3.0, step: 0.1)
                }
            }

            // Accelerometer settings
            Section("Tilt Mode") {
                VStack(alignment: .leading) {
                    HStack {
                        Text("Tilt Sensitivity")
                        Spacer()
                        Text(String(format: "%.1fx", accelerometerSensitivity))
                            .foregroundColor(.secondary)
                    }
                    Slider(value: $accelerometerSensitivity, in: 0.5...3.0, step: 0.1)
                }

                VStack(alignment: .leading) {
                    HStack {
                        Text("Dead Zone")
                        Spacer()
                        Text(String(format: "%.0f%%", accelerometerDeadZone * 100))
                            .foregroundColor(.secondary)
                    }
                    Slider(value: $accelerometerDeadZone, in: 0.01...0.1, step: 0.01)
                }
            }

            // Haptic settings
            Section("Feedback") {
                Toggle("Haptic Feedback", isOn: $hapticFeedback)
            }

            // About section
            Section("About") {
                LabeledContent("App Version", value: Self.bundleValue("CFBundleShortVersionString"))
                LabeledContent("Build", value: Self.bundleValue("CFBundleVersion"))

                Link("View on GitHub", destination: URL(string: "https://github.com/nathanabrewer/hid-hop-ios")!)
                // The bundled list is MPL-2.0; recipients of the app are told where its source is.
                Link("Uses the Public Suffix List (MPL 2.0)", destination: URL(string: "https://publicsuffix.org/")!)
            }
        }
        .navigationTitle("Dongle and remote")
        .navigationBarTitleDisplayMode(.inline)
        .sheet(isPresented: $showingNameSheet) {
            NavigationStack {
                Form {
                    Section {
                        TextField("Device Name", text: $deviceName)
                            .autocorrectionDisabled()
                    } footer: {
                        Text("Maximum 20 characters. This name will appear when scanning for devices.")
                    }
                }
                .navigationTitle("Change Device Name")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") {
                            showingNameSheet = false
                        }
                    }
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Save") {
                            let trimmedName = String(deviceName.prefix(20))
                            if !trimmedName.isEmpty {
                                bleManager.setDeviceName(trimmedName)
                            }
                            showingNameSheet = false
                        }
                        .disabled(deviceName.isEmpty)
                    }
                }
            }
            .presentationDetents([.medium])
        }
    }

    /// Version facts come from the built bundle, so they cannot drift from the
    /// build that is actually running.
    private static func bundleValue(_ key: String) -> String {
        Bundle.main.object(forInfoDictionaryKey: key) as? String ?? "Unknown"
    }
}

// MARK: - Bluetooth access PIN

/// The Bluetooth access PIN: the PIN a dongle asks a phone for before it takes
/// commands over Bluetooth. The app keeps three PINs apart by name everywhere:
/// this one, the security key PIN a browser asks for (FidoPinView), and the
/// planned phone approval PIN (AppPinSheet).
struct AccessPinView: View {
    @EnvironmentObject var bleManager: BLEManager
    @State private var changing = false
    #if targetEnvironment(simulator)
    @State private var confirmingRemoval = SimulatorShot.screen == "accessPinRemove"
    #else
    @State private var confirmingRemoval = false
    #endif

    var body: some View {
        Form {
            Section {
                Text("Your dongle asks a phone for this PIN before it takes typing, mouse or other commands over Bluetooth. Once a PIN has worked, this phone remembers it for that dongle, so you type it only once.")
                Text("It is not the security key PIN your browser asks for. That one is in the Security key section of Settings.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            if bleManager.isConnected && bleManager.isAuthenticated && bleManager.activeDongleHasFactoryPin() {
                Section {
                    Label("\(bleManager.connectedDeviceName ?? "This dongle") still has the factory PIN, which is the same on every new dongle. Change it to one of your own.",
                          systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                }
            }
            Section {
                Button("Change Bluetooth access PIN") { changing = true }
                Button("Remove Bluetooth access PIN", role: .destructive) { confirmingRemoval = true }
            } header: {
                Text(bleManager.isConnected ? (bleManager.connectedDeviceName ?? "Connected dongle") : "No dongle connected")
            } footer: {
                if !bleManager.isConnected {
                    Text("Connect your dongle to change or remove its Bluetooth access PIN.")
                }
            }
            .disabled(!bleManager.isConnected)
        }
        .navigationTitle("Bluetooth access PIN")
        .navigationBarTitleDisplayMode(.inline)
        .sheet(isPresented: $changing) {
            AccessPinSheet().environmentObject(bleManager)
        }
        // Removing the PIN leaves the dongle open to any phone that can
        // connect, so it is never a single tap. An alert rather than a
        // popover dialog, which can clip its own button on a long message.
        .alert("Remove the Bluetooth access PIN?", isPresented: $confirmingRemoval) {
            Button("Remove PIN", role: .destructive) {
                bleManager.clearPin()
                // The dongle no longer asks for one, so the saved copy has no use.
                bleManager.clearSavedPinForCurrentDevice()
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("The dongle will stop asking for a PIN. Any phone that can connect to it over Bluetooth could then type and move the mouse on the computer it is plugged into. This phone also forgets the PIN it saved.")
        }
    }
}

/// Choose a new Bluetooth access PIN for the active dongle.
struct AccessPinSheet: View {
    @EnvironmentObject var bleManager: BLEManager
    @Environment(\.dismiss) private var dismiss
    @State private var newPin = ""
    @State private var confirmPin = ""
    @State private var pinError: String?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    SecureField("New Bluetooth access PIN", text: $newPin)
                        .keyboardType(.numberPad)
                    SecureField("The same PIN again", text: $confirmPin)
                        .keyboardType(.numberPad)
                } footer: {
                    Text("4 to 8 digits. The dongle asks any phone for it before taking commands. This phone remembers it for this dongle.")
                }

                if let error = pinError {
                    Section {
                        Text(error)
                            .foregroundColor(.red)
                    }
                }
            }
            .navigationTitle("Bluetooth access PIN")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        if validateAndSetPin() { dismiss() }
                    }
                    .disabled(newPin.count < 4 || confirmPin.count < 4 || !bleManager.isConnected)
                }
            }
        }
        .presentationDetents([.medium])
    }

    private func validateAndSetPin() -> Bool {
        guard newPin.allSatisfy({ $0.isNumber }) else {
            pinError = "PIN must contain only numbers"
            return false
        }
        guard newPin.count >= 4 && newPin.count <= 8 else {
            pinError = "PIN must be 4-8 digits"
            return false
        }
        // The factory PIN is the same on every dongle, so choosing it again
        // would change nothing.
        guard newPin != BLEManager.factoryAccessPin else {
            pinError = "That is the factory PIN. Choose a different one."
            return false
        }
        guard newPin == confirmPin else {
            pinError = "PINs do not match"
            return false
        }
        // Set the PIN on the dongle and save it on this phone
        bleManager.setPin(newPin)
        bleManager.savePinForCurrentDevice(newPin)
        return true
    }
}

// MARK: - Status light

/// The dongle's status light: how bright, and whether it may blink or fade.
///
/// The section exists only for the connected, unlocked dongle that answered
/// the status light question itself (BLEManager.statusLights). The settings
/// are stored on the dongle, so the controls always show what it last
/// reported: a choice is sent at once, and the picker moves only when the
/// dongle says the change was made.
struct StatusLightSection: View {
    @EnvironmentObject var bleManager: BLEManager

    /// A change to Dark that is waiting for the person to confirm it.
    @State private var awaitingConfirmation: StatusLightSettings?
    @State private var sending = false
    @State private var problem: String?

    private var dongleID: UUID? {
        guard bleManager.isConnected, bleManager.isAuthenticated else { return nil }
        return bleManager.activeDongleID
    }

    var body: some View {
        if let dongleID, let reported = bleManager.statusLights[dongleID] {
            Section {
                Picker(StatusLightWording.modeLabel, selection: Binding(
                    get: { reported.mode },
                    set: { request(StatusLightSettings(mode: $0, reduceMotion: reported.reduceMotion),
                                   from: reported, dongle: dongleID) }
                )) {
                    ForEach(StatusLightMode.allCases) { mode in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(mode.title)
                            Text(mode.summary)
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                        .tag(mode)
                    }
                }
                .pickerStyle(.inline)
                .labelsHidden()

                Toggle(StatusLightWording.reduceMotionLabel, isOn: Binding(
                    get: { reported.reduceMotion },
                    set: { request(StatusLightSettings(mode: reported.mode, reduceMotion: $0),
                                   from: reported, dongle: dongleID) }
                ))
                .alert(StatusLightWording.darkConfirmTitle,
                       isPresented: Binding(get: { awaitingConfirmation != nil },
                                            set: { if !$0 { awaitingConfirmation = nil } }),
                       presenting: awaitingConfirmation) { wanted in
                    Button(StatusLightWording.darkConfirmButton, role: .destructive) {
                        apply(wanted, dongle: dongleID)
                    }
                    Button("Cancel", role: .cancel) {}
                } message: { _ in
                    Text(StatusLightWording.darkConfirmMessage)
                }

                if let problem {
                    Text(problem)
                        .foregroundColor(.red)
                }
            } header: {
                Text(StatusLightWording.sectionTitle)
            } footer: {
                Text(StatusLightWording.reduceMotionNote + "\n\n" + StatusLightWording.updateModeNote)
            }
            .disabled(sending)
        }
    }

    /// Send a change, or ask first when it would turn the light off entirely.
    private func request(_ wanted: StatusLightSettings, from reported: StatusLightSettings, dongle: UUID) {
        guard wanted != reported else { return }
        if reported.needsConfirmation(toChangeTo: wanted) {
            awaitingConfirmation = wanted
        } else {
            apply(wanted, dongle: dongle)
        }
    }

    private func apply(_ wanted: StatusLightSettings, dongle: UUID) {
        sending = true
        problem = nil
        bleManager.setStatusLight(dongle: dongle, to: wanted) { result in
            sending = false
            switch result {
            case .success(let outcome):
                problem = StatusLightWording.problem(outcome)
            case .failure:
                problem = StatusLightWording.noAnswer
            }
        }
    }
}

#Preview {
    SettingsView()
        .environmentObject(BLEManager())
}
