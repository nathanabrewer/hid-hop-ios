/*
 * HID-HOP - One-time codes that come from outside the vault:
 * a setup QR code scanned with the camera, and a code sent by text message.
 */

import AVFoundation
import HIDHopVault
import SwiftUI

// MARK: - Scanning a setup QR code

/// Scans the QR code a site shows when two-step sign-in is set up. The code
/// holds an `otpauth://` link with the secret that one-time codes are made
/// from; keeping it in the item is what lets the phone make the codes itself.
struct QRScannerSheet: View {
    @Environment(\.dismiss) private var dismiss
    /// Called with the link when a one-time-code QR is seen.
    let onFound: (String) -> Void
    @State private var problem: String?

    var body: some View {
        NavigationStack {
            ZStack {
                Color.black.ignoresSafeArea()
                if let problem {
                    VStack(spacing: 14) {
                        Image(systemName: "camera.fill").font(.system(size: 40)).foregroundStyle(.secondary)
                        Text(problem).multilineTextAlignment(.center).foregroundStyle(.white).padding(.horizontal, 30)
                    }
                } else {
                    QRCameraView(onText: { text in
                        // Other QR codes in view are ignored: only a one-time-code
                        // setup link counts, not text that happens to read as a secret.
                        guard TOTP.isSetupLink(text) else { return false }
                        onFound(text)
                        dismiss()
                        return true
                    }, onProblem: { problem = $0 })
                    .ignoresSafeArea()
                    VStack {
                        Spacer()
                        Text("Point the camera at the QR code on the site's two-step sign-in setup page.")
                            .font(.subheadline.weight(.medium)).foregroundStyle(.white).multilineTextAlignment(.center)
                            .padding(14)
                            .background(RoundedRectangle(cornerRadius: 12).fill(.black.opacity(0.6)))
                            .padding(24)
                    }
                }
            }
            .navigationTitle("Scan a code")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
            .toolbarBackground(.visible, for: .navigationBar)
        }
    }
}

private struct QRCameraView: UIViewControllerRepresentable {
    /// Returns true when the text was what we were looking for, which stops the camera.
    let onText: (String) -> Bool
    let onProblem: (String) -> Void

    func makeUIViewController(context: Context) -> QRCameraController {
        let controller = QRCameraController()
        controller.onText = onText
        controller.onProblem = onProblem
        return controller
    }

    func updateUIViewController(_ controller: QRCameraController, context: Context) {}
}

final class QRCameraController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var onText: ((String) -> Bool)?
    var onProblem: ((String) -> Void)?
    private let session = AVCaptureSession()
    private let queue = DispatchQueue(label: "com.brewer.hidhop.qr")
    private var preview: AVCaptureVideoPreviewLayer?
    private var done = false

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            start()
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                DispatchQueue.main.async {
                    if granted { self?.start() } else { self?.onProblem?("Camera access is off for HID-HOP. Turn it on in Settings, or paste the setup link instead.") }
                }
            }
        default:
            onProblem?("Camera access is off for HID-HOP. Turn it on in Settings, or paste the setup link instead.")
        }
    }

    private func start() {
        guard let camera = AVCaptureDevice.default(for: .video), let input = try? AVCaptureDeviceInput(device: camera),
              session.canAddInput(input) else {
            onProblem?("This device has no camera to scan with. Paste the setup link instead.")
            return
        }
        session.addInput(input)
        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { return }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        output.metadataObjectTypes = [.qr]
        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        layer.frame = view.bounds
        view.layer.addSublayer(layer)
        preview = layer
        queue.async { [session] in session.startRunning() }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        preview?.frame = view.bounds
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        queue.async { [session] in if session.isRunning { session.stopRunning() } }
    }

    func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection) {
        guard !done else { return }
        for object in objects {
            guard let text = (object as? AVMetadataMachineReadableCodeObject)?.stringValue else { continue }
            if onText?(text) == true {
                done = true
                queue.async { [session] in session.stopRunning() }
                return
            }
        }
    }
}

// MARK: - A code that came by text message

/// A field iOS recognises as a one-time-code field. An app cannot read
/// messages, but for a field like this iOS offers the code from a message
/// that just arrived, above the keyboard. One tap on that suggestion hands
/// the code to the app.
///
/// The code goes only into the code field the browser reports for `item`,
/// the login the page matched. It is typed on arrival only as the next step
/// of a sign-in the phone has just typed the password for; otherwise it waits
/// for the button. It is never kept: it is cleared when sent, when this field
/// goes away and when the app leaves the screen.
struct TextMessageCodeField: View {
    @EnvironmentObject var vault: VaultSession
    @Environment(\.scenePhase) private var scenePhase
    let item: VaultItem
    @State private var code = ""

    private var digits: String { code.filter { $0.isASCII && $0.isNumber } }
    private var valid: Bool { (4...8).contains(code.count) && digits.count == code.count }

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "message.fill").foregroundStyle(Color.hopCyan)
            TextField("Code texted for \(item.title)", text: $code)
                .textContentType(.oneTimeCode)
                .keyboardType(.numberPad)
                .font(.system(.body, design: .monospaced))
                .onChange(of: code) { old, _ in
                    // iOS puts a suggested code in all at once. A person
                    // types one digit at a time and then presses the button.
                    if old.isEmpty, valid, vault.codeMaySendOnArrival(for: item) { send() }
                }
            if !code.isEmpty {
                Button("Type it") { send() }
                    .buttonStyle(.borderedProminent).tint(.hopPurple)
                    .disabled(!valid || vault.typing != nil)
            }
        }
        .onDisappear { code = "" }
        .onChange(of: scenePhase) { _, phase in if phase != .active { code = "" } }
    }

    private func send() {
        guard valid else { return }
        let text = code
        code = ""
        vault.typeCode(text, for: item)
    }
}
