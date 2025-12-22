/*
 * HID-HOP - Accelerometer Pad View
 *
 * Tilt-based mouse control with gesture recognition for clicks and drag.
 */

import SwiftUI
import UIKit

// MARK: - Main Accelerometer Pad View

struct AccelerometerPadView: View {
    @EnvironmentObject var bleManager: BLEManager
    @EnvironmentObject var motionManager: MotionManager

    @AppStorage("accelerometerSensitivity") private var sensitivity: Double = 1.0
    @AppStorage("accelerometerDeadZone") private var deadZone: Double = 0.02
    @AppStorage("hapticFeedback") private var hapticFeedback: Bool = true

    @State private var isDragging = false
    @State private var motionUpdateTimer: Timer?

    // Haptics
    private let hapticLight = UIImpactFeedbackGenerator(style: .light)
    private let hapticMedium = UIImpactFeedbackGenerator(style: .medium)

    var body: some View {
        VStack(spacing: 12) {
            // Tilt visualization and touch area
            AccelerometerTouchArea(
                isDragging: $isDragging,
                pitch: motionManager.pitch,
                roll: motionManager.roll,
                onTap: handleTap,
                onDoubleTap: handleDoubleTap,
                onTwoFingerTap: handleRightClick,
                onDragStart: handleDragStart,
                onDragEnd: handleDragEnd
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            // Bottom control bar
            HStack(spacing: 12) {
                // Calibrate button
                Button(action: calibrate) {
                    VStack(spacing: 4) {
                        Image(systemName: "scope")
                            .font(.system(size: 20, weight: .semibold))
                        Text("Zero")
                            .font(.system(size: 10, weight: .medium, design: .rounded))
                    }
                    .frame(width: 56, height: 56)
                    .background(Color.hopCyan.opacity(0.2))
                    .foregroundColor(.hopCyan)
                    .cornerRadius(12)
                }

                // Drag button (hold to drag)
                DragButton(
                    isDragging: $isDragging,
                    onDragStart: handleDragStart,
                    onDragEnd: handleDragEnd
                )
                .frame(maxWidth: .infinity, maxHeight: 56)

                // Left/Right click buttons
                HStack(spacing: 8) {
                    ClickButton(label: "L", color: .hopPurple) {
                        handleTap()
                    }
                    .frame(width: 56, height: 56)

                    ClickButton(label: "R", color: .hopPink) {
                        handleRightClick()
                    }
                    .frame(width: 56, height: 56)
                }
            }
            .padding(.horizontal, 8)
            .padding(.bottom, 8)
        }
        .onAppear {
            startMotionTracking()
        }
        .onDisappear {
            stopMotionTracking()
        }
        .onChange(of: deadZone) { _, newValue in
            motionManager.setDeadZone(newValue)
        }
    }

    // MARK: - Motion Tracking

    private func startMotionTracking() {
        motionManager.setDeadZone(deadZone)
        motionManager.startMotionUpdates()

        // Auto-calibrate after a short delay
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
            motionManager.calibrate()
        }

        // Start timer to send mouse movements
        motionUpdateTimer = Timer.scheduledTimer(
            withTimeInterval: 1.0 / 60.0,
            repeats: true
        ) { _ in
            sendMotionUpdate()
        }
    }

    private func stopMotionTracking() {
        motionUpdateTimer?.invalidate()
        motionUpdateTimer = nil
        motionManager.stopMotionUpdates()

        if isDragging {
            handleDragEnd()
        }
    }

    private func sendMotionUpdate() {
        let (dx, dy) = motionManager.getMouseDelta(sensitivity: sensitivity)

        // Only send if there's actual movement
        if dx != 0 || dy != 0 {
            bleManager.sendMouseMove(dx: dx, dy: dy)
        }
    }

    private func calibrate() {
        if hapticFeedback {
            hapticMedium.impactOccurred()
        }
        motionManager.calibrate()
    }

    // MARK: - Click Handlers

    private func handleTap() {
        if hapticFeedback {
            hapticLight.impactOccurred()
        }
        bleManager.sendMouseClick(button: .left)
    }

    private func handleDoubleTap() {
        if hapticFeedback {
            hapticMedium.impactOccurred()
        }
        // Send two clicks for double-click
        bleManager.sendMouseClick(button: .left)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.05) {
            self.bleManager.sendMouseClick(button: .left)
        }
    }

    private func handleRightClick() {
        if hapticFeedback {
            hapticMedium.impactOccurred()
        }
        bleManager.sendMouseClick(button: .right)
    }

    // MARK: - Drag Handlers

    private func handleDragStart() {
        guard !isDragging else { return }
        isDragging = true
        if hapticFeedback {
            hapticMedium.impactOccurred()
        }
        bleManager.sendDragStart()
    }

    private func handleDragEnd() {
        guard isDragging else { return }
        isDragging = false
        if hapticFeedback {
            hapticLight.impactOccurred()
        }
        bleManager.sendDragEnd()
    }
}

// MARK: - Accelerometer Touch Area (UIViewRepresentable)

struct AccelerometerTouchArea: UIViewRepresentable {
    @Binding var isDragging: Bool
    let pitch: Double
    let roll: Double

    let onTap: () -> Void
    let onDoubleTap: () -> Void
    let onTwoFingerTap: () -> Void
    let onDragStart: () -> Void
    let onDragEnd: () -> Void

    func makeUIView(context: Context) -> AccelerometerTouchUIView {
        let view = AccelerometerTouchUIView()
        view.coordinator = context.coordinator
        return view
    }

    func updateUIView(_ uiView: AccelerometerTouchUIView, context: Context) {
        uiView.updateTilt(pitch: pitch, roll: roll)
        uiView.isDragging = isDragging
        uiView.setNeedsDisplay()
    }

    func makeCoordinator() -> Coordinator {
        Coordinator(self)
    }

    class Coordinator {
        var parent: AccelerometerTouchArea

        init(_ parent: AccelerometerTouchArea) {
            self.parent = parent
        }
    }
}

// MARK: - Accelerometer Touch UIView

class AccelerometerTouchUIView: UIView {
    weak var coordinator: AccelerometerTouchArea.Coordinator?

    var isDragging = false
    private var currentPitch: Double = 0
    private var currentRoll: Double = 0

    // Double-tap-hold detection
    private var lastTapTime: Date?
    private var lastTapLocation: CGPoint?
    private var touchDownTime: Date?
    private var isDoubleTapHold = false
    private var holdCheckTimer: Timer?

    private let doubleTapWindow: TimeInterval = 0.35
    private let holdThreshold: TimeInterval = 0.25
    private let tapProximity: CGFloat = 60
    private let maxTapDuration: TimeInterval = 0.5

    override init(frame: CGRect) {
        super.init(frame: frame)
        setup()
    }

    required init?(coder: NSCoder) {
        super.init(coder: coder)
        setup()
    }

    private func setup() {
        backgroundColor = .clear
        isMultipleTouchEnabled = true
    }

    func updateTilt(pitch: Double, roll: Double) {
        currentPitch = pitch
        currentRoll = roll
    }

    // MARK: - Drawing

    override func draw(_ rect: CGRect) {
        guard let context = UIGraphicsGetCurrentContext() else { return }

        let path = UIBezierPath(roundedRect: bounds.insetBy(dx: 2, dy: 2), cornerRadius: 20)

        // Gradient background
        context.saveGState()
        path.addClip()

        let colors = [UIColor.systemGray5.cgColor, UIColor.systemGray6.cgColor]
        if let gradient = CGGradient(
            colorsSpace: CGColorSpaceCreateDeviceRGB(),
            colors: colors as CFArray,
            locations: [0, 1]
        ) {
            context.drawLinearGradient(
                gradient,
                start: .zero,
                end: CGPoint(x: bounds.width, y: bounds.height),
                options: []
            )
        }
        context.restoreGState()

        // Border
        let borderColor: UIColor = isDragging ? .systemOrange : UIColor(Color.hopPurple).withAlphaComponent(0.4)
        borderColor.setStroke()
        path.lineWidth = isDragging ? 3 : 1.5
        path.stroke()

        // Draw tilt indicator
        drawTiltIndicator(in: context)

        // Instructions text
        drawInstructions()
    }

    private func drawTiltIndicator(in context: CGContext) {
        let centerX = bounds.midX
        let centerY = bounds.midY - 30
        let maxOffset: CGFloat = 50

        // Map tilt to indicator position
        let offsetX = CGFloat(currentRoll) * maxOffset * 4
        let offsetY = CGFloat(currentPitch) * maxOffset * 4

        // Clamp to visible area
        let clampedX = max(-maxOffset, min(maxOffset, offsetX))
        let clampedY = max(-maxOffset, min(maxOffset, offsetY))

        // Draw outer reference circle
        context.setStrokeColor(UIColor(Color.hopPurple).withAlphaComponent(0.2).cgColor)
        context.setLineWidth(2)
        context.strokeEllipse(in: CGRect(
            x: centerX - maxOffset,
            y: centerY - maxOffset,
            width: maxOffset * 2,
            height: maxOffset * 2
        ))

        // Draw crosshair
        context.setStrokeColor(UIColor(Color.hopPurple).withAlphaComponent(0.15).cgColor)
        context.setLineWidth(1)
        context.move(to: CGPoint(x: centerX - maxOffset, y: centerY))
        context.addLine(to: CGPoint(x: centerX + maxOffset, y: centerY))
        context.move(to: CGPoint(x: centerX, y: centerY - maxOffset))
        context.addLine(to: CGPoint(x: centerX, y: centerY + maxOffset))
        context.strokePath()

        // Draw current position indicator
        let indicatorRadius: CGFloat = 14
        let indicatorColor = isDragging ? UIColor.systemOrange : UIColor(Color.hopCyan)
        context.setFillColor(indicatorColor.cgColor)
        context.fillEllipse(in: CGRect(
            x: centerX + clampedX - indicatorRadius,
            y: centerY + clampedY - indicatorRadius,
            width: indicatorRadius * 2,
            height: indicatorRadius * 2
        ))

        // Inner highlight
        context.setFillColor(UIColor.white.withAlphaComponent(0.4).cgColor)
        context.fillEllipse(in: CGRect(
            x: centerX + clampedX - indicatorRadius / 2,
            y: centerY + clampedY - indicatorRadius / 2 - 2,
            width: indicatorRadius,
            height: indicatorRadius / 2
        ))
    }

    private func drawInstructions() {
        let paragraphStyle = NSMutableParagraphStyle()
        paragraphStyle.alignment = .center

        let attrs: [NSAttributedString.Key: Any] = [
            .font: UIFont.systemFont(ofSize: 13, weight: .medium),
            .foregroundColor: UIColor.secondaryLabel,
            .paragraphStyle: paragraphStyle
        ]

        let text = isDragging ? "Tilt to drag \u{2022} Release to drop" : "Tilt to move \u{2022} Tap to click"
        let textSize = text.size(withAttributes: attrs)
        text.draw(
            at: CGPoint(x: (bounds.width - textSize.width) / 2, y: bounds.height - 50),
            withAttributes: attrs
        )
    }

    // MARK: - Touch Handling

    override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent?) {
        guard let touch = touches.first else { return }
        let allTouches = event?.allTouches ?? touches

        // Two-finger tap detection starts
        if allTouches.count == 2 {
            return
        }

        let location = touch.location(in: self)
        touchDownTime = Date()

        // Check for potential double-tap-hold
        if let lastTap = lastTapTime,
           let lastLoc = lastTapLocation,
           Date().timeIntervalSince(lastTap) < doubleTapWindow,
           hypot(location.x - lastLoc.x, location.y - lastLoc.y) < tapProximity {
            isDoubleTapHold = true

            // Start timer to check for hold
            holdCheckTimer?.invalidate()
            holdCheckTimer = Timer.scheduledTimer(withTimeInterval: holdThreshold, repeats: false) { [weak self] _ in
                guard let self = self, self.isDoubleTapHold else { return }
                // User held long enough - start drag
                DispatchQueue.main.async {
                    self.coordinator?.parent.onDragStart()
                }
            }
        }
    }

    override func touchesEnded(_ touches: Set<UITouch>, with event: UIEvent?) {
        holdCheckTimer?.invalidate()
        holdCheckTimer = nil

        let allTouches = event?.allTouches ?? touches

        // Two-finger tap = right click
        if allTouches.count == 2 {
            DispatchQueue.main.async {
                self.coordinator?.parent.onTwoFingerTap()
            }
            resetState()
            return
        }

        guard let touch = touches.first,
              let downTime = touchDownTime else {
            resetState()
            return
        }

        let location = touch.location(in: self)
        let holdDuration = Date().timeIntervalSince(downTime)

        // End double-tap-hold drag
        if isDragging {
            DispatchQueue.main.async {
                self.coordinator?.parent.onDragEnd()
            }
            resetState()
            return
        }

        // Tap handling - register any non-drag touch as a tap
        // Check for double-tap first
        if holdDuration < maxTapDuration,
           let lastTap = lastTapTime,
           let lastLoc = lastTapLocation,
           Date().timeIntervalSince(lastTap) < doubleTapWindow,
           hypot(location.x - lastLoc.x, location.y - lastLoc.y) < tapProximity {
            // Double tap
            DispatchQueue.main.async {
                self.coordinator?.parent.onDoubleTap()
            }
            lastTapTime = nil
            lastTapLocation = nil
        } else if holdDuration < maxTapDuration {
            // Single tap (short press)
            DispatchQueue.main.async {
                self.coordinator?.parent.onTap()
            }
            lastTapTime = Date()
            lastTapLocation = location
        }
        // Note: Longer holds without drag are ignored (user was probably thinking)

        resetState()
    }

    override func touchesCancelled(_ touches: Set<UITouch>, with event: UIEvent?) {
        holdCheckTimer?.invalidate()
        holdCheckTimer = nil

        if isDragging {
            DispatchQueue.main.async {
                self.coordinator?.parent.onDragEnd()
            }
        }
        resetState()
    }

    private func resetState() {
        touchDownTime = nil
        isDoubleTapHold = false
    }
}

// MARK: - Drag Button

struct DragButton: View {
    @Binding var isDragging: Bool
    let onDragStart: () -> Void
    let onDragEnd: () -> Void

    @GestureState private var isPressed = false
    @State private var isHolding = false

    var body: some View {
        Text(isDragging ? "DRAGGING" : "Hold to Drag")
            .font(.system(size: 16, weight: .bold, design: .rounded))
            .frame(maxWidth: .infinity)
            .frame(height: 56)
            .background(
                RoundedRectangle(cornerRadius: 12)
                    .fill(isDragging ? Color.orange : Color.hopPurple.opacity(0.2))
            )
            .foregroundColor(isDragging ? .white : .hopPurple)
            .scaleEffect(isPressed ? 0.96 : 1.0)
            .animation(.easeInOut(duration: 0.1), value: isPressed)
            .gesture(
                DragGesture(minimumDistance: 0)
                    .updating($isPressed) { _, state, _ in
                        state = true
                    }
                    .onChanged { _ in
                        if !isHolding && !isDragging {
                            isHolding = true
                            onDragStart()
                        }
                    }
                    .onEnded { _ in
                        if isHolding {
                            isHolding = false
                            onDragEnd()
                        }
                    }
            )
    }
}

// MARK: - Click Button

struct ClickButton: View {
    let label: String
    let color: Color
    let action: () -> Void

    @State private var isPressed = false

    var body: some View {
        Text(label)
            .font(.system(size: 20, weight: .bold, design: .rounded))
            .frame(width: 56, height: 56)
            .background(
                RoundedRectangle(cornerRadius: 12)
                    .fill(color.opacity(isPressed ? 0.4 : 0.2))
            )
            .foregroundColor(color)
            .scaleEffect(isPressed ? 0.92 : 1.0)
            .animation(.easeInOut(duration: 0.1), value: isPressed)
            .gesture(
                DragGesture(minimumDistance: 0)
                    .onChanged { _ in
                        if !isPressed {
                            isPressed = true
                        }
                    }
                    .onEnded { _ in
                        isPressed = false
                        action()
                    }
            )
    }
}

// MARK: - Preview

#Preview {
    AccelerometerPadView()
        .environmentObject(BLEManager())
        .environmentObject(MotionManager())
}
