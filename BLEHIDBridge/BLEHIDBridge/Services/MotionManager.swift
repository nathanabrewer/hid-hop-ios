/*
 * HID-HOP - Motion Manager
 *
 * Handles CoreMotion for accelerometer-based mouse control.
 */

import Foundation
import CoreMotion
import Combine

class MotionManager: NSObject, ObservableObject {
    private let motionManager = CMMotionManager()

    // Published motion state
    @Published var isActive: Bool = false
    @Published var pitch: Double = 0  // Forward/back tilt (Y mouse movement)
    @Published var roll: Double = 0   // Left/right tilt (X mouse movement)

    // Calibration baseline (neutral position)
    private var calibrationPitch: Double = 0
    private var calibrationRoll: Double = 0

    // Settings
    private var deadZone: Double = 0.02  // ~1.2 degrees default

    // Update interval (60 Hz for smooth control)
    private let updateInterval: TimeInterval = 1.0 / 60.0

    override init() {
        super.init()
        motionManager.deviceMotionUpdateInterval = updateInterval
    }

    // MARK: - Motion Updates

    func startMotionUpdates() {
        guard motionManager.isDeviceMotionAvailable else {
            print("Device motion not available")
            return
        }

        guard !isActive else { return }

        motionManager.startDeviceMotionUpdates(
            using: .xArbitraryZVertical,
            to: .main
        ) { [weak self] motion, error in
            guard let self = self, let motion = motion, error == nil else { return }
            self.processMotion(motion)
        }

        DispatchQueue.main.async {
            self.isActive = true
        }
    }

    func stopMotionUpdates() {
        motionManager.stopDeviceMotionUpdates()

        DispatchQueue.main.async {
            self.isActive = false
            self.pitch = 0
            self.roll = 0
        }
    }

    // MARK: - Calibration

    /// Set current orientation as neutral (zero movement)
    func calibrate() {
        guard let motion = motionManager.deviceMotion else { return }
        calibrationPitch = motion.attitude.pitch
        calibrationRoll = motion.attitude.roll
    }

    /// Update dead zone threshold
    func setDeadZone(_ value: Double) {
        deadZone = value
    }

    // MARK: - Motion Processing

    private func processMotion(_ motion: CMDeviceMotion) {
        // Use attitude for smooth, drift-corrected orientation
        let attitude = motion.attitude

        // Apply calibration offset
        let adjustedPitch = attitude.pitch - calibrationPitch
        let adjustedRoll = attitude.roll - calibrationRoll

        // Apply dead zone
        let filteredPitch = abs(adjustedPitch) > deadZone ? adjustedPitch : 0
        let filteredRoll = abs(adjustedRoll) > deadZone ? adjustedRoll : 0

        DispatchQueue.main.async {
            self.pitch = filteredPitch
            self.roll = filteredRoll
        }
    }

    // MARK: - Mouse Delta Calculation

    /// Calculate mouse delta from current tilt
    /// - Parameter sensitivity: Multiplier for movement speed (1.0 = normal)
    /// - Returns: Tuple of (dx, dy) values for mouse movement
    func getMouseDelta(sensitivity: Double) -> (dx: Int16, dy: Int16) {
        // Convert radians to mouse units with sensitivity scaling
        // Typical comfortable tilt range: +/- 0.5 radians (~30 degrees)
        let scaleFactor = 15.0 * sensitivity

        // Roll controls X (left/right), Pitch controls Y (up/down)
        let rawDx = roll * scaleFactor
        let rawDy = pitch * scaleFactor

        // Clamp to Int16 range
        let dx = Int16(clamping: Int(rawDx))
        let dy = Int16(clamping: Int(rawDy))

        return (dx, dy)
    }

    /// Check if device motion is available
    var isDeviceMotionAvailable: Bool {
        motionManager.isDeviceMotionAvailable
    }

    deinit {
        stopMotionUpdates()
    }
}
