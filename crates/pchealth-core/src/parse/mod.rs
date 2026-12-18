//! Pure parsers for system tool output. They are compiled on every platform so
//! the tests for all three operating systems run everywhere.

pub mod drivers;
pub mod linux;
pub mod macos;
pub mod windows;

/// Battery health as full-charge capacity over design capacity, capped at 100.
pub fn battery_health(full: Option<f64>, design: Option<f64>) -> Option<f32> {
    match (full, design) {
        (Some(f), Some(d)) if f > 0.0 && d > 0.0 => Some(((f / d) * 100.0).min(100.0) as f32),
        _ => None,
    }
}
