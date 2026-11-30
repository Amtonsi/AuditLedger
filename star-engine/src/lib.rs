use std::f64::consts::TAU;

mod plasma;

const ROTATION_PERIOD: f64 = 28.0;
const BREATH_PERIOD: f64 = 6.4;
const CORONA_PERIOD: f64 = 9.6;

fn wave(seconds: f64, period: f64, phase: f64) -> f64 {
    let turn = seconds.rem_euclid(period) / period;
    0.5 + 0.5 * (TAU * turn + phase).sin()
}

#[unsafe(no_mangle)]
pub extern "C" fn star_angle(seconds: f64) -> f64 {
    seconds.rem_euclid(ROTATION_PERIOD) / ROTATION_PERIOD
}

#[unsafe(no_mangle)]
pub extern "C" fn star_scale(seconds: f64) -> f64 {
    0.97 + 0.08 * wave(seconds, BREATH_PERIOD, -1.0)
}

#[unsafe(no_mangle)]
pub extern "C" fn star_brightness(seconds: f64) -> f64 {
    let pulse = 0.76 * wave(seconds, BREATH_PERIOD, -1.0)
        + 0.24 * wave(seconds, CORONA_PERIOD, 0.6);
    0.94 + 0.34 * pulse
}

#[unsafe(no_mangle)]
pub extern "C" fn star_halo(seconds: f64) -> f64 {
    let pulse = 0.65 * wave(seconds, BREATH_PERIOD, -1.5)
        + 0.35 * wave(seconds, CORONA_PERIOD, -0.4);
    0.25 + 0.54 * pulse
}

#[unsafe(no_mangle)]
pub extern "C" fn star_recoil(seconds: f64, delay: f64) -> f64 {
    let progress = (seconds - delay).rem_euclid(5.6) / 0.86;
    if progress >= 1.0 {
        return 0.0;
    }
    (TAU * 1.35 * progress).sin() * (1.0 - progress).powi(2)
}

#[unsafe(no_mangle)]
pub extern "C" fn star_pitch(seconds: f64) -> f64 {
    0.48 * (TAU * seconds / 13.0).sin()
        + 0.30 * (TAU * seconds / 8.4).cos()
        + 0.48 * star_recoil(seconds, 1.64)
}

#[unsafe(no_mangle)]
pub extern "C" fn star_yaw(seconds: f64) -> f64 {
    let turn = seconds.rem_euclid(17.0) / 17.0;
    0.46 + TAU * turn - 0.56 * star_recoil(seconds, 1.54)
}

#[unsafe(no_mangle)]
pub extern "C" fn star_contract(progress: f64) -> f64 {
    0.014 + 0.986 * (1.0 - progress.clamp(0.0, 1.0)).powi(3)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotation_completes_a_turn_without_changing_speed() {
        assert_eq!(star_angle(0.0), 0.0);
        assert_eq!(star_angle(7.0), 0.25);
        assert_eq!(star_angle(21.0), 0.75);
        assert_eq!(star_angle(28.0), 0.0);
        assert_eq!(star_angle(28_007.0), 0.25);
    }

    #[test]
    fn ejection_has_a_sharp_kick_and_a_smaller_rebound() {
        assert_eq!(star_recoil(0.8, 0.8), 0.0);
        let kick = star_recoil(0.94, 0.8);
        let rebound = star_recoil(1.22, 0.8);
        assert!(kick > 0.6);
        assert!(rebound < -0.1 && -rebound < kick);
        assert_eq!(star_recoil(1.8, 0.8), 0.0);
        assert!((star_recoil(6.54, 0.8) - kick).abs() < 1e-12);
    }

    #[test]
    fn contraction_reaches_a_point_without_reversing() {
        assert_eq!(star_contract(-0.1), 1.0);
        assert_eq!(star_contract(1.0), 0.014);
        assert_eq!(star_contract(1.1), 0.014);
        for step in 1..=100 {
            let current = f64::from(step) / 100.0;
            assert!(star_contract(current) < star_contract(current - 0.01));
        }
    }

    #[test]
    fn light_halo_and_scale_keep_pulsing_over_multiple_cycles() {
        let signals: [(fn(f64) -> f64, f64, f64, f64); 3] = [
            (|time| star_scale(time), 0.97, 1.05, 0.07),
            (|time| star_brightness(time), 0.94, 1.28, 0.26),
            (|time| star_halo(time), 0.25, 0.79, 0.40),
        ];
        for (signal, lower, upper, expected_swing) in signals {
            let mut min = f64::INFINITY;
            let mut max = f64::NEG_INFINITY;
            for frame in 0..960 {
                let time = f64::from(frame) / 50.0;
                let value = signal(time);
                assert!((lower..=upper + 1e-12).contains(&value));
                assert!((value - signal(time + 19.2)).abs() < 1e-12);
                min = min.min(value);
                max = max.max(value);
            }
            assert!(max - min > expected_swing);
        }
    }
}
