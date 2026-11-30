use std::cell::RefCell;
use std::f32::consts::{FRAC_PI_2, TAU};

const PARTICLE_COUNT: usize = 5_600;
const FLOATS_PER_PARTICLE: usize = 7;

#[derive(Clone, Copy)]
struct Stream {
    latitude: f32,
    longitude: f32,
    curl: f32,
    tint: f32,
}

struct Particle {
    stream: Stream,
    age: f32,
    lifetime: f32,
    offset: f32,
    dust: bool,
    spark: bool,
}

struct Plasma {
    particles: Vec<Particle>,
    vertices: Vec<f32>,
    random: Random,
    phase: f32,
}

struct Random(u32);

impl Random {
    fn next(&mut self) -> f32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        (self.0 >> 8) as f32 / 16_777_216.0
    }
}

impl Plasma {
    fn new() -> Self {
        let mut random = Random(0x73f8_10ac);
        let streams: Vec<_> = (0..36)
            .map(|_| Stream {
                latitude: (2.0 * random.next() - 1.0).asin(),
                longitude: TAU * random.next(),
                curl: 0.95 * (2.0 * random.next() - 1.0),
                tint: random.next(),
            })
            .collect();
        let particles = (0..PARTICLE_COUNT)
            .map(|index| {
                let lifetime = 3.1 + 6.0 * random.next();
                Particle {
                    stream: streams[index % streams.len()],
                    age: lifetime * random.next(),
                    lifetime,
                    offset: 2.0 * random.next() - 1.0,
                    dust: index % 4 == 0,
                    spark: index % 19 == 0,
                }
            })
            .collect();
        Self {
            particles,
            vertices: vec![0.0; PARTICLE_COUNT * FLOATS_PER_PARTICLE],
            random,
            phase: 0.0,
        }
    }

    fn advance(&mut self, seconds: f32) {
        let delta = seconds.clamp(0.0, 0.05);
        self.phase = (self.phase + delta * 0.36).rem_euclid(TAU);
        for (particle, vertex) in self
            .particles
            .iter_mut()
            .zip(self.vertices.chunks_exact_mut(FLOATS_PER_PARTICLE))
        {
            particle.age += delta;
            if particle.age >= particle.lifetime {
                particle.age -= particle.lifetime;
                particle.lifetime = 3.1 + 6.0 * self.random.next();
                particle.offset = 2.0 * self.random.next() - 1.0;
            }
            let progress = particle.age / particle.lifetime;
            let heat = 1.0 - progress;
            let stream = particle.stream;
            let ripple = self.phase + stream.longitude + 6.0 * progress;
            let thickness = if particle.dust { 0.32 } else { 0.07 };
            let latitude = stream.latitude
                + 0.17 * (ripple + stream.curl).sin()
                + particle.offset * thickness;
            let longitude = stream.longitude
                + progress * stream.curl
                + 0.18 * ripple.cos()
                + particle.offset * thickness;
            let radius = 0.08
                + (0.75 + 0.12 * stream.curl) * progress.sqrt()
                + 0.035 * ripple.sin()
                + 0.09 * particle.offset;
            let (sin_lat, cos_lat) = latitude.sin_cos();
            let (sin_long, cos_long) = longitude.sin_cos();
            let fade = (FRAC_PI_2 * (2.0 * progress).min(1.0)).sin() * heat.sqrt();
            let (size, intensity, travel) = if particle.spark {
                (2.2 + 1.6 * heat, 0.75, 1.13)
            } else if particle.dust {
                (15.0 + 13.0 * progress, 0.105, 1.0)
            } else {
                (4.8 + 3.8 * progress, 0.30, 1.0)
            };
            vertex.copy_from_slice(&[
                travel * radius * cos_lat * cos_long,
                travel * 0.94 * radius * cos_lat * sin_long,
                travel * radius * sin_lat,
                stream.tint,
                intensity * fade,
                size,
                heat,
            ]);
        }
    }
}

thread_local! {
    static PLASMA: RefCell<Plasma> = RefCell::new(Plasma::new());
}

#[unsafe(no_mangle)]
pub extern "C" fn star_particle_count() -> usize {
    PARTICLE_COUNT
}

#[unsafe(no_mangle)]
pub extern "C" fn star_particles(delta_seconds: f32) -> *const f32 {
    PLASMA.with_borrow_mut(|plasma| {
        plasma.advance(delta_seconds);
        plasma.vertices.as_ptr()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn particles_move_in_depth_and_reignite_after_cooling() {
        let mut plasma = Plasma::new();
        plasma.advance(0.0);
        let first_position = plasma.vertices[..3].to_vec();
        plasma.advance(0.04);
        assert_ne!(&plasma.vertices[..3], first_position);
        assert_ne!(plasma.vertices[2], first_position[2]);

        plasma.particles[0].age = plasma.particles[0].lifetime - 0.01;
        plasma.advance(0.04);
        assert!((0.0..0.05).contains(&plasma.particles[0].age));
        assert!(plasma.vertices[6] > 0.98);
        assert!(plasma.vertices.iter().all(|value| value.is_finite()));
    }
}
