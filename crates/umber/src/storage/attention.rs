//! Finds what somebody would look at in a picture, as libvips does for imgproxy: edges, skin, and red.

use image::RgbaImage;

/// The picture is looked at in this size, whatever its shape.
pub const SIDE: u32 = 32;
const N: usize = SIDE as usize;

/// Where that is, as a part of each side; `kept` is how much of each will be left around it.
pub fn centre(small: &RgbaImage, kept: (f64, f64)) -> (f64, f64) {
    let colours: Vec<[f64; 3]> = small.pixels().map(|pixel| xyz(pixel.0)).collect();
    let at = |x: usize, y: usize| colours[y.min(N - 1) * N + x.min(N - 1)][1];
    let score = |index: usize| {
        let (x, y) = (index % N, index / N);
        let around =
            at(x + 1, y) + at(x.saturating_sub(1), y) + at(x, y + 1) + at(x, y.saturating_sub(1));
        let edge = 5.0 * (4.0 * at(x, y) - around).abs();
        let colour = colours[index];
        // The dark has neither.
        if colour[1] > 5.0 { edge + skin(colour) + red(colour) } else { edge }
    };
    let scores = (0..N * N).map(score).collect();
    let sigma = f64::from(SIDE) * kept.0.hypot(kept.1) / 10.0;
    let blurred = blur(scores, sigma.max(1.0));
    let (mut most, mut found) = (f64::MIN, 0);
    for (index, score) in blurred.into_iter().enumerate() {
        if score > most {
            (most, found) = (score, index);
        }
    }
    let part = |cell: usize| cell as f64 / N as f64;
    (part(found % N), part(found / N))
}

/// CIE XYZ up to 100, darker for being transparent.
fn xyz([red, green, blue, alpha]: [u8; 4]) -> [f64; 3] {
    let linear = |value: u8| {
        let value = f64::from(value) * f64::from(alpha) / (255.0 * 255.0);
        if value <= 0.04045 { value / 12.92 } else { ((value + 0.055) / 1.055).powf(2.4) }
    };
    let (red, green, blue) = (linear(red), linear(green), linear(blue));
    [
        100.0 * (0.4124 * red + 0.3576 * green + 0.1805 * blue),
        100.0 * (0.2126 * red + 0.7152 * green + 0.0722 * blue),
        100.0 * (0.0193 * red + 0.1192 * green + 0.9505 * blue),
    ]
}

fn skin(colour: [f64; 3]) -> f64 {
    const SKIN: [f64; 3] = [0.78, 0.57, 0.44];
    let length = |of: [f64; 3]| of.iter().map(|part| part * part).sum::<f64>().sqrt();
    let whole = length(colour);
    let away = length([0, 1, 2].map(|band| colour[band] / whole - SKIN[band]));
    100.0 - 100.0 * away
}

/// CIE Lab's `a`.
fn red([x, y, _]: [f64; 3]) -> f64 {
    let curve = |value: f64| {
        if value > 0.008856 { value.cbrt() } else { 7.787 * value + 16.0 / 116.0 }
    };
    500.0 * (curve(x / 95.047) - curve(y / 100.0))
}

fn blur(scores: Vec<f64>, sigma: f64) -> Vec<f64> {
    let weight = |away: usize| (-((away * away) as f64) / (2.0 * sigma * sigma)).exp();
    // What counts for less is left out.
    let reach = (1..N).take_while(|away| weight(*away) >= 0.2).last().unwrap_or(0);
    let along = |scores: Vec<f64>, step: usize| -> Vec<f64> {
        let blurred = |index: usize| {
            let (place, first) = (index / step % N, index - index / step % N * step);
            let at = |place: usize| scores[first + place.min(N - 1) * step];
            let sides = (1..=reach)
                .map(|away| weight(away) * (at(place + away) + at(place.saturating_sub(away))));
            at(place) + sides.sum::<f64>()
        };
        (0..N * N).map(blurred).collect()
    };
    along(along(scores, 1), N)
}
