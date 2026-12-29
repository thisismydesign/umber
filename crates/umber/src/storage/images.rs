//! Pictures made smaller on the way out, sized and named as imgproxy does behind storage-api.
//!
//! An upload may be made to cost far more to open than to send, and may lie about it. So its header is read first, an
//! image waits for its share of a fixed amount of memory, nothing in it may ask for more than its header said, and
//! only pure Rust decodes it.

use std::fs::File;
use std::io::{BufReader, Cursor, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use fast_image_resize::images::Image;
use fast_image_resize::{PixelType, ResizeOptions, Resizer};
use futures_util::StreamExt;
use image::codecs::gif::{GifDecoder, GifEncoder, Repeat};
use image::codecs::png::PngEncoder;
use image::metadata::Orientation;
use image::{
    AnimationDecoder, DynamicImage, Frame, ImageDecoder, ImageFormat, ImageReader, Limits,
    RgbImage, RgbaImage,
};
use image_webp::WebPDecoder;
use jpeg_encoder::{ColorType, Encoder as JpegEncoder};
use moxcms::{ColorProfile, DataColorSpace, Layout, TransformOptions};
use ravif::RGBA8;
use serde_json::Value;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::io::ReaderStream;
use uuid::Uuid;

use super::attention;
use super::error::StorageError;

pub const MAX_FILE: u64 = 25_000_000;
const MAX_PIXELS: u64 = 50_000_000;
const MAX_FRAMES: usize = 60;
/// What a caller may ask for.
const MAX_SIDE: u32 = 2000;
/// What an image keeps of a side nobody asked about.
const MAX_WIDTH: u32 = 3000;
const MAX_HEIGHT: u32 = 8192;
/// MiB, for every image being worked on together.
const MEMORY: u32 = 512;
/// Bytes for what comes beside the pixels: a colour profile, a row, a small frame that leaves a smaller screen.
const BESIDE: u64 = 16 << 20;
/// What a byte of a lossless WebP may come to in code tables, however small the image. Measured at 182.
const TABLES: u64 = 185;
/// Bytes to a pixel that goes out, for its encoder and what that has written so far: measured at 32 as WebP with
/// transparency, 25 without, 43 as AVIF, and 11 in the other formats.
const TO_AVIF: u64 = 48;
const TO_CLEAR_WEBP: u64 = 36;
const TO_WEBP: u64 = 28;
const TO_OTHERS: u64 = 12;
/// More than this waits for its reader on disk.
const HELD: usize = 256 * 1024;
/// MiB of disk, for all that wait there together.
const WAITING: usize = 1024;
const QUALITY: u8 = 80;
/// Comes to about as many bytes as imgproxy's own usual one.
const AVIF_QUALITY: u8 = 63;
/// Of what goes out: larger, it would keep all others waiting for seconds.
const AVIF_PIXELS: u64 = 5_000_000;
/// The fastest there is: somebody waits for it.
const AVIF_SPEED: u8 = 10;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
enum Fit {
    #[default]
    Cover,
    Contain,
    Fill,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
enum Format {
    /// WebP for whoever takes it, or else the source's.
    #[default]
    Accepted,
    Origin,
    Webp,
    Avif,
}

/// Which part to keep of an image that is cut.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Gravity {
    name: &'static str,
    /// From there: a part of the side, or pixels from one on.
    offset: (Option<f64>, Option<f64>),
}

const GRAVITIES: [&str; 11] =
    ["no", "so", "ea", "we", "noea", "nowe", "soea", "sowe", "ce", "sm", "fp"];

impl Gravity {
    fn read(
        place: &str,
        name: &str,
        offset: (Option<f64>, Option<f64>),
    ) -> Result<Self, StorageError> {
        let one_of = format!("{place}/gravity must be equal to one of the allowed values");
        let name = GRAVITIES.into_iter().find(|known| *known == name);
        let name = name.ok_or_else(|| StorageError::invalid(one_of))?;
        if name == "fp" {
            for (field, value) in [("x_offset", offset.0), ("y_offset", offset.1)] {
                let problem = match value {
                    None => format!("{place} must have required property '{field}'"),
                    Some(value) if value < 0.0 => format!("{place}/{field} must be >= 0"),
                    Some(value) if value > 1.0 => format!("{place}/{field} must be <= 1"),
                    Some(_) => continue,
                };
                return Err(StorageError::invalid(problem));
            }
        }
        Ok(Self { name, offset })
    }

    /// In imgproxy's words.
    fn step(self) -> String {
        match (self.name, self.offset) {
            // It looks for itself.
            ("sm", _) | (_, (None, None)) => format!("gravity:{}", self.name),
            (name, (x, y)) => {
                format!("gravity:{name}:{}:{}", x.unwrap_or_default(), y.unwrap_or_default())
            }
        }
    }

    /// Where the `kept` part of an image of `whole` begins, both as they are when it has its new size.
    fn start(self, whole: (f64, f64), kept: (f64, f64)) -> (f64, f64) {
        let has = |side: &str| self.name.contains(side);
        let along = |whole: f64, kept: f64, offset: Option<f64>, near: bool, far: bool| {
            let offset = offset.unwrap_or_default();
            let point = self.name == "fp";
            let offset = if point || offset.abs() < 1.0 { offset * whole } else { offset };
            let start = match (near, far) {
                _ if point => offset - kept / 2.0,
                (true, _) => offset,
                (_, true) => whole - kept - offset,
                _ => (whole - kept) / 2.0 + offset,
            };
            start.min(whole - kept).max(0.0)
        };
        (
            along(whole.0, kept.0, self.offset.0, has("we"), has("ea")),
            along(whole.1, kept.1, self.offset.1, has("no"), has("so")),
        )
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Transform {
    width: Option<u32>,
    height: Option<u32>,
    fit: Option<Fit>,
    gravity: Option<Gravity>,
    quality: Option<u8>,
    format: Format,
}

impl Transform {
    /// Reads each field through `field`; `place` is where a refusal says it was.
    pub fn read(place: &str, field: impl Fn(&str) -> Value) -> Result<Self, StorageError> {
        let bad =
            |name: &str, problem: &str| StorageError::invalid(format!("{place}/{name} {problem}"));
        let one_of = |name| bad(name, "must be equal to one of the allowed values");
        let whole = |name: &str, least: f64| {
            let number = match field(name) {
                Value::Null => return Ok(None),
                Value::String(text) => text.trim().parse().ok(),
                value => value.as_f64(),
            };
            let number = number.filter(|number: &f64| number.is_finite() && number.fract() == 0.0);
            let number = number.ok_or_else(|| bad(name, "must be integer"))?;
            if number < least {
                return Err(bad(name, &format!("must be >= {least}")));
            }
            Ok(Some(number))
        };
        // Nought is as good as nothing said.
        let side = |name| -> Result<_, StorageError> {
            let side = whole(name, 0.0)?.filter(|side| *side > 0.0);
            Ok(side.map(|side| side.min(f64::from(MAX_SIDE)) as u32))
        };
        let quality = whole("quality", 20.0)?;
        if quality.is_some_and(|quality| quality > 100.0) {
            return Err(bad("quality", "must be <= 100"));
        }
        let fit = match &field("resize") {
            Value::Null => None,
            name => Some(name.as_str().and_then(Fit::named).ok_or_else(|| one_of("resize"))?),
        };
        let format = match &field("format") {
            Value::Null => Format::Accepted,
            name if name == "origin" => Format::Origin,
            name if name == "webp" => Format::Webp,
            name if name == "avif" => Format::Avif,
            _ => return Err(one_of("format")),
        };
        let offset = |name| -> Result<_, StorageError> {
            let number = match field(name) {
                Value::Null => return Ok(None),
                Value::String(text) => text.trim().parse().ok(),
                value => value.as_f64(),
            };
            let number = number.filter(|number: &f64| number.is_finite());
            Ok(Some(number.ok_or_else(|| bad(name, "must be number"))?))
        };
        let offset = (offset("x_offset")?, offset("y_offset")?);
        let gravity = match &field("gravity") {
            Value::Null => None,
            name => Some(Gravity::read(place, name.as_str().unwrap_or_default(), offset)?),
        };
        Ok(Self {
            gravity,
            width: side("width")?,
            height: side("height")?,
            fit,
            quality: quality.map(|quality| quality as u8),
            format,
        })
    }

    /// What storage-api would put in a signed link, down to its word for nothing.
    pub fn claims(&self) -> (Option<String>, Option<&'static str>) {
        let resize = format!("resize:{}", self.fit.map_or("undefined", Fit::name));
        let format = match self.format {
            Format::Accepted => None,
            Format::Origin => Some("origin"),
            Format::Webp => Some("webp"),
            Format::Avif => Some("avif"),
        };
        let steps = self.steps(&resize);
        ((!steps.is_empty()).then_some(steps), format)
    }

    /// Reads back [`Transform::claims`], which only this project's secret can have signed.
    pub fn from_claims(claims: &Value) -> Result<Self, StorageError> {
        let steps = claims["transformations"].as_str().unwrap_or_default();
        Self::read("transformations", |name| {
            let step = |(key, value)| (key == name && value != "undefined").then_some(value);
            let found = steps.split(',').filter_map(|step| step.split_once(':')).find_map(step);
            // One step says all three.
            let part = |nth: usize| {
                let step = steps.split(',').find(|step| step.starts_with("gravity:"));
                step.and_then(|step| step.split(':').nth(nth)).map_or(Value::Null, Value::from)
            };
            match name {
                "format" if claims["format"] == "origin" => "origin".into(),
                "gravity" => part(1),
                "x_offset" => part(2),
                "y_offset" => part(3),
                _ => found.map_or(Value::Null, Value::from),
            }
        })
    }

    /// For the header that says what was done, in imgproxy's words.
    pub fn described(&self) -> String {
        let kind = match self.fit.unwrap_or_default() {
            Fit::Cover => "fill",
            Fit::Contain => "fit",
            Fit::Fill => "force",
        };
        self.steps(&format!("resizing_type:{kind}"))
    }

    fn steps(&self, resize: &str) -> String {
        let sized = self.width.is_some() || self.height.is_some();
        let steps = [
            self.height.map(|height| format!("height:{height}")),
            self.width.map(|width| format!("width:{width}")),
            sized.then(|| resize.to_owned()),
            self.quality.map(|quality| format!("quality:{quality}")),
            (self.format == Format::Webp).then(|| "format:webp".to_owned()),
            (self.format == Format::Avif).then(|| "format:avif".to_owned()),
            self.gravity.map(Gravity::step),
        ];
        steps.into_iter().flatten().collect::<Vec<_>>().join(",")
    }

    fn looks(&self) -> bool {
        self.gravity.is_some_and(|gravity| gravity.name == "sm")
    }

    pub fn keeps_format(&self) -> bool {
        matches!(self.format, Format::Accepted | Format::Origin)
    }

    /// The part of an image of `width` by `height` to keep, and its size when done. Nothing is ever made larger.
    fn plan(&self, width: u32, height: u32) -> Plan {
        let most = (
            self.width.unwrap_or(width.min(MAX_WIDTH)),
            self.height.unwrap_or(height.min(MAX_HEIGHT)),
        );
        let (w, h) = (f64::from(width), f64::from(height));
        let (mut across, mut down) = (w / f64::from(most.0), h / f64::from(most.1));
        let sized = self.width.is_some() || self.height.is_some();
        match self.fit.unwrap_or_default() {
            Fit::Fill if sized => {}
            Fit::Cover if sized => (across, down) = (across.min(down), across.min(down)),
            _ => (across, down) = (across.max(down), across.max(down)),
        }
        let larger = across.min(down).min(1.0);
        (across, down) = (across / larger, down / larger);
        let scaled = |side: f64, by: f64| ((side / by).round() as u32).max(1);
        let size = (scaled(w, across).min(most.0), scaled(h, down).min(most.1));
        let part = ((f64::from(size.0) * across).min(w), (f64::from(size.1) * down).min(h));
        let gravity = self.gravity.unwrap_or(Gravity { name: "ce", offset: (None, None) });
        let kept = (f64::from(size.0), f64::from(size.1));
        let start = gravity.start((w / across, h / down), kept);
        let start = ((start.0 * across).min(w - part.0), (start.1 * down).min(h - part.1));
        Plan { start, part, size }
    }
}

impl Fit {
    fn named(name: &str) -> Option<Self> {
        [Self::Cover, Self::Contain, Self::Fill].into_iter().find(|fit| fit.name() == name)
    }

    fn name(self) -> &'static str {
        match self {
            Self::Cover => "cover",
            Self::Contain => "contain",
            Self::Fill => "fill",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Plan {
    /// Of the part, from the left and from the top.
    start: (f64, f64),
    part: (f64, f64),
    size: (u32, u32),
}

/// An image as it goes out.
struct Rendered {
    mime: &'static str,
    bytes: Vec<u8>,
}

/// Somebody may take their time to read it, or never do so, and it no longer counts by then.
pub enum Contents {
    Held(Vec<u8>),
    /// A file without a name, which goes when it is closed.
    OnDisk(File, OwnedSemaphorePermit),
}

impl Contents {
    /// Its length and itself; what it takes on disk is free again once this is gone.
    pub fn stream(self) -> std::io::Result<(u64, Body)> {
        Ok(match self {
            Self::Held(bytes) => (bytes.len() as u64, bytes.into()),
            Self::OnDisk(file, room) => {
                let length = file.metadata()?.len();
                let parts = ReaderStream::new(tokio::fs::File::from_std(file));
                let holding = parts.inspect(move |_| _ = &room);
                (length, Body::from_stream(holding))
            }
        })
    }

    fn of(bytes: Vec<u8>, directory: &Path, disk: Arc<Semaphore>) -> Result<Self, StorageError> {
        if bytes.len() <= HELD {
            return Ok(Self::Held(bytes));
        }
        let mib = (bytes.len() >> 20) as u32 + 1;
        let room = disk.try_acquire_many_owned(mib).map_err(|_| StorageError::busy())?;
        std::fs::create_dir_all(directory)?;
        let path = directory.join(Uuid::new_v4().to_string());
        let mut file = File::options().read(true).write(true).create_new(true).open(&path)?;
        std::fs::remove_file(path)?;
        file.write_all(&bytes)?;
        file.rewind()?;
        Ok(Self::OnDisk(file, room))
    }
}

#[derive(Clone)]
pub struct Images {
    /// For what is too large to hold.
    directory: PathBuf,
    memory: Arc<Semaphore>,
    disk: Arc<Semaphore>,
    /// The least an image takes of it, so that there are never more at work than cores to work on them.
    share: u32,
}

impl Images {
    pub fn new(directory: PathBuf) -> Self {
        let cores = std::thread::available_parallelism().map_or(1, |cores| cores.get() as u32);
        let memory = Arc::new(Semaphore::new(MEMORY as usize));
        Self {
            directory,
            memory,
            disk: Arc::new(Semaphore::new(WAITING)),
            share: (MEMORY / cores).max(1),
        }
    }

    /// Takes the contents opened, since a newer version may replace them while they wait.
    pub async fn render(
        &self,
        file: File,
        transform: Transform,
        takes_webp: bool,
    ) -> Result<(&'static str, Contents), StorageError> {
        let format = match transform.format {
            Format::Accepted if takes_webp => Format::Webp,
            format => format,
        };
        // Even the header of some is only read with all of the file.
        let least = ((MAX_FILE + BESIDE) >> 20) as u32 + 1;
        let (needed, file) =
            self.work(least, move || Ok((needed(&file, &transform, format)?, file))).await?;
        let (directory, disk) = (self.directory.clone(), self.disk.clone());
        let done = self.work(needed, move || {
            let Rendered { mime, bytes } = render(&file, &transform, format)?;
            Ok((mime, Contents::of(bytes, &directory, disk)?))
        });
        done.await
    }

    /// Off the threads that answer requests, once there are `mib` of memory to spare.
    async fn work<T: Send + 'static>(
        &self,
        mib: u32,
        work: impl FnOnce() -> Result<T, StorageError> + Send + 'static,
    ) -> Result<T, StorageError> {
        let share = self.memory.clone().acquire_many_owned(mib.max(self.share)).await;
        let share = share.expect("the semaphore is never closed");
        let done = tokio::task::spawn_blocking(move || {
            // Kept here, since the work goes on when the caller has gone.
            let _share = share;
            work()
        });
        done.await.map_err(unreadable)?
    }
}

fn unreadable<E>(_: E) -> StorageError {
    StorageError::image("The source image is invalid or unsupported for rendering")
}

fn too_large(what: &str) -> StorageError {
    StorageError::image(format!("The source image {what} is too large to process"))
}

type Bytes<'a> = BufReader<&'a File>;

fn from_the_start(mut file: &File) -> Result<Bytes<'_>, StorageError> {
    file.rewind()?;
    Ok(BufReader::new(file))
}

fn reader(file: &File) -> Result<ImageReader<Bytes<'_>>, StorageError> {
    let mut reader = ImageReader::new(from_the_start(file)?).with_guessed_format()?;
    // Of these PNG alone reads it, before it inflates a profile.
    reader.limits(at_most(BESIDE));
    Ok(reader)
}

fn gif(file: &File) -> Result<GifDecoder<Bytes<'_>>, StorageError> {
    let mut decoder = GifDecoder::new(from_the_start(file)?).map_err(unreadable)?;
    // The screen, a frame, which may be larger than it, and the frame on the screen.
    let three = 3 * decoder.total_bytes() + BESIDE;
    decoder.set_limits(at_most(three)).map_err(unreadable)?;
    Ok(decoder)
}

fn webp(file: &File) -> Result<WebPDecoder<Bytes<'_>>, StorageError> {
    let mut decoder = WebPDecoder::new(from_the_start(file)?).map_err(unreadable)?;
    decoder.set_memory_limit(BESIDE as usize);
    Ok(decoder)
}

fn at_most(bytes: u64) -> Limits {
    let mut limits = Limits::no_limits();
    limits.max_alloc = Some(bytes);
    limits
}

/// MiB that rendering an image takes at most: to open it, or later to write it.
fn needed(file: &File, transform: &Transform, to: Format) -> Result<u32, StorageError> {
    let size = file.metadata()?.len();
    if size > MAX_FILE {
        return Err(too_large("file"));
    }
    let reader = reader(file)?;
    let format = reader.format();
    let (mut tables, mut exif) = (0, None);
    // Bytes to a pixel: decoded, in whatever form the decoder needs beside that, and as it is worked on.
    let ((width, height), opening, clear) = match format {
        Some(ImageFormat::Gif) => (gif(file)?.dimensions(), 16, true),
        Some(ImageFormat::WebP) => {
            let mut decoder = webp(file)?;
            exif = decoder.exif_metadata().ok().flatten();
            let (width, height) = decoder.dimensions();
            let mut contents = vec![];
            from_the_start(file)?.read_to_end(&mut contents)?;
            if outgrows(&contents, u64::from(width) * u64::from(height)) {
                return Err(unreadable(()));
            }
            tables = TABLES * packed(&contents, decoder.has_alpha() || decoder.is_animated());
            let each = match (decoder.is_animated(), decoder.has_alpha()) {
                (true, _) => 19,
                (_, true) => 11,
                _ => 8,
            };
            ((width, height), each, decoder.has_alpha())
        }
        _ => {
            let mut decoder = reader.into_decoder().map_err(unreadable)?;
            exif = decoder.exif_metadata().ok().flatten();
            let beside = if format == Some(ImageFormat::Jpeg) { 6 } else { 4 };
            let colours = decoder.color_type();
            let each = u64::from(colours.bytes_per_pixel()) + beside;
            (decoder.dimensions(), each, colours.has_alpha())
        }
    };
    let pixels = u64::from(width) * u64::from(height);
    let mib = |bytes: u64| ((size + BESIDE + bytes) >> 20) as u32 + 1;
    let opened = mib(opening * pixels);
    let (width, height) = if lies(turn(exif)) { (height, width) } else { (width, height) };
    let out = transform.plan(width.max(1), height.max(1)).size;
    let out = u64::from(out.0) * u64::from(out.1);
    let each = match (to, clear) {
        (Format::Avif, _) => TO_AVIF,
        (Format::Webp, true) => TO_CLEAR_WEBP,
        (Format::Webp, false) => TO_WEBP,
        _ => TO_OTHERS,
    };
    let written = mib(each * out);
    match pixels {
        // JPEG may leave its height for later.
        0 => Err(unreadable(())),
        pixels if pixels > MAX_PIXELS || opened > MEMORY => Err(too_large("resolution")),
        pixels if mib(opening * pixels + tables) > MEMORY => Err(too_large("file")),
        _ if to == Format::Avif && out > AVIF_PIXELS => {
            Err(StorageError::image("The image is too large to be written as AVIF"))
        }
        // To write a large one as WebP may take more than there is. It is let through on its own.
        _ => Ok(mib(opening * pixels + tables).max(written).min(MEMORY)),
    }
}

/// Whether a WebP holds a lossy frame of more than `pixels`, which the decoder would only notice once it is decoded.
///
/// Looks behind every name that can come before a frame, wherever it stands, rather than follow the file as the
/// decoder does and be led elsewhere.
fn outgrows(webp: &[u8], pixels: u64) -> bool {
    let after = |at: usize| {
        let size = webp.get(at + 4..at + 8)?;
        let size = u32::from_le_bytes([size[0], size[1], size[2], size[3]]) as usize;
        Some(at + 8 + size + (size & 1))
    };
    let frames = webp.windows(4).enumerate().filter_map(|(at, name)| match name {
        b"VP8 " => Some(at),
        // What follows an animated frame's transparency is read as its colours whatever its name.
        b"ALPH" => after(at),
        _ => None,
    });
    frames.filter_map(|at| webp.get(at + 11..at + 18)).any(|start| {
        let side = |low: u8, high: u8| u64::from(u16::from_le_bytes([low, high]) & 0x3fff);
        let size = side(start[3], start[4]) * side(start[5], start[6]);
        start.starts_with(b"\x9d\x01\x2a") && size > pixels
    })
}

/// The most bytes of codes and pixels packed together that a WebP may have its decoder unpack at a time.
///
/// Whatever follows a fitting name counts, as in [`outgrows`]; only what the decoder would not look at is left out.
fn packed(webp: &[u8], clear: bool) -> u64 {
    let streams = webp.windows(9).enumerate().filter(|(_, start)| match &start[..4] {
        b"VP8L" => start[8] == 0x2f,
        // The lowest bits say whether transparency is packed at all.
        b"ALPH" => clear && start[8] & 3 == 1,
        _ => false,
    });
    let long = streams.map(|(at, start)| {
        let said = u32::from_le_bytes([start[4], start[5], start[6], start[7]]);
        u64::from(said).min((webp.len() - at - 8) as u64)
    });
    long.max().unwrap_or(0)
}

/// What makes an image upright.
fn turn(exif: Option<Vec<u8>>) -> Orientation {
    let exif = exif.unwrap_or_default();
    // Some writers keep the name JPEG gives the block in formats that have no use for it.
    let exif = exif.strip_prefix(b"Exif\0\0").unwrap_or(&exif);
    Orientation::from_exif_chunk(exif).unwrap_or(Orientation::NoTransforms)
}

/// Whether turning it makes its sides change places.
fn lies(turn: Orientation) -> bool {
    use Orientation::{Rotate90, Rotate90FlipH, Rotate270, Rotate270FlipH};
    matches!(turn, Rotate90 | Rotate90FlipH | Rotate270 | Rotate270FlipH)
}

fn render(file: &File, transform: &Transform, to: Format) -> Result<Rendered, StorageError> {
    let reader = reader(file)?;
    let format = reader.format();
    let source = match format {
        Some(ImageFormat::Gif) => match play(file, transform, to != Format::Avif)? {
            Played::Moving(rendered) => return Ok(rendered),
            Played::Still(picture) => return encode(picture, format, transform, to),
        },
        Some(ImageFormat::WebP) => Source::webp(file)?,
        _ => Source::other(reader)?,
    };
    encode(source.picture(transform)?, format, transform, to)
}

struct Source {
    image: DynamicImage,
    exif: Option<Vec<u8>>,
    profile: Option<Vec<u8>>,
}

struct Picture {
    pixels: DynamicImage,
    alpha: bool,
}

impl Source {
    fn other(reader: ImageReader<Bytes<'_>>) -> Result<Self, StorageError> {
        let mut decoder = reader.into_decoder().map_err(unreadable)?;
        Ok(Self {
            exif: decoder.exif_metadata().ok().flatten(),
            profile: decoder.icc_profile().ok().flatten(),
            image: DynamicImage::from_decoder(decoder).map_err(unreadable)?,
        })
    }

    fn webp(file: &File) -> Result<Self, StorageError> {
        let mut decoder = webp(file)?;
        let (width, height) = decoder.dimensions();
        let mut pixels = vec![0; decoder.output_buffer_size().unwrap_or_default()];
        decoder.read_image(&mut pixels).map_err(unreadable)?;
        let image = if decoder.has_alpha() {
            RgbaImage::from_raw(width, height, pixels).map(DynamicImage::from)
        } else {
            RgbImage::from_raw(width, height, pixels).map(DynamicImage::from)
        };
        Ok(Self {
            exif: decoder.exif_metadata().ok().flatten(),
            profile: decoder.icc_profile().ok().flatten(),
            image: image.ok_or(()).map_err(unreadable)?,
        })
    }

    /// At its new size, upright and in sRGB.
    fn picture(self, transform: &Transform) -> Result<Picture, StorageError> {
        let Self { image, exif, profile } = self;
        let upright = turn(exif);
        let on_its_side = lies(upright);
        // What was at one end comes to be at the other.
        let mirrored = match upright {
            Orientation::NoTransforms | Orientation::Rotate90FlipH => (false, false),
            Orientation::FlipHorizontal | Orientation::Rotate90 => (true, false),
            Orientation::FlipVertical | Orientation::Rotate270 => (false, true),
            Orientation::Rotate180 | Orientation::Rotate270FlipH => (true, true),
        };
        let turned = |(a, b)| if on_its_side { (b, a) } else { (a, b) };
        let (width, height) = turned((image.width(), image.height()));
        let Plan { start: (mut left, mut top), part, size } = transform.plan(width, height);
        if mirrored.0 {
            left = f64::from(width) - left - part.0;
        }
        if mirrored.1 {
            top = f64::from(height) - top - part.1;
        }
        let plan = match on_its_side {
            true => Plan { start: (top, left), part: (part.1, part.0), size: turned(size) },
            false => Plan { start: (left, top), part, size },
        };
        let alpha = image.color().has_alpha();
        let mut scaled = scale(image, &plan, transform.looks())?;
        if let Some(converted) = profile.and_then(|profile| in_srgb(&scaled, &profile)) {
            scaled.copy_from_slice(&converted);
        }
        let mut pixels = DynamicImage::from(scaled);
        pixels.apply_orientation(upright);
        Ok(Picture { pixels, alpha })
    }
}

/// Part of an image at another size; `looks` for which part that is by itself.
///
/// Every image is worked on as eight bits of red, green, blue and alpha: the resizer has code for each kind of pixel
/// at each kind of processor, half a megabyte a kind.
fn scale(image: DynamicImage, plan: &Plan, looks: bool) -> Result<RgbaImage, StorageError> {
    let mut image = image.into_rgba8();
    let whole = (image.width(), image.height());
    let source = Image::from_slice_u8(whole.0, whole.1, &mut image, PixelType::U8x4);
    let source = source.map_err(unreadable)?;
    let resized = |size: (u32, u32), (left, top): (f64, f64), part: (f64, f64)| {
        let options = ResizeOptions::new().crop(left, top, part.0, part.1);
        let mut scaled = RgbaImage::new(size.0, size.1);
        let target = Image::from_slice_u8(size.0, size.1, &mut scaled, PixelType::U8x4);
        let mut target = target.map_err(unreadable)?;
        Resizer::new().resize(&source, &mut target, &options).map_err(unreadable)?;
        Ok(scaled)
    };
    let (Plan { mut start, part, size }, whole) = (*plan, (whole.0.into(), whole.1.into()));
    if looks && part != whole {
        let small = resized((attention::SIDE, attention::SIDE), (0.0, 0.0), whole)?;
        let seen = attention::centre(&small, (part.0 / whole.0, part.1 / whole.1));
        let around = |seen: f64, whole: f64, part: f64| {
            (seen * whole - part / 2.0).min(whole - part).max(0.0)
        };
        start = (around(seen.0, whole.0, part.0), around(seen.1, whole.1, part.1));
    }
    resized(size, start, part)
}

/// Phones photograph in wider colours than most of what shows the picture. A profile that cannot be used is let be.
fn in_srgb(pixels: &[u8], profile: &[u8]) -> Option<Vec<u8>> {
    let profile = ColorProfile::new_from_slice(profile).ok();
    let profile = profile.filter(|profile| profile.color_space == DataColorSpace::Rgb)?;
    let (srgb, options) = (ColorProfile::new_srgb(), TransformOptions::default());
    let transform =
        profile.create_transform_8bit(Layout::Rgba, &srgb, Layout::Rgba, options).ok()?;
    let mut converted = pixels.to_vec();
    transform.transform(pixels, &mut converted).ok()?;
    Some(converted)
}

fn encode(
    Picture { pixels, alpha }: Picture,
    source: Option<ImageFormat>,
    transform: &Transform,
    to: Format,
) -> Result<Rendered, StorageError> {
    let quality = transform.quality.unwrap_or(QUALITY);
    let (width, height) = (pixels.width(), pixels.height());
    if to == Format::Avif {
        let encoder = ravif::Encoder::new().with_speed(AVIF_SPEED);
        let encoder = encoder.with_quality(transform.quality.unwrap_or(AVIF_QUALITY).into());
        let pixels: Vec<RGBA8> =
            pixels.as_bytes().as_chunks().0.iter().map(|&it| it.into()).collect();
        let picture = ravif::Img::new(&*pixels, width as usize, height as usize);
        let encoded = encoder.encode_rgba(picture).map_err(unreadable)?;
        return Ok(Rendered { mime: "image/avif", bytes: encoded.avif_file });
    }
    if to == Format::Webp {
        let encoder = webp::Encoder::from_rgba(pixels.as_bytes(), width, height);
        let encoded = encoder.encode_simple(false, quality.into()).map_err(unreadable)?;
        return Ok(Rendered { mime: "image/webp", bytes: encoded.to_vec() });
    }
    let mut bytes = Cursor::new(vec![]);
    let mime = if source == Some(ImageFormat::Gif) {
        let mut encoder = GifEncoder::new(&mut bytes);
        encoder.encode_frame(Frame::new(pixels.into_rgba8())).map_err(unreadable)?;
        "image/gif"
    } else if source == Some(ImageFormat::Png) || alpha {
        let pixels = if alpha { pixels } else { pixels.into_rgb8().into() };
        pixels.write_with_encoder(PngEncoder::new(&mut bytes)).map_err(unreadable)?;
        "image/png"
    } else {
        let mut encoder = JpegEncoder::new(&mut bytes, quality);
        encoder.set_optimized_huffman_tables(true);
        // Neither side is longer than MAX_HEIGHT.
        let (width, height) = (width as u16, height as u16);
        encoder.encode(pixels.as_bytes(), width, height, ColorType::Rgba).map_err(unreadable)?;
        "image/jpeg"
    };
    Ok(Rendered { mime, bytes: bytes.into_inner() })
}

enum Played {
    Still(Picture),
    /// It stays one, whatever else the caller takes.
    Moving(Rendered),
}

fn play(file: &File, transform: &Transform, moves: bool) -> Result<Played, StorageError> {
    // `image` takes one that says nothing, and plays once, for one that never stops.
    let repeat = match ::gif::Decoder::new(from_the_start(file)?).map_err(unreadable)?.repeat() {
        ::gif::Repeat::Finite(0) => None,
        ::gif::Repeat::Finite(times) => Some(Repeat::Finite(times)),
        ::gif::Repeat::Infinite => Some(Repeat::Infinite),
    };
    let decoder = gif(file)?;
    let (width, height) = decoder.dimensions();
    let screen = u64::from(width) * u64::from(height);
    let plan = transform.plan(width, height);
    let mut pixels = 0;
    // One at a time: only what is left of a frame may wait for the next.
    let mut frames = decoder.into_frames().take(MAX_FRAMES).enumerate().map_while(|(n, frame)| {
        let frame = match frame {
            // Some writers leave out the end, which then comes as a frame that cannot be read.
            Err(_) if n > 0 => return None,
            frame => frame.map_err(unreadable),
        };
        pixels += screen;
        if pixels > MAX_PIXELS {
            return Some(Err(too_large("frame resolution")));
        }
        Some(frame.and_then(|frame| {
            let delay = frame.delay();
            let image = scale(frame.into_buffer().into(), &plan, transform.looks())?;
            Ok(Frame::from_parts(image, 0, 0, delay))
        }))
    });
    let first = frames.next().ok_or(()).map_err(unreadable)??;
    let Some(second) = frames.next().filter(|_| moves) else {
        return Ok(Played::Still(Picture { pixels: first.into_buffer().into(), alpha: true }));
    };
    let mut bytes = vec![];
    let mut encoder = GifEncoder::new_with_speed(&mut bytes, 10);
    if let Some(repeat) = repeat {
        encoder.set_repeat(repeat).map_err(unreadable)?;
    }
    for frame in [Ok(first), second].into_iter().chain(frames) {
        encoder.encode_frame(frame?).map_err(unreadable)?;
    }
    drop(encoder);
    Ok(Played::Moving(Rendered { mime: "image/gif", bytes }))
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use image::codecs::{jpeg::JpegEncoder, png::PngEncoder, webp::WebPEncoder};
    use image::{ExtendedColorType, ImageEncoder, ImageError};
    use image_webp::DecodingError;
    use serde_json::json;

    use super::*;

    fn file(contents: &[u8]) -> File {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(contents).unwrap();
        file
    }

    /// A black square of `side`, by an encoder that writes to what it is given.
    fn square<'a, E: ImageEncoder>(
        side: u32,
        to: &'a mut Vec<u8>,
        encoder: impl FnOnce(&'a mut Vec<u8>) -> E,
    ) {
        let pixels = vec![0; (side * side * 3) as usize];
        encoder(to).write_image(&pixels, side, side, ExtendedColorType::Rgb8).unwrap();
    }

    fn needed(contents: &[u8]) -> Result<u32, StorageError> {
        super::needed(&file(contents), &Transform::default(), Format::Origin)
    }

    fn put(contents: &mut [u8], after: &[u8], offset: usize, bytes: &[u8]) {
        let at = contents.windows(after.len()).position(|part| part == after).unwrap() + offset;
        contents[at..at + bytes.len()].copy_from_slice(bytes);
    }

    #[test]
    fn gives_a_file_no_more_than_its_header_said() {
        // A frame 20000 pixels each way on a screen of one.
        let mut bytes = vec![];
        GifEncoder::new(&mut bytes).encode_frame(Frame::new(RgbaImage::new(1, 1))).unwrap();
        put(&mut bytes, b",\0\0\0\0\x01\0\x01\0", 5, b"\x20\x4e\x20\x4e");
        let contents = file(&bytes);
        let frame = gif(&contents).unwrap().into_frames().next().unwrap();
        assert!(matches!(frame, Err(ImageError::Limits(_))));

        // A profile of nothing, a thousand times smaller while compressed.
        let mut bytes = vec![];
        square(1, &mut bytes, |to| {
            let mut encoder = PngEncoder::new(to);
            encoder.set_icc_profile(vec![0; BESIDE as usize + 1]).unwrap();
            encoder
        });
        assert!(bytes.len() < 100_000);
        let contents = file(&bytes);
        let decoder = reader(&contents).unwrap().into_decoder();
        assert!(decoder.map_or(true, |mut it| it.icc_profile().unwrap().is_none()));

        // A block that claims to hold more than the file.
        let mut bytes = vec![];
        square(1, &mut bytes, |to| {
            let mut encoder = WebPEncoder::new_lossless(to);
            encoder.set_exif_metadata(vec![0; 8]).unwrap();
            encoder
        });
        put(&mut bytes, b"EXIF", 4, &[0xfe, 0xff, 0xff, 0xff]);
        let contents = file(&bytes);
        let block = webp(&contents).unwrap().exif_metadata();
        assert!(matches!(block, Err(DecodingError::MemoryLimitExceeded)));

        // A height still to come.
        let mut bytes = vec![];
        square(8, &mut bytes, JpegEncoder::new);
        put(&mut bytes, &[0xff, 0xc0], 5, &[0, 0]);
        assert_eq!(needed(&bytes).unwrap_err(), unreadable(()));
    }

    #[test]
    fn finds_a_lossy_frame_larger_than_its_canvas() {
        let lossy = webp::Encoder::from_rgb(&[0; 20 * 20 * 3], 20, 20).encode(50.0);
        let frame = &lossy[12..];
        let chunk = |name: &[u8], contents: &[u8]| {
            [name, &(contents.len() as u32).to_le_bytes(), contents].concat()
        };
        let extended = |flags: u8, side: u8, rest: &[u8]| {
            let header = chunk(b"VP8X", &[flags, 0, 0, 0, side - 1, 0, 0, side - 1, 0, 0]);
            chunk(b"RIFF", &[b"WEBP", &header[..], rest].concat())
        };
        assert!(needed(&extended(0, 20, frame)).is_ok());
        assert_eq!(needed(&extended(0, 19, frame)).unwrap_err(), unreadable(()));

        // Animated, behind its transparency, and under another name.
        let mut unnamed = frame.to_vec();
        unnamed[..4].copy_from_slice(b"????");
        let moving = |side: u8| {
            let place = [0, 0, 0, 0, 0, 0, side - 1, 0, 0, side - 1, 0, 0, 9, 0, 0, 0];
            let alpha = chunk(b"ALPH", &[0; 4]);
            let frame = chunk(b"ANMF", &[&place[..], &alpha, &unnamed].concat());
            extended(2, side, &[chunk(b"ANIM", &[0; 6]), frame].concat())
        };
        assert!(needed(&moving(20)).is_ok());
        assert_eq!(needed(&moving(19)).unwrap_err(), unreadable(()));
    }

    #[test]
    fn asks_for_the_memory_each_kind_takes() {
        let mib = |format| {
            let mut bytes = Cursor::new(vec![]);
            DynamicImage::new_rgb8(1024, 1024).write_to(&mut bytes, format).unwrap();
            // For a small answer, so that opening is what counts.
            let small = Transform { width: Some(1), height: Some(1), ..Transform::default() };
            super::needed(&file(bytes.get_ref()), &small, Format::Origin).unwrap()
                - (BESIDE >> 20) as u32
        };
        // Bytes to a pixel, and one MiB for what is left over.
        for (format, bytes) in
            [(ImageFormat::Png, 7), (ImageFormat::Jpeg, 9), (ImageFormat::Gif, 16)]
        {
            assert_eq!(mib(format), bytes + 1, "{format:?}");
        }

        // Written out it may take more than opened: the same picture, for one who takes WebP.
        let mut bytes = Cursor::new(vec![]);
        DynamicImage::new_rgba8(1024, 1024).write_to(&mut bytes, ImageFormat::Png).unwrap();
        let to = |format, side| {
            let transform = Transform { width: side, height: side, ..Transform::default() };
            super::needed(&file(bytes.get_ref()), &transform, format).unwrap() - 17
        };
        let (own, webp, avif) = (Format::Origin, Format::Webp, Format::Avif);
        assert_eq!((to(own, None), to(webp, None), to(avif, None)), (12, 36, 48));
        assert_eq!((to(own, Some(512)), to(webp, Some(512))), (8, 9));
        let mut bytes = Cursor::new(vec![]);
        DynamicImage::new_rgb8(3000, 8000).write_to(&mut bytes, ImageFormat::Png).unwrap();
        let needed = |to| super::needed(&file(bytes.get_ref()), &Transform::default(), to);
        assert_eq!(needed(Format::Webp), Ok(MEMORY));
        assert!(needed(Format::Avif).is_err());

        // On its side: 3000 by 1125 as it lies, and 3000 by 8000 upright.
        let tag = b"Exif\0\0II*\0\x08\0\0\0\x01\0\x12\x01\x03\0\x01\0\0\0\x06\0\0\0\0\0\0\0";
        let (whole, mut bytes) = (Transform::default(), vec![]);
        let mut encoder = image::codecs::jpeg::JpegEncoder::new(&mut bytes);
        encoder.set_exif_metadata(tag.to_vec()).unwrap();
        let grey = vec![0; 8000 * 3000];
        encoder.write_image(&grey, 8000, 3000, image::ExtendedColorType::L8).unwrap();
        assert!(super::needed(&file(&bytes), &whole, Format::Avif).is_err());
        assert_eq!(super::needed(&file(&bytes), &whole, Format::Webp), Ok(MEMORY));
    }

    #[test]
    fn refuses_a_webp_whose_codes_would_not_fit() {
        // What a lossless WebP says of its codes goes by its length, not by its pixels.
        let mut bytes = vec![];
        square(4, &mut bytes, WebPEncoder::new_lossless);
        let small = needed(&bytes).unwrap();
        let mut padded = |tenths: usize| {
            bytes.resize((tenths << 20) / 10, 0);
            let size = (bytes.len() - 20) as u32;
            bytes[16..20].copy_from_slice(&size.to_le_bytes());
            needed(&bytes)
        };
        assert_eq!(padded(20), Ok(small + 2 * TABLES as u32 + 1));
        assert_eq!(padded(28).unwrap_err(), too_large("file"));

        // Transparency counts as long as it says it is, if it is packed and would be looked at.
        let alpha = |packing: u8| {
            let mut chunk = [&b"ALPH"[..], &(3_u32 << 20).to_le_bytes(), &[packing]].concat();
            chunk.resize(3 << 20, 0);
            chunk
        };
        assert_eq!(packed(&alpha(1), true), (3 << 20) - 8);
        assert_eq!((packed(&alpha(0), true), packed(&alpha(1), false)), (0, 0));
    }

    #[test]
    fn puts_what_is_large_on_disk_without_a_name() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("drafts");
        let disk = Arc::new(Semaphore::new(1));
        let on_disk = |size| match Contents::of(vec![7; size], &directory, disk.clone()).unwrap() {
            Contents::Held(_) => None,
            Contents::OnDisk(file, _) => Some(file),
        };
        assert!(on_disk(HELD).is_none());
        let mut file = on_disk(HELD + 1).unwrap();
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 0);
        let mut bytes = vec![];
        file.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, vec![7; HELD + 1]);
    }

    #[tokio::test]
    async fn keeps_no_more_on_disk_than_there_is_room_for() {
        let root = tempfile::tempdir().unwrap();
        let disk = Arc::new(Semaphore::new(1));
        let put = || Contents::of(vec![7; HELD + 1], root.path(), disk.clone());
        let (length, body) = put().unwrap().stream().unwrap();
        assert_eq!(length, HELD as u64 + 1);
        assert_eq!(put().err(), Some(StorageError::busy()));
        // Somebody who leaves in the middle makes room as well.
        let mut parts = body.into_data_stream();
        parts.next().await.unwrap().unwrap();
        assert!(put().is_err());
        drop(parts);
        assert!(put().is_ok());
        assert_eq!(Contents::of(vec![7], root.path(), disk).unwrap().stream().unwrap().0, 1);
    }

    #[tokio::test]
    async fn waits_for_memory_with_the_contents_in_hand() {
        let mut bytes = vec![];
        square(8, &mut bytes, JpegEncoder::new);
        let images = Images::new("unused".into());
        let all = images.memory.clone().acquire_many_owned(MEMORY).await.unwrap();
        let mut rendering =
            std::pin::pin!(images.render(file(&bytes), Transform::default(), false));
        let early = std::time::Duration::from_millis(100);
        assert!(tokio::time::timeout(early, &mut rendering).await.is_err());
        drop(all);
        assert_eq!(rendering.await.unwrap().0, "image/jpeg");
        let memory = images.memory.clone();
        let left = images.work(MEMORY, move || Ok(memory.available_permits())).await.unwrap();
        assert_eq!((left, images.memory.available_permits()), (0, MEMORY as usize));
    }

    fn asked(fields: Value) -> Result<Transform, StorageError> {
        Transform::read("body", |name| fields[name].clone())
    }

    #[test]
    fn sizes_as_imgproxy_does() {
        let size = |fields: Value, of: (u32, u32)| asked(fields).unwrap().plan(of.0, of.1).size;
        for (fields, expected) in [
            (json!({}), (300, 100)),
            (json!({ "width": 60 }), (60, 100)),
            (json!({ "height": 50 }), (300, 50)),
            (json!({ "width": 60, "height": 60 }), (60, 60)),
            (json!({ "width": 600, "height": 50 }), (300, 50)),
            (json!({ "width": 60, "resize": "contain" }), (60, 20)),
            (json!({ "width": 60, "height": 60, "resize": "contain" }), (60, 20)),
            (json!({ "width": 60, "resize": "fill" }), (60, 100)),
            (json!({ "width": 60, "height": 60, "resize": "fill" }), (60, 60)),
            (json!({ "width": 600, "height": 300, "resize": "fill" }), (200, 100)),
            (json!({ "resize": "fill" }), (300, 100)),
            (json!({ "width": 1, "resize": "contain" }), (1, 1)),
        ] {
            assert_eq!(size(fields.clone(), (300, 100)), expected, "{fields}");
        }
        assert_eq!(size(json!({}), (6000, 400)), (3000, 200));
        assert_eq!(size(json!({ "width": 9000 }), (6000, 400)), (2000, 400));
        let part = asked(json!({ "width": 50, "height": 50 })).unwrap().plan(300, 100).part;
        assert_eq!(part, (100.0, 100.0));
    }

    #[test]
    fn keeps_the_same_part_however_a_camera_was_held() {
        let colours = [[255, 0, 0], [0, 255, 0], [0, 0, 255], [255, 255, 0]].map(image::Rgb);
        let seen = RgbImage::from_fn(40, 20, |x, y| colours[(x / 20 + y / 10 * 2) as usize]);
        for held in 1..=8 {
            let undone = match held {
                6 => 8,
                8 => 6,
                same => same,
            };
            let mut kept = DynamicImage::from(seen.clone());
            kept.apply_orientation(Orientation::from_exif(undone).unwrap());
            let head = b"II*\0\x08\0\0\0\x01\0\x12\x01\x03\0\x01\0\0\0";
            let exif = [&head[..], &[held, 0, 0, 0, 0, 0, 0, 0]].concat();
            for (side, width, height, colour) in
                [("we", 10, 10, 0), ("ea", 10, 10, 1), ("no", 40, 5, 0), ("so", 40, 5, 2)]
            {
                let (image, exif) = (kept.clone(), Some(exif.clone()));
                let fields = json!({ "width": width, "height": height, "gravity": side });
                let part = Source { image, exif, profile: None }.picture(&asked(fields).unwrap());
                let part = part.unwrap().pixels.into_rgb8();
                assert_eq!(part.dimensions(), (width, height));
                let mut bands = part.get_pixel(2, 2).0.into_iter().zip(colours[colour].0);
                assert!(bands.all(|(is, wanted)| is.abs_diff(wanted) < 4), "{held} {side}");
            }
        }
    }

    #[test]
    fn looks_where_somebody_would() {
        // Skin on grey, once in the light and once half gone.
        for (alpha, left) in [(255, 300), (255, 20), (200, 150)] {
            let picture = RgbaImage::from_fn(400, 100, |x, y| {
                let face = (left..left + 30).contains(&x) && (30..70).contains(&y);
                image::Rgba(if face { [230, 170, 130, alpha] } else { [90, 90, 90, alpha] })
            });
            let source = Source { image: picture.into(), exif: None, profile: None };
            let fields = json!({ "width": 100, "height": 100, "gravity": "sm" });
            let part = source.picture(&asked(fields).unwrap()).unwrap().pixels.into_rgb8();
            let face = part.pixels().filter(|pixel| pixel.0[0] > 200).count();
            assert!(face > 1000, "{left}: {face}");
        }
    }

    #[test]
    fn signs_and_reads_back_what_storage_api_would() {
        for (fields, steps, format) in [
            (json!({}), None, None),
            (json!({ "width": 0, "resize": "fill" }), None, None),
            (json!({ "width": "60" }), Some("width:60,resize:undefined"), None),
            (
                json!({ "width": 60, "height": 2, "resize": "contain", "quality": 30, "format": "origin" }),
                Some("height:2,width:60,resize:contain,quality:30"),
                Some("origin"),
            ),
            (json!({ "format": "webp" }), Some("format:webp"), Some("webp")),
            (json!({ "format": "avif" }), Some("format:avif"), Some("avif")),
            (json!({ "gravity": "so", "y_offset": "2" }), Some("gravity:so:0:2"), None),
            (json!({ "gravity": "sm", "y_offset": 2 }), Some("gravity:sm"), None),
            (
                json!({ "gravity": "ce", "format": "webp" }),
                Some("format:webp,gravity:ce"),
                Some("webp"),
            ),
        ] {
            let transform = asked(fields).unwrap();
            let signed = transform.claims();
            assert_eq!((signed.0.as_deref(), signed.1), (steps, format));
            let claims = json!({ "transformations": signed.0, "format": signed.1 });
            assert_eq!(Transform::from_claims(&claims).unwrap().claims(), signed);
        }
    }

    #[test]
    fn refuses_what_it_cannot_do() {
        for (fields, problem) in [
            (json!({ "width": 1.5 }), "body/width must be integer"),
            (json!({ "width": "inf" }), "body/width must be integer"),
            (json!({ "height": -1 }), "body/height must be >= 0"),
            (json!({ "quality": 19 }), "body/quality must be >= 20"),
            (json!({ "quality": 101 }), "body/quality must be <= 100"),
            (json!({ "resize": 7 }), "body/resize must be equal to one of the allowed values"),
            (json!({ "format": "bmp" }), "body/format must be equal to one of the allowed values"),
            (json!({ "gravity": 7 }), "body/gravity must be equal to one of the allowed values"),
            (json!({ "gravity": "we", "x_offset": true }), "body/x_offset must be number"),
            (json!({ "gravity": "fp" }), "body must have required property 'x_offset'"),
            (
                json!({ "gravity": "fp", "x_offset": -0.1, "y_offset": 0 }),
                "body/x_offset must be >= 0",
            ),
            (
                json!({ "gravity": "fp", "x_offset": 1, "y_offset": 1.1 }),
                "body/y_offset must be <= 1",
            ),
        ] {
            assert_eq!(asked(fields).unwrap_err().message, problem);
        }
    }
}
