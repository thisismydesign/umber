use std::io::Cursor;

use axum::http::StatusCode;
use image::codecs::gif::{GifDecoder, GifEncoder, Repeat};
use image::codecs::jpeg::JpegEncoder;
use image::codecs::webp::WebPEncoder;
use image::{
    AnimationDecoder, DynamicImage, ExtendedColorType, Frame, GrayImage, ImageEncoder, ImageFormat,
    Luma, Rgb, RgbImage, Rgba, RgbaImage,
};
use moxcms::ColorProfile;
use serde_json::{Value, json};
use umber_testing::{Answer, App, SECRET_KEY, sign};

const RED: Rgb<u8> = Rgb([255, 0, 0]);
const GREEN: Rgb<u8> = Rgb([0, 255, 0]);
const BLUE: Rgb<u8> = Rgb([0, 0, 255]);

/// A flag of three upright bands.
fn flag() -> RgbImage {
    RgbImage::from_fn(90, 30, |x, _| [RED, GREEN, BLUE][x as usize / 30])
}

fn written(image: impl Into<DynamicImage>, format: ImageFormat) -> Vec<u8> {
    let mut bytes = Cursor::new(vec![]);
    image.into().write_to(&mut bytes, format).unwrap();
    bytes.into_inner()
}

/// As a camera held on its side writes it, with the name JPEG gives the block in front.
fn exif_on_its_side(named: bool) -> Vec<u8> {
    let name: &[u8] = if named { b"Exif\0\0" } else { b"" };
    let orientation = b"II*\0\x08\0\0\0\x01\0\x12\x01\x03\0\x01\0\0\0\x06\0\0\0\0\0\0\0";
    [name, orientation].concat()
}

trait Pictures {
    async fn put(&self, name: &str, mime: &str, bytes: Vec<u8>);
    async fn render(&self, path: &str, accept: &str) -> Answer;
}

impl Pictures for App {
    async fn put(&self, name: &str, mime: &str, bytes: Vec<u8>) {
        let call = self.call("POST", &format!("/storage/v1/object/open/{name}")).key(SECRET_KEY);
        let made = call.header("content-type", mime).body(bytes).send().await;
        assert_eq!(made.status, StatusCode::OK);
    }

    async fn render(&self, path: &str, accept: &str) -> Answer {
        let call = self.call("GET", &format!("/storage/v1/render/image/public/open/{path}"));
        call.header("accept", accept).send().await
    }
}

fn opened(answer: &Answer) -> (&str, DynamicImage) {
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.json());
    (answer.header("content-type"), image::load_from_memory(&answer.bytes).unwrap())
}

fn is_near(image: &DynamicImage, at: (u32, u32), colour: Rgb<u8>) -> bool {
    let pixel = image.to_rgb8()[at];
    pixel.0.iter().zip(colour.0).all(|(is, wanted)| is.abs_diff(wanted) < 12)
}

fn message(answer: &Answer) -> String {
    let body = answer.json();
    assert_eq!((answer.status, &body["code"]), (StatusCode::BAD_REQUEST, &json!("InvalidRequest")));
    body["message"].as_str().unwrap().to_owned()
}

const UNREADABLE: &str = "The source image is invalid or unsupported for rendering";

#[tokio::test]
async fn renders_each_format_at_the_size_asked_for() {
    let app = App::start().await;
    let clear = RgbaImage::from_fn(90, 30, |x, _| Rgba([255, 0, 0, if x < 45 { 0 } else { 255 }]));
    for (name, format, bytes) in [
        ("png", ImageFormat::Png, written(flag(), ImageFormat::Png)),
        ("jpg", ImageFormat::Jpeg, written(flag(), ImageFormat::Jpeg)),
        ("gif", ImageFormat::Gif, written(flag(), ImageFormat::Gif)),
        ("webp", ImageFormat::WebP, written(flag(), ImageFormat::WebP)),
        ("clear.webp", ImageFormat::WebP, written(clear, ImageFormat::WebP)),
        ("tiff", ImageFormat::Tiff, written(flag(), ImageFormat::Tiff)),
    ] {
        app.put(name, format.to_mime_type(), bytes).await;
    }
    for (name, accept, mime) in [
        ("png", "*/*", "image/png"),
        ("jpg", "*/*", "image/jpeg"),
        ("gif", "*/*", "image/gif"),
        ("webp", "*/*", "image/jpeg"),
        ("clear.webp", "*/*", "image/png"),
        ("tiff", "*/*", "image/jpeg"),
        ("png", "image/avif,image/webp", "image/webp"),
    ] {
        let answer = app.render(&format!("{name}?width=30&height=30"), accept).await;
        let (kind, image) = opened(&answer);
        assert_eq!((kind, image.width(), image.height()), (mime, 30, 30), "{name}");
        // Out of the middle, where the clear one is half there.
        assert!(name == "clear.webp" || is_near(&image, (15, 15), GREEN), "{name}");
    }
    let clear = app.render("clear.webp?width=45&resize=contain", "*/*").await;
    let clear = opened(&clear).1.to_rgba8();
    assert_eq!((clear[(5, 5)].0[3], clear[(40, 5)].0), (0, [255, 0, 0, 255]));

    let answer =
        app.render("png?width=45&resize=contain&format=origin&quality=50&download", "image/webp");
    let answer = answer.await;
    let (kind, image) = opened(&answer);
    assert_eq!((kind, image.width(), image.height()), ("image/png", 45, 15));
    assert!(is_near(&image, (2, 2), RED) && is_near(&image, (42, 12), BLUE));
    assert_eq!(answer.header("x-transformations"), "width:45,resizing_type:fit,quality:50");
    assert_eq!(answer.header("content-disposition"), "attachment; filename*=UTF-8''png");
    assert_eq!(answer.header("cache-control"), "no-cache");
    assert!(answer.headers.get_all("vary").iter().any(|value| value == "accept"));

    let forced = app.render("png?format=webp&width=30&height=30&resize=fill", "*/*").await;
    assert_eq!(
        forced.header("x-transformations"),
        "height:30,width:30,resizing_type:force,format:webp"
    );
    let (kind, image) = opened(&forced);
    assert!(kind == "image/webp" && is_near(&image, (2, 2), RED));
    for name in ["clear.webp", "gif"] {
        let modern = app.render(&format!("{name}?format=avif&width=30"), "*/*").await;
        assert_eq!(
            (modern.header("content-type"), &modern.bytes[4..12]),
            ("image/avif", &b"ftypavif"[..])
        );
    }
    let same = app.render("png", "*/*").await;
    assert_eq!((opened(&same).1.width(), same.header("x-transformations")), (90, ""));
}

#[tokio::test]
async fn sends_large_pictures_whole() {
    let app = App::start().await;
    let noisy = RgbImage::from_fn(400, 400, |x, y| {
        let grain = x.wrapping_mul(2_654_435_761) ^ y.wrapping_mul(40_503).rotate_left(x % 31);
        Rgb([grain as u8, (grain >> 8) as u8, (grain >> 16) as u8])
    });
    app.put("noisy", "image/png", written(noisy.clone(), ImageFormat::Png)).await;
    let answer = app.render("noisy", "*/*").await;
    assert!(answer.bytes.len() > 256 * 1024);
    assert_eq!(answer.header("content-length"), answer.bytes.len().to_string());
    assert_eq!(opened(&answer).1.into_rgb8(), noisy);
}

#[tokio::test]
async fn turns_pictures_upright_and_into_common_colours() {
    let app = App::start().await;
    let mut jpeg = vec![];
    let mut encoder = JpegEncoder::new_with_quality(&mut jpeg, 100);
    encoder.set_exif_metadata(exif_on_its_side(false)).unwrap();
    let wide = ColorProfile::new_display_p3().encode().unwrap();
    encoder.set_icc_profile(wide).unwrap();
    // As red as sRGB goes, which is less red than Display P3 can say.
    let red = RgbImage::from_pixel(90, 30, Rgb([234, 51, 35]));
    encoder.encode_image(&red).unwrap();
    app.put("photo.jpg", "image/jpeg", jpeg).await;
    let answer = app.render("photo.jpg?width=10&resize=contain", "*/*").await;
    let (_, image) = opened(&answer);
    assert_eq!((image.width(), image.height()), (10, 30));
    assert!(is_near(&image, (5, 5), RED));

    let mut webp = vec![];
    let mut encoder = WebPEncoder::new_lossless(&mut webp);
    encoder.set_exif_metadata(exif_on_its_side(true)).unwrap();
    encoder.set_icc_profile(b"no profile at all".to_vec()).unwrap();
    encoder.write_image(&flag(), 90, 30, ExtendedColorType::Rgb8).unwrap();
    app.put("photo.webp", "image/webp", webp).await;
    let answer = app.render("photo.webp?width=30&height=30", "*/*").await;
    let (_, image) = opened(&answer);
    assert_eq!((image.width(), image.height()), (30, 30));
    let whole = app.render("photo.webp", "*/*").await;
    let (_, whole) = opened(&whole);
    assert_eq!((whole.width(), whole.height()), (30, 90));
    assert!(is_near(&whole, (15, 5), RED) && is_near(&whole, (15, 85), BLUE));
}

fn moving(size: u32, frames: usize, repeat: Option<Repeat>) -> Vec<u8> {
    let mut bytes = vec![];
    let mut encoder = GifEncoder::new_with_speed(&mut bytes, 30);
    if let Some(repeat) = repeat {
        encoder.set_repeat(repeat).unwrap();
    }
    for n in 0..frames {
        let colour = if n % 2 == 0 { [255, 0, 0, 255] } else { [0, 0, 255, 255] };
        encoder.encode_frame(Frame::new(RgbaImage::from_pixel(size, size, Rgba(colour)))).unwrap();
    }
    drop(encoder);
    bytes
}

#[tokio::test]
async fn opens_a_large_scan() {
    let app = App::start().await;
    let scan = GrayImage::from_pixel(4500, 4500, Luma([90]));
    app.put("scan", "image/tiff", written(scan, ImageFormat::Tiff)).await;
    let answer = app.render("scan?width=10&height=10", "*/*").await;
    assert!(is_near(&opened(&answer).1, (5, 5), Rgb([90; 3])));
}

#[tokio::test]
async fn keeps_a_moving_picture_moving() {
    let app = App::start().await;
    app.put("moving.gif", "image/gif", moving(20, 70, None)).await;
    let answer = app.render("moving.gif?width=10&height=10", "image/webp").await;
    assert_eq!(answer.header("content-type"), "image/gif");
    let decoder = GifDecoder::new(Cursor::new(&answer.bytes)).unwrap();
    let frames = decoder.into_frames().collect_frames().unwrap();
    assert_eq!(frames.len(), 60);
    assert_eq!(frames[1].buffer()[(5, 5)].0, [0, 0, 255, 255]);
    assert_eq!(frames[1].buffer().dimensions(), (10, 10));

    let still = app.render("moving.gif?format=avif", "*/*").await;
    assert_eq!(still.header("content-type"), "image/avif");

    // Both without the last byte, which marks the end.
    for (name, frames) in [("still", 1), ("cut", 3)] {
        let mut bytes = moving(20, frames, None);
        bytes.pop();
        app.put(name, "image/gif", bytes).await;
        let answer = app.render(name, "*/*").await;
        assert_eq!(answer.status, StatusCode::OK);
        let decoder = GifDecoder::new(Cursor::new(&answer.bytes)).unwrap();
        assert_eq!(decoder.into_frames().collect_frames().unwrap().len(), frames);
    }

    for (repeat, times) in [
        (None, gif::Repeat::Finite(0)),
        (Some(Repeat::Finite(3)), gif::Repeat::Finite(3)),
        (Some(Repeat::Infinite), gif::Repeat::Infinite),
    ] {
        app.put(&format!("{times:?}.gif"), "image/gif", moving(20, 2, repeat)).await;
        let answer = app.render(&format!("{times:?}.gif?width=10"), "*/*").await;
        assert_eq!(gif::Decoder::new(&answer.bytes[..]).unwrap().repeat(), times);
    }
}

#[tokio::test]
async fn refuses_images_it_cannot_or_should_not_open() {
    let app = App::start().await;
    let whole = written(flag(), ImageFormat::Png);
    // Small to send, and `side` pixels each way to open, says the header.
    let on_a_screen = |side: u16, frames| {
        let mut bytes = moving(2, frames, None);
        bytes[6..8].copy_from_slice(&side.to_le_bytes());
        bytes[8..10].copy_from_slice(&side.to_le_bytes());
        bytes
    };
    let drawing = b"<svg xmlns='http://www.w3.org/2000/svg'/>".to_vec();
    for (name, mime, bytes) in [
        ("text", "image/png", b"no image".to_vec()),
        ("cut", "image/png", whole[..80].to_vec()),
        ("tiff", "image/tiff", b"II*\0and more".to_vec()),
        ("vast", "image/gif", on_a_screen(8000, 1)),
        ("long", "image/gif", on_a_screen(5500, 2)),
        ("heavy", "image/png", vec![0; 25_000_001]),
        ("drawing", "image/svg+xml", drawing.clone()),
    ] {
        app.put(name, mime, bytes).await;
    }
    let version =
        "insert into storage.objects (bucket_id, name, version) values ('open', 'lost', 'v')";
    app.database.run(version).await;
    for (path, expected) in [
        ("text", UNREADABLE),
        ("cut", UNREADABLE),
        ("tiff", UNREADABLE),
        ("drawing?format=webp", UNREADABLE),
        ("vast", "The source image resolution is too large to process"),
        ("long?width=1&height=1", "The source image frame resolution is too large to process"),
        ("heavy", "The source image file is too large to process"),
        ("text?width=x", "querystring/width must be integer"),
    ] {
        assert_eq!(message(&app.render(path, "*/*").await), expected, "{path}");
    }
    assert_eq!(app.render("lost", "*/*").await.json()["code"], "NoSuchKey");
    // There, but not to be opened, which is no reason to say it is not there.
    let lost = app.storage.path().join("open/lost");
    std::fs::create_dir_all(&lost).unwrap();
    std::os::unix::fs::symlink("v", lost.join("v")).unwrap();
    assert_eq!(app.render("lost", "*/*").await.json()["code"], "InternalError");
    let drawn = app.render("drawing?width=9", "image/webp").await;
    assert_eq!((drawn.header("content-security-policy"), &drawn.bytes), ("sandbox", &drawing));
}

#[tokio::test]
async fn shows_only_what_the_caller_may_see_as_it_was_signed() {
    let app = App::start().await;
    let (id, token) = app.user().await;
    let path = format!("images/{id}/flag.png");
    let made = app.call("POST", &format!("/storage/v1/object/{path}")).token(&token);
    let made = made.header("content-type", "image/png").body(written(flag(), ImageFormat::Png));
    assert_eq!(made.send().await.status, StatusCode::OK);
    let own = async |url: &str, token: &str| {
        app.call("GET", &format!("/storage/v1{url}")).token(token).send().await
    };
    let private = format!("/render/image/authenticated/{path}?width=9");
    assert_eq!(opened(&own(&private, &token).await).1.width(), 9);
    let refused = own(&format!("/render/image/authenticated/{path}?width=x"), &token).await;
    assert_eq!(message(&refused), "querystring/width must be integer");
    let (_, stranger) = app.user().await;
    assert_eq!(own(&private, &stranger).await.json()["code"], "NoSuchKey");
    let public = own(&format!("/render/image/public/{path}"), &token).await;
    assert_eq!(public.json()["code"], "NoSuchBucket");

    let signed = async |transform: Value| {
        let call = app.call("POST", &format!("/storage/v1/object/sign/{path}")).token(&token);
        call.json(json!({ "expiresIn": 60, "transform": transform })).send().await
    };
    let answer = signed(json!({ "width": 30, "height": 30, "format": "origin" })).await.json();
    let url = answer["signedURL"].as_str().unwrap();
    assert!(url.starts_with(&format!("/render/image/sign/{path}?token=")));
    let open = async |url: &str| {
        let call = app.call("GET", &format!("/storage/v1{url}"));
        call.header("accept", "image/webp").send().await
    };
    let shown = open(&format!("{url}&width=90")).await;
    let (kind, image) = opened(&shown);
    assert_eq!((kind, image.width(), image.height()), ("image/png", 30, 30));
    assert_eq!((shown.header("cache-control"), shown.header("expires").is_empty()), ("", false));

    // Whoever was shown a part was not given the whole.
    let whole = open(&url.replace("/render/image/", "/object/")).await;
    assert_eq!(whole.json()["code"], "InvalidSignature");

    let plain = signed(json!({})).await.json();
    assert!(plain["signedURL"].as_str().unwrap().starts_with("/object/sign/"));
    assert_eq!(message(&signed(json!(7)).await), "body/transform must be object");
    let wrong = signed(json!({ "quality": 1 })).await;
    assert_eq!(message(&wrong), "body/transform/quality must be >= 20");
    let odd = sign(json!({ "url": path, "transformations": "width:9,gravity:up" }));
    let odd = open(&format!("/render/image/sign/{path}?token={odd}")).await;
    assert_eq!(odd.json()["code"], "InvalidRequest");
    let upload = sign(json!({ "url": path, "scope": "upload" }));
    let upload = open(&format!("/render/image/sign/{path}?token={upload}")).await;
    assert_eq!(upload.json()["code"], "InvalidSignature");
}
