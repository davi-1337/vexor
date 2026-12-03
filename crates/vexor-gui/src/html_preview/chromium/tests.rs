use super::*;
use std::io::ErrorKind;
use std::net::TcpListener;
use vexor_core::model::HttpResponse;

fn render_fixture(markup: &str) -> Pixels {
    let response = HttpResponse { body: markup.as_bytes().to_vec(), ..Default::default() };
    let (_keep_open, rx) = oneshot::channel();
    render(Input::capture(&response).unwrap(), 512, rx).unwrap()
}

fn pixel(page: &Pixels, x: u32, y: u32) -> egui::Color32 {
    for tile in &page.tiles {
        let [w, h] = tile.image.size;
        if x >= tile.x && y >= tile.y && x < tile.x + w as u32 && y < tile.y + h as u32 {
            return tile.image.pixels[(y - tile.y) as usize * w + (x - tile.x) as usize];
        }
    }
    panic!("no rendered tile at {x}, {y}");
}

#[test]
#[ignore = "requires an installed sandbox-capable Chromium; performs no site navigation"]
fn chromium_paints_styled_text_and_later_tiles() {
    let page = render_fixture("<!doctype html><style>body{margin:0}.banner{height:1100px;background:#125192;color:white;font:40px sans-serif}footer{height:120px;background:#ebaa19}</style><div class=banner>Offline preview</div><footer>Below the fold</footer>");
    assert_eq!(pixel(&page, 700, 870), egui::Color32::from_rgb(0x12, 0x51, 0x92));
    assert_eq!(pixel(&page, 700, 1190), egui::Color32::from_rgb(0xeb, 0xaa, 0x19));
    // The white foreground really paints glyphs rather than just coloring a pair of boxes.
    assert!((0..55).any(|y| (0..300).any(|x| pixel(&page, x, y) == egui::Color32::WHITE)));
}

#[test]
#[ignore = "requires an installed sandbox-capable Chromium; uses only a private loopback canary"]
fn chromium_blocks_scripts_navigation_frames_and_resource_loads() {
    // Accept no request and send no response. Even an attempted connection is a failure.
    let canary = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    canary.set_nonblocking(true).unwrap();
    let addr = canary.local_addr().unwrap();
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("red.svg");
    std::fs::write(&path, r#"<svg xmlns="http://www.w3.org/2000/svg" width="100" height="100"><rect width="100" height="100" fill="red"/></svg>"#).unwrap();
    let path = path.to_string_lossy().replace('\\', "/");
    let file = format!("file:///{}", path.trim_start_matches('/'));
    let markup = format!(r#"<!doctype html><head>
        <base href="http://{addr}/"><link rel=preconnect href="http://{addr}"><link rel=prefetch href="http://{addr}/prefetch">
        <meta http-equiv=refresh content="0;url=data:text/html,replaced">
        <style>body{{margin:0;background:#397854 url('{file}')}}.canary{{width:100px;height:100px;background-image:url('http://{addr}/pixel')}}</style>
        </head><body onload="document.body.style.background='red'">
        <script>document.body.style.background='red'</script>
        <iframe style="position:absolute;inset:0;width:100%;height:100%" srcdoc="<body bgcolor=red>"></iframe>
        <img src="http://{addr}/image"><div class=canary></div></body>"#);
    let page = render_fixture(&markup);
    assert_eq!(pixel(&page, 40, 40), egui::Color32::from_rgb(0x39, 0x78, 0x54));
    assert_eq!(pixel(&page, 500, 300), egui::Color32::from_rgb(0x39, 0x78, 0x54));
    assert_eq!(canary.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
}
