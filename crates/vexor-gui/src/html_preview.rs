//! Read-only pixels, never a browser session: one disposable render and one cached page per GUI.

mod chromium;
mod input;

use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::{anyhow, Result};
use parking_lot::Mutex;
use tokio::sync::oneshot;
use vexor_core::model::HttpResponse;

struct Tile<T> {
    x: u32,
    y: u32,
    image: T,
}

struct Page<T> {
    size: [u32; 2],
    content: [u32; 2],
    tiles: Vec<Tile<T>>,
}

type Pixels = Page<egui::ColorImage>;
type Textures = Page<egui::TextureHandle>;

struct Worker {
    cancel: Option<oneshot::Sender<()>>,
    thread: JoinHandle<Result<Pixels>>,
}

impl Worker {
    fn cancel(&mut self) {
        if let Some(tx) = self.cancel.take() {
            let _ = tx.send(());
        }
    }
}

#[derive(Default)]
struct Slot {
    document: Option<egui::Id>,
    worker: Option<Worker>,
    result: Option<Result<Textures, String>>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        // The worker does not hold an egui Context. Closing the GUI reaps its browser and
        // removes the temporary profile before the process exits.
        if let Some(mut worker) = self.worker.take() {
            worker.cancel();
            let _ = worker.thread.join();
        }
    }
}

pub(crate) fn show(ui: &mut egui::Ui, document_id: egui::Id, response: &HttpResponse) {
    let slot = ui.ctx().data_mut(|data| {
        data.get_temp_mut_or_default::<Arc<Mutex<Slot>>>(egui::Id::new("offline-html-preview"))
            .clone()
    });
    let mut slot = slot.lock();
    if slot.document != Some(document_id) {
        slot.document = Some(document_id);
        slot.result = None;
        if let Some(worker) = &mut slot.worker {
            worker.cancel();
        }
    }
    if slot.worker.as_ref().is_some_and(|w| w.thread.is_finished()) {
        let worker = slot.worker.take().unwrap();
        let outcome = worker.thread.join().unwrap_or_else(|_| Err(anyhow!("preview worker stopped")));
        // Even A -> B -> A while A was running never adopts a cancelled result.
        if worker.cancel.is_some() {
            slot.result = Some(outcome.map(|p| upload(ui.ctx(), p)).map_err(|e| format!("{e:#}")));
        }
    }
    if slot.worker.is_none() && slot.result.is_none() {
        let side = ui.input(|i| i.max_texture_side.min(1024) as u32);
        let start = || -> Result<Worker> {
            let input = input::Input::capture(response)?;
            let (cancel, rx) = oneshot::channel();
            let thread = std::thread::Builder::new().name("offline-html-preview".into()).spawn(move || {
                chromium::render(input, side, rx)
            })?;
            Ok(Worker { cancel: Some(cancel), thread })
        };
        match start() {
            Ok(worker) => slot.worker = Some(worker),
            Err(e) => slot.result = Some(Err(format!("{e:#}"))),
        }
    }
    match &slot.result {
        None => {
            ui.label("Rendering an offline snapshot…");
            ui.ctx().request_repaint_after(Duration::from_millis(60));
        }
        Some(Err(message)) => {
            ui.label(format!("HTML preview unavailable: {message}. Raw and Pretty remain available."));
        }
        Some(Ok(page)) => {
            ui.small("Offline snapshot · scripts, links and external resources are disabled");
            if page.size != page.content {
                ui.small(format!("Showing the top-left {} × {} of {} × {} CSS pixels.",
                    page.size[0], page.size[1], page.content[0], page.content[1]));
            }
            egui::ScrollArea::both().id_salt(document_id.with("preview-scroll")).show(ui, |ui| {
                let (rect, _) = ui.allocate_exact_size(
                    egui::vec2(page.size[0] as f32, page.size[1] as f32), egui::Sense::hover(),
                );
                let uv = egui::Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1.0, 1.0));
                for tile in &page.tiles {
                    let origin = rect.min + egui::vec2(tile.x as f32, tile.y as f32);
                    let rect = egui::Rect::from_min_size(origin, tile.image.size_vec2());
                    if ui.is_rect_visible(rect) {
                        ui.painter().image(tile.image.id(), rect, uv, egui::Color32::WHITE);
                    }
                }
            });
        }
    }
}

fn upload(ctx: &egui::Context, page: Pixels) -> Textures {
    Page {
        size: page.size,
        content: page.content,
        tiles: page.tiles.into_iter().map(|tile| Tile {
            x: tile.x,
            y: tile.y,
            image: ctx.load_texture("offline-html-tile", tile.image, egui::TextureOptions::LINEAR),
        }).collect(),
    }
}
