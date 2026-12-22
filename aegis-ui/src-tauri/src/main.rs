//! The desktop app. It has no rights of its own: it asks the daemon, as `aegisctl` does.

use aegis_common::descriptors::labels;
use aegis_common::device::Device;
use aegis_common::protocol::{Request, Response, ask as ask_daemon};
use serde::Serialize;

#[derive(Serialize)]
struct Listed {
    #[serde(flatten)]
    device: Device,
    /// What the device can do, in words.
    functions: Vec<&'static str>,
}

async fn in_background(request: Request) -> Result<Response, String> {
    tauri::async_runtime::spawn_blocking(move || ask_daemon(&request))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn ask(request: Request) -> Result<Response, String> {
    in_background(request).await
}

#[tauri::command]
async fn devices() -> Result<Vec<Listed>, String> {
    let Response::Devices { devices } = in_background(Request::Devices).await? else {
        return Err("the daemon gave another answer than expected. Do the versions match?".into());
    };
    Ok(devices
        .into_iter()
        .map(|device| Listed { functions: labels(&device.interfaces), device })
        .collect())
}

fn main() {
    let app = tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![ask, devices])
        .run(tauri::generate_context!());
    if let Err(e) = app {
        eprintln!("aegis-ui: {e}");
        std::process::exit(1);
    }
}
