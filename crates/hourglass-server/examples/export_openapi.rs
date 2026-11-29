//! Regenerates the workspace root `openapi.json` from `hourglass_server::openapi_json_string()`.

use std::path::PathBuf;

fn main() {
    let out_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../openapi.json");
    let spec_json = hourglass_server::openapi_json_string();
    std::fs::write(&out_path, spec_json.as_bytes()).expect("write root openapi.json");
    println!("wrote {}", out_path.display());
}
