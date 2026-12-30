//! Icons, version and manifest of the program.
fn main() {
    println!("cargo:rerun-if-changed=app.rc");
    println!("cargo:rerun-if-changed=app.manifest");
    embed_resource::compile("app.rc", version()).manifest_required().expect("the resources compile");
}

/// The version for the resources, which cannot read it themselves.
fn version() -> [String; 2] {
    let version = env!("CARGO_PKG_VERSION");
    [format!("VERSION_NUMBERS={},0", version.replace('.', ",")), format!("VERSION_TEXT=\"{version}\"")]
}
