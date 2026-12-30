//! Packs the program in `APFSACCESS_PACKAGE` into the launcher, and adds its icon and version.
#[allow(dead_code)]
#[path = "src/package.rs"]
mod package;

fn main() {
    // Libraries come from Windows only: the launcher runs as administrator from a folder where
    // anybody could leave a library with the name of one it needs.
    println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    println!("cargo:rerun-if-env-changed=APFSACCESS_PACKAGE");
    for file in ["src/package.rs", "launcher.rc"] {
        println!("cargo:rerun-if-changed={file}");
    }
    let packed = match std::env::var_os("APFSACCESS_PACKAGE") {
        Some(folder) => {
            println!("cargo:rerun-if-changed={}", folder.to_string_lossy());
            package::pack(folder.as_ref()).expect("the package can be packed")
        }
        None => Vec::new(),
    };
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets it"));
    std::fs::write(out.join("package.bin"), packed).expect("the build folder is writable");
    embed_resource::compile("launcher.rc", version()).manifest_required().expect("the resources compile");
}

/// The version for the resources, which cannot read it themselves.
fn version() -> [String; 2] {
    let version = env!("CARGO_PKG_VERSION");
    [format!("VERSION_NUMBERS={},0", version.replace('.', ",")), format!("VERSION_TEXT=\"{version}\"")]
}
