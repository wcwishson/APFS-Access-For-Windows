/// The variable `name` of this program. The programs it starts inherit all of them.
pub fn get(name: &str) -> Option<String> {
    std::env::var_os(name).map(|v| v.to_string_lossy().into_owned())
}
