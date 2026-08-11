//! Architecture names, as the store spells them.

/// Map a target triple, or a bare architecture, to the names already used in
/// the store. Anything unrecognised passes through untouched.
pub fn map_arch(triple: &str) -> String {
    let arch = triple.split('-').next().unwrap_or(triple);
    match arch {
        "x86_64" => "amd64".to_string(),
        "aarch64" => "arm64".to_string(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arch_maps_to_the_names_already_in_the_store() {
        assert_eq!(map_arch("x86_64-unknown-linux-gnu"), "amd64");
        assert_eq!(map_arch("aarch64-unknown-linux-gnu"), "arm64");
        assert_eq!(map_arch("x86_64"), "amd64");
        assert_eq!(map_arch("aarch64"), "arm64");
        assert_eq!(map_arch("riscv64gc-unknown-linux-gnu"), "riscv64gc");
    }
}
