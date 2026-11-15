//! The Ozone schema versions the import knows: Ozone's migration names, in
//! the order its migration index exports them (which is the order it runs
//! them, and not the names' sort order: `_20240430T211332580Z` runs after
//! `_20240506T225055595Z`). A source database's version is the last of
//! these its `kysely_migration` table holds.

/// Every Ozone migration name the import knows, in Ozone's order.
pub const OZONE_MIGRATIONS: [&str; 56] = [
    "_20231219T205730722Z",
    "_20240116T085607200Z",
    "_20240201T051104136Z",
    "_20240208T213404429Z",
    "_20240228T003647759Z",
    "_20240408T192432676Z",
    "_20240506T225055595Z",
    "_20240430T211332580Z",
    "_20240814T003647759Z",
    "_20240903T205730722Z",
    "_20240904T205730722Z",
    "_20241001T205730722Z",
    "_20241008T205730722Z",
    "_20241018T205730722Z",
    "_20241026T205730722Z",
    "_20241220T144630860Z",
    "_20250204T003647759Z",
    "_20250211T003647759Z",
    "_20250211T132135150Z",
    "_20250221T132135150Z",
    "_20250404T201720309Z",
    "_20250415T201720309Z",
    "_20250417T201720309Z",
    "_20250609T110704000Z",
    "_20250618T180246000Z",
    "_20250701T000000000Z",
    "_20250715T000000000Z",
    "_20250718T150931000Z",
    "_20250813T000000000Z",
    "_20250923T000000000Z",
    "_20251008T120000000Z",
    "_20260210T154806448Z",
    "_20260219T164523000Z",
    "_20260219T165302248Z",
    "_20260225T000000000Z",
    "_20260313T000000000Z",
    "_20260318T152058935Z",
    "_20260428T000000000Z",
    "_20260513T202941104Z",
    "_20260602T120000000Z",
    "_20260617T210022765Z",
    "_20260720T000000000Z",
    "_20260731T000000000Z",
    "_20260810T000000000Z",
    "_20260922T153505234Z",
    "_20260928T000000000Z",
    "_20261002T000000000Z",
    "_20261005T000000000Z",
    "_20261005T000000001Z",
    "_20261008T000000000Z",
    "_20261008T000000001Z",
    "_20261012T000000000Z",
    "_20261016T000000000Z",
    "_20261016T174053481Z",
    "_20261020T000000000Z",
    "_20261026T154047943Z",
];

/// The position of `name` in [`OZONE_MIGRATIONS`], if the import knows it.
pub fn position(name: &str) -> Option<usize> {
    OZONE_MIGRATIONS.iter().position(|m| *m == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sandbox driver's list (`tests/fixtures/ozone/MIGRATIONS`, which
    /// bounds its `migrate` verb) is this list, line for line.
    #[test]
    fn the_sandbox_migrations_file_is_the_embedded_list() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/ozone/MIGRATIONS"
        );
        let text = std::fs::read_to_string(path).expect("MIGRATIONS");
        assert!(
            text.ends_with('\n') && !text.ends_with("\n\n"),
            "one final line feed"
        );
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines, OZONE_MIGRATIONS);
        let mut unique = lines.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), 56);
        for name in OZONE_MIGRATIONS {
            let b = name.as_bytes();
            assert!(
                b.len() == 20
                    && b[0] == b'_'
                    && b[9] == b'T'
                    && b[19] == b'Z'
                    && b[1..9].iter().chain(&b[10..19]).all(u8::is_ascii_digit),
                "{name}"
            );
        }
        assert_eq!(position("_20250923T000000000Z"), Some(29));
        assert_eq!(position("_20240228T003647759Z"), Some(4));
    }
}
