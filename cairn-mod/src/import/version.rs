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

/// A source's version, from the names its `kysely_migration` holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceVersion {
    /// The newest applied name: the known one latest in Ozone's order, or,
    /// with names this build does not know, the greatest of those (Kysely
    /// orders by name).
    pub newest: String,
    /// The applied names this build does not know, sorted.
    pub unknown: Vec<String>,
    /// Whether the known applied names are the first names of
    /// [`OZONE_MIGRATIONS`], in order with none missing: the normal case.
    /// A source that is not is accepted and reported.
    pub prefix: bool,
}

impl SourceVersion {
    /// Classify the applied names, in any order. `None` when there are none.
    pub fn of(applied: &[String]) -> Option<Self> {
        let mut positions: Vec<usize> = Vec::new();
        let mut unknown: Vec<String> = Vec::new();
        for name in applied {
            match position(name) {
                Some(p) => positions.push(p),
                None => unknown.push(name.clone()),
            }
        }
        positions.sort_unstable();
        positions.dedup();
        unknown.sort();
        unknown.dedup();
        let prefix = positions.iter().enumerate().all(|(i, p)| i == *p);
        let newest = match unknown.last() {
            Some(u) => u.clone(),
            None => OZONE_MIGRATIONS[*positions.last()?].to_owned(),
        };
        Some(Self {
            newest,
            unknown,
            prefix,
        })
    }

    /// The position of the newest known applied name, if any is known.
    pub fn known_position(applied: &[String]) -> Option<usize> {
        applied.iter().filter_map(|n| position(n)).max()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn a_source_version_is_its_newest_name_in_ozones_order() {
        assert_eq!(SourceVersion::of(&[]), None);
        // The one name whose order is not its sort order.
        let first8: Vec<String> = OZONE_MIGRATIONS[..8]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let v = SourceVersion::of(&first8).unwrap();
        assert_eq!(v.newest, "_20240430T211332580Z");
        assert!(v.prefix && v.unknown.is_empty());
        let all: Vec<String> = OZONE_MIGRATIONS.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(
            SourceVersion::of(&all).unwrap().newest,
            OZONE_MIGRATIONS[55]
        );
        // A gap: accepted, reported as no prefix.
        let gap = names(&[OZONE_MIGRATIONS[0], OZONE_MIGRATIONS[2]]);
        let v = SourceVersion::of(&gap).unwrap();
        assert!(!v.prefix);
        assert_eq!(v.newest, OZONE_MIGRATIONS[2]);
        // A newer Ozone.
        let mut newer = all.clone();
        newer.push("_20270101T000000000Z".to_owned());
        let v = SourceVersion::of(&newer).unwrap();
        assert_eq!(v.unknown, ["_20270101T000000000Z"]);
        assert_eq!(v.newest, "_20270101T000000000Z");
        assert!(v.prefix);
        assert_eq!(SourceVersion::known_position(&newer), Some(55));
    }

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
