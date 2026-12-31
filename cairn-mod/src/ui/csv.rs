//! CSV files: the cells an export writes and the rows an import reads.

/// `v` as a CSV cell. A leading `=`, `+`, `-`, `@`, tab or CR gets a `'`
/// before it, so that a spreadsheet does not run it.
#[must_use]
pub fn cell(v: &str) -> String {
    let guard = if v.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        "'"
    } else {
        ""
    };
    format!("\"{guard}{}\"", v.replace('"', "\"\""))
}

/// One line of cells ([`cell`]), its line break included.
#[must_use]
pub fn line<S: AsRef<str>>(cells: impl IntoIterator<Item = S>) -> String {
    let mut out = cells
        .into_iter()
        .map(|c| cell(c.as_ref()))
        .collect::<Vec<_>>()
        .join(",");
    out.push_str("\r\n");
    out
}

/// The rows of `text`: cells apart by commas, a quoted cell holding commas,
/// line breaks and doubled quotes. Blank lines are left out.
#[must_use]
pub fn rows(text: &str) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    let (mut row, mut cell) = (Vec::new(), String::new());
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    let mut end = |row: &mut Vec<String>, cell: &mut String| {
        row.push(std::mem::take(cell));
        let done = std::mem::take(row);
        if done.iter().any(|c| !c.trim().is_empty()) {
            out.push(done);
        }
    };
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                chars.next();
                cell.push('"');
            }
            '"' if quoted => quoted = false,
            '"' if cell.trim().is_empty() => {
                cell.clear();
                quoted = true;
            }
            ',' if !quoted => row.push(std::mem::take(&mut cell)),
            '\n' | '\r' if !quoted => end(&mut row, &mut cell),
            c => cell.push(c),
        }
    }
    end(&mut row, &mut cell);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cell_is_quoted_and_never_a_formula() {
        assert_eq!(cell("a \"b\", c"), "\"a \"\"b\"\", c\"");
        for v in ["=1+1", "+1", "-1", "@x", "\tx", "\rx"] {
            assert!(cell(v).starts_with("\"'"), "{v:?}");
        }
        assert_eq!(line(["a", "=b"]), "\"a\",\"'=b\"\r\n");
    }

    #[test]
    fn rows_read_back_what_a_line_wrote() {
        let text = line(["did", "a,\"b\"\nc"]) + "\r\n x , \"y\" \n\n";
        assert_eq!(
            rows(&text),
            [vec!["did", "a,\"b\"\nc"], vec![" x ", "y "]]
                .map(|r| r.into_iter().map(str::to_owned).collect::<Vec<_>>())
        );
        assert!(rows("").is_empty());
    }
}
