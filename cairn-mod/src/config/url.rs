//! URL normalization: lowercase scheme and host,
//! default port removed, trailing slash removed. Two URLs name the same host
//! when their normalized forms are equal.

/// A URL in normalized form.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NormalizedUrl(String);

impl NormalizedUrl {
    /// Normalize an absolute URL of any scheme.
    ///
    /// # Errors
    ///
    /// Not an absolute URL with a host, or one carrying credentials or a
    /// fragment.
    pub fn parse(input: &str) -> Result<Self, String> {
        normalize_url(input)
    }

    /// Normalize a URL that must use `scheme`.
    ///
    /// # Errors
    ///
    /// As [`NormalizedUrl::parse`], or another scheme.
    pub fn with_scheme(input: &str, scheme: &str) -> Result<Self, String> {
        let url = normalize_url(input)?;
        if url.scheme() == scheme {
            Ok(url)
        } else {
            Err(format!("not a {scheme} URL"))
        }
    }

    /// Normalize a URL that must be https.
    ///
    /// # Errors
    ///
    /// As [`NormalizedUrl::with_scheme`].
    pub fn https(input: &str) -> Result<Self, String> {
        Self::with_scheme(input, "https")
    }

    /// The normalized text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The scheme.
    pub fn scheme(&self) -> &str {
        self.0.split_once("://").map_or("", |(s, _)| s)
    }
}

impl std::fmt::Display for NormalizedUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Normalize a URL for comparison: lowercase scheme and host, the
/// scheme's default port removed, trailing slashes removed from the path.
/// The query, if any, is kept as written.
///
/// # Errors
///
/// Not an absolute URL with a host, or one carrying credentials or a
/// fragment.
pub fn normalize_url(input: &str) -> Result<NormalizedUrl, String> {
    let url = ::url::Url::parse(input.trim()).map_err(|e| format!("not a URL: {e}"))?;
    let host = url.host_str().ok_or("the URL has no host")?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("the URL carries credentials".to_owned());
    }
    if url.fragment().is_some() {
        return Err("the URL carries a fragment".to_owned());
    }
    // `Url` already lowercases the scheme and a special scheme's host, and
    // drops a special scheme's default port. Lowercase the host for any
    // other scheme too.
    let mut out = format!("{}://{}", url.scheme(), host.to_ascii_lowercase());
    if let Some(port) = url.port() {
        out.push(':');
        out.push_str(&port.to_string());
    }
    out.push_str(url.path().trim_end_matches('/'));
    if let Some(q) = url.query() {
        out.push('?');
        out.push_str(q);
    }
    Ok(NormalizedUrl(out))
}
