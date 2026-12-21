//! Conservative additional response policies, never replacements for origin CSP.

use crate::ParseError;
use std::collections::HashSet;

pub(crate) fn validate(policy: &str) -> Result<&str, ParseError> {
    if policy.is_empty()
        || policy.len() > 1024
        || !policy.is_ascii()
        || policy.chars().any(char::is_control)
    {
        return Err(ParseError::Invalid("invalid CSP policy"));
    }
    let mut seen = HashSet::new();
    for directive in policy.split(';') {
        let mut tokens = directive.split_whitespace();
        let Some(name) = tokens.next() else { continue };
        if !matches!(
            name,
            "default-src"
                | "script-src"
                | "script-src-elem"
                | "script-src-attr"
                | "style-src"
                | "style-src-elem"
                | "style-src-attr"
                | "img-src"
                | "font-src"
                | "media-src"
                | "object-src"
                | "connect-src"
                | "frame-src"
                | "child-src"
                | "worker-src"
                | "base-uri"
                | "form-action"
                | "frame-ancestors"
        ) || !seen.insert(name)
            || !matches!(tokens.next(), Some("'none'" | "'self'"))
            || tokens.next().is_some()
        {
            return Err(ParseError::Unsupported("CSP outside restrictive subset"));
        }
    }
    if seen.is_empty() {
        return Err(ParseError::Invalid("empty CSP policy"));
    }
    Ok(policy.trim())
}
