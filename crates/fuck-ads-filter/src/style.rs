//! Restricted, inert cosmetic style declarations.
use crate::{ParseError, cosmetic::validate_selector};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Hash)]
pub struct StyleRule {
    pub selector: String,
    pub declarations: String,
}

pub fn parse(body: &str) -> Result<Option<StyleRule>, ParseError> {
    let Some((selector, tail)) = body.split_once(":style(") else {
        return Ok(None);
    };
    let declarations = tail
        .strip_suffix(')')
        .ok_or(ParseError::Invalid("unterminated style"))?;
    let selector = selector.trim();
    validate_selector(selector)?;
    if body.len() > 8192
        || body.contains(['\\', '{', '}', '@'])
        || body.contains("/*")
        || body.contains("*/")
        || body.chars().any(char::is_control)
    {
        return Err(ParseError::Invalid("unsafe style syntax"));
    }
    let mut normalized = Vec::new();
    for declaration in declarations.split(';') {
        let declaration = declaration.trim();
        if declaration.is_empty() {
            continue;
        }
        let (property, value) = declaration
            .split_once(':')
            .ok_or(ParseError::Invalid("invalid style declaration"))?;
        let property = property.trim().to_ascii_lowercase();
        let value = value.trim().to_ascii_lowercase();
        let (value, important) = match value.strip_suffix("!important") {
            Some(value) => (value.trim(), true),
            None => (value.as_str(), false),
        };
        let allowed = match property.as_str() {
            "display" => matches!(
                value,
                "none" | "block" | "inline" | "inline-block" | "contents" | "flex" | "grid"
            ),
            "visibility" => matches!(value, "hidden" | "collapse" | "visible"),
            "overflow" | "overflow-x" | "overflow-y" => {
                matches!(value, "hidden" | "clip" | "visible" | "auto" | "scroll")
            }
            _ => false,
        };
        if !allowed {
            return Err(ParseError::Unsupported(
                "style declaration outside inert subset",
            ));
        }
        normalized.push(format!(
            "{property}:{value}{}",
            if important { "!important" } else { "" }
        ));
    }
    if normalized.is_empty() {
        return Err(ParseError::Invalid("empty style declarations"));
    }
    Ok(Some(StyleRule {
        selector: selector.to_string(),
        declarations: normalized.join(";"),
    }))
}
