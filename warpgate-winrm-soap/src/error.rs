/// Why an envelope could not be parsed. None of these are panics: hostile or broken input always
/// ends up here.
#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("input is {size} bytes, limit is {limit}")]
    TooLarge { size: usize, limit: usize },
    #[error("elements are nested deeper than {limit} levels")]
    TooDeep { limit: usize },
    #[error("document has more than {limit} elements")]
    TooManyElements { limit: usize },
    #[error("DOCTYPE declarations are not allowed in SOAP messages")]
    DocType,
    #[error("unknown or unsupported entity reference `&{0};`")]
    BadEntity(String),
    #[error("input is not valid UTF-8 or BOM-marked UTF-16 text")]
    BadEncoding,
    /// The same element appears twice where only one is meaningful. Parsers
    /// disagree about which one wins, so the message is refused rather than
    /// audited as one reading of it.
    #[error("`{0}` appears more than once")]
    Duplicate(&'static str),
    /// A list is longer than [`Limits::max_items`](crate::Limits::max_items) where an item
    /// that is not read could change what the message does.
    #[error("more than {limit} `{what}` elements")]
    TooManyItems { what: &'static str, limit: usize },
    #[error("malformed XML: {0}")]
    Xml(#[from] quick_xml::Error),
    #[error("document ended before all elements were closed")]
    Truncated,
    #[error("document root is not a SOAP Envelope")]
    NotAnEnvelope,
}
