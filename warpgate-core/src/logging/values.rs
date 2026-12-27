use std::collections::HashMap;
use std::fmt::Debug;
use std::ops::DerefMut;

use serde::Serialize;
use tracing::field::Visit;
use tracing_core::Field;

pub type SerializedRecordValuesInner = HashMap<&'static str, String>;

#[derive(Serialize, Debug)]
pub struct SerializedRecordValues(SerializedRecordValuesInner);

impl SerializedRecordValues {
    pub fn new() -> Self {
        Self(HashMap::new())
    }

    /// Escapes control and bidirectional characters in every value, for the
    /// sinks that print or forward the values as text lines.
    pub fn escape_control_chars(&mut self) {
        for value in self.0.values_mut() {
            if let std::borrow::Cow::Owned(escaped) = super::escape::escape_control_chars(value) {
                *value = escaped;
            }
        }
    }

    pub fn into_values(self) -> SerializedRecordValuesInner {
        self.0
    }
}

impl std::ops::Deref for SerializedRecordValues {
    type Target = SerializedRecordValuesInner;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for SerializedRecordValues {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

pub struct RecordVisitor<'a> {
    values: &'a mut SerializedRecordValues,
}

impl<'a> RecordVisitor<'a> {
    pub const fn new(values: &'a mut SerializedRecordValues) -> Self {
        Self { values }
    }
}

impl Visit for RecordVisitor<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.values.insert(field.name(), value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.values.insert(field.name(), format!("{value:?}"));
    }
}
