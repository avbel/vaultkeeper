//! A text kept as its key and values, so it can be shown again after the language changed.

use std::{borrow::Cow, fmt};

use fluent_bundle::{FluentArgs, FluentValue};
use serde::{Deserialize, Serialize};

/// A value inside a [`Message`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Arg {
    Text(String),
    Number(i64),
    /// Translated together with the message around it.
    Message(Box<Message>),
}

/// What to tell the user. `Display` gives the text in the current language, so whatever outlives
/// a language change (an error on screen, a notice waiting for a window) is kept as this.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Message {
    Key {
        key: Cow<'static, str>,
        args: Vec<(Cow<'static, str>, Arg)>,
    },
    /// Text in no particular language: a server's answer, a file name, an operating system error.
    Verbatim(String),
}

/// The message with this key; values are added with [`Message::with`].
#[must_use]
pub const fn msg(key: &'static str) -> Message {
    Message::Key {
        key: Cow::Borrowed(key),
        args: Vec::new(),
    }
}

impl Message {
    #[must_use]
    pub fn with(mut self, name: &'static str, value: impl Into<Arg>) -> Self {
        if let Self::Key { args, .. } = &mut self {
            args.push((Cow::Borrowed(name), value.into()));
        }
        self
    }

    /// The text for logs, which stay in English.
    #[must_use]
    pub fn english(&self) -> String {
        self.text_in(super::ENGLISH)
    }

    pub(crate) fn text_in(&self, locale: usize) -> String {
        match self {
            Self::Verbatim(text) => text.clone(),
            Self::Key { key, args } => {
                let mut values = FluentArgs::with_capacity(args.len());
                for (name, arg) in args {
                    let value = match arg {
                        Arg::Text(text) => FluentValue::from(text.as_str()),
                        Arg::Number(number) => FluentValue::from(*number),
                        Arg::Message(message) => FluentValue::from(message.text_in(locale)),
                    };
                    values.set(name.as_ref(), value);
                }
                super::resolve_in(locale, key, Some(&values))
            }
        }
    }
}

impl fmt::Display for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text_in(super::ACTIVE.load(std::sync::atomic::Ordering::Acquire)))
    }
}

impl From<String> for Message {
    fn from(text: String) -> Self {
        Self::Verbatim(text)
    }
}

impl From<&str> for Message {
    fn from(text: &str) -> Self {
        Self::Verbatim(text.to_owned())
    }
}

impl From<String> for Arg {
    fn from(text: String) -> Self {
        Self::Text(text)
    }
}

impl From<&str> for Arg {
    fn from(text: &str) -> Self {
        Self::Text(text.to_owned())
    }
}

impl From<i64> for Arg {
    fn from(number: i64) -> Self {
        Self::Number(number)
    }
}

impl From<Message> for Arg {
    fn from(message: Message) -> Self {
        Self::Message(Box::new(message))
    }
}
