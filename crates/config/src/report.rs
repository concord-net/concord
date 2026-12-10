mod cause;

use serde::Serialize;

use crate::lenient::Ignored;

pub use cause::{Cause, Platform, Reach};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Info,
    Warning,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Info => "info",
            Level::Warning => "warning",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Info(&'static str),
    Warn(Cause),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SubjectKind {
    Node,
    Listener,
}

impl SubjectKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SubjectKind::Node => "node",
            SubjectKind::Listener => "listener",
        }
    }
}

/// The node or listener a notice is about; its name opens the message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Subject {
    pub kind: SubjectKind,
    pub name: String,
}

/// A notice as the load records it. Its level and wording depend on the platform it is read for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    kind: Kind,
    path: String,
    key: Option<String>,
    subject: Option<Subject>,
    text: String,
}

impl Notice {
    pub fn new(kind: Kind, path: impl Into<String>, text: impl Into<String>) -> Self {
        Notice {
            kind,
            path: path.into(),
            key: None,
            subject: None,
            text: text.into(),
        }
    }

    /// The profile key the notice is about, the same for every place it was found, except a DNS
    /// upstream's, which carries its index.
    pub fn key(mut self, key: impl Into<String>) -> Self {
        self.key = Some(key.into());
        self
    }

    pub fn subject(mut self, kind: SubjectKind, name: impl Into<String>) -> Self {
        self.subject = Some(Subject {
            kind,
            name: name.into(),
        });
        self
    }

    fn read(&self, platform: Platform) -> Warning {
        let (level, code, consequence) = match self.kind {
            Kind::Info(code) => (Level::Info, code, ""),
            Kind::Warn(cause) if cause.reach().includes(platform) => {
                (Level::Warning, cause.code(), cause.consequence())
            }
            Kind::Warn(cause) => (Level::Info, cause.code(), ""),
        };
        let message = match &self.subject {
            Some(subject) => format!("{}: {}{consequence}", subject.name, self.text),
            None => format!("{}{consequence}", self.text),
        };
        Warning {
            level,
            code,
            path: self.path.clone(),
            message,
            key: self.key.clone(),
            subject: self.subject.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Warning {
    level: Level,
    /// Stable across releases, unlike `message`.
    code: &'static str,
    path: String,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<Subject>,
}

impl Warning {
    pub fn info(code: &'static str, path: impl Into<String>, message: impl Into<String>) -> Self {
        Notice::new(Kind::Info(code), path, message).read(Platform::TARGET)
    }

    pub fn level(&self) -> Level {
        self.level
    }

    pub fn code(&self) -> &'static str {
        self.code
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn key(&self) -> Option<&str> {
        self.key.as_deref()
    }

    pub fn subject(&self) -> Option<&Subject> {
        self.subject.as_ref()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoadReport {
    notices: Vec<Notice>,
    /// About nodes a proxy provider holds. A running core reads these from the provider, whose
    /// content moves on after the load.
    provider_nodes: Vec<Notice>,
}

impl LoadReport {
    pub fn report_ignored(&mut self, prefix: &str, notes: &[Ignored]) {
        for note in notes {
            let path = format!("{prefix}{}", note.key);
            self.add(Notice::new(note.kind, path, note.to_string()).key(&note.key));
        }
    }

    pub fn warn(&mut self, cause: Cause, path: impl Into<String>, message: impl Into<String>) {
        self.add(Notice::new(Kind::Warn(cause), path, message));
    }

    pub fn info(
        &mut self,
        code: &'static str,
        path: impl Into<String>,
        message: impl Into<String>,
    ) {
        self.add(Notice::new(Kind::Info(code), path, message));
    }

    pub fn add(&mut self, notice: Notice) {
        self.notices.push(notice);
    }

    pub(crate) fn add_provider_node(&mut self, notice: Notice) {
        self.provider_nodes.push(notice);
    }

    pub fn extend(&mut self, other: LoadReport) {
        self.notices.extend(other.notices);
        self.provider_nodes.extend(other.provider_nodes);
    }

    pub fn read(&self, platform: Platform) -> Vec<Warning> {
        let mut warnings = self.read_without_provider_nodes(platform);
        warnings.extend(self.read_provider_nodes(platform));
        warnings
    }

    pub fn read_without_provider_nodes(&self, platform: Platform) -> Vec<Warning> {
        self.notices
            .iter()
            .map(|notice| notice.read(platform))
            .collect()
    }

    pub fn read_provider_nodes(&self, platform: Platform) -> impl Iterator<Item = Warning> {
        self.provider_nodes
            .iter()
            .map(move |notice| notice.read(platform))
    }
}
