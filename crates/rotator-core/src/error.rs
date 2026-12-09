use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("i/o error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("ssh key error: {0}")]
    Key(#[from] ssh_key::Error),
    #[error("invalid config: {0}")]
    Config(String),
    #[error("host key for {host} changed or is unknown; refusing to connect")]
    HostKeyChanged { host: String },
    #[error("{0}")]
    Remote(String),
    #[error("lockout guard: {0}")]
    Lockout(String),
    #[error("http error: {0}")]
    Http(String),
}

impl Error {
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Error::Io { path: path.into(), source }
    }
}

impl From<reqwest::Error> for Error {
    fn from(e: reqwest::Error) -> Self {
        Error::Http(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;
