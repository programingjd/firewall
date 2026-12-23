use std::fmt::{Display, Formatter};

#[derive(Debug, PartialEq)]
pub enum Error {
    IpRangeFetchError { reason: String },
}

impl Display for Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::IpRangeFetchError { ref reason } => {
                write!(f, "failed to fetch github hook ip ranges: {reason}")
            }
        }
    }
}

impl std::error::Error for Error {}

impl Error {
    pub(crate) fn new_ip_range_fetch_error(reason: impl Into<String>) -> Self {
        Self::IpRangeFetchError {
            reason: reason.into(),
        }
    }
}
