use thiserror::Error;

#[derive(Debug, Error)]
pub enum PkiError {
    #[error("certificate generation error: {0}")]
    Rcgen(#[from] rcgen::Error),

    #[error("X.509 parsing error: {0}")]
    X509Parse(String),

    #[error("PEM parsing error: {0}")]
    PemParse(String),

    #[error("TLS configuration error: {0}")]
    TlsConfig(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("missing expected certificate attribute: {0}")]
    MissingAttribute(String),

    #[error("cryptographic error: {0}")]
    Crypto(String),
}
