use cm_pki::extract_client_identity_with_role;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::Connected;
use tracing::{debug, warn};

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Connection metadata attached to every Tonic request via `request.extensions().get::<TlsConnectInfo>()`.
#[derive(Debug, Clone)]
pub struct TlsConnectInfo {
    pub remote_addr: Option<SocketAddr>,
    pub peer_cn: Option<String>,
    pub peer_serial: Option<String>,
    pub peer_role: Option<String>,
}

/// Wrapper around `tokio_rustls::server::TlsStream<TcpStream>` implementing Tonic's `Connected` trait.
pub struct TlsStreamWrapper {
    inner: TlsStream<TcpStream>,
    connect_info: TlsConnectInfo,
}

impl TlsStreamWrapper {
    pub fn connect_info(&self) -> &TlsConnectInfo {
        &self.connect_info
    }
}

impl Connected for TlsStreamWrapper {
    type ConnectInfo = TlsConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.connect_info.clone()
    }
}

impl AsyncRead for TlsStreamWrapper {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TlsStreamWrapper {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Spawns an asynchronous accept loop that performs TLS 1.3 (or mTLS 1.3) handshakes concurrently
/// and yields accepted `TlsStreamWrapper`s suitable for `tonic::transport::Server::serve_with_incoming_shutdown`.
pub fn tls_incoming(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    require_client_cert: bool,
    mut shutdown: watch::Receiver<bool>,
) -> ReceiverStream<io::Result<TlsStreamWrapper>> {
    let (tx, rx) = mpsc::channel(128);

    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                res = listener.accept() => res,
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
            };

            let (tcp_stream, remote_addr) = match accepted {
                Ok(pair) => pair,
                Err(err) => {
                    warn!(error = %err, "TCP accept error");
                    continue;
                }
            };

            let _ = tcp_stream.set_nodelay(true);
            let acceptor = acceptor.clone();
            let tx = tx.clone();

            tokio::spawn(async move {
                let tls_res =
                    tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp_stream)).await;

                let tls_stream = match tls_res {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(err)) => {
                        debug!(%remote_addr, error = %err, "TLS handshake rejected");
                        return;
                    }
                    Err(_) => {
                        debug!(%remote_addr, "TLS handshake timed out");
                        return;
                    }
                };

                let (peer_cn, peer_serial, peer_role) = match tls_stream
                    .get_ref()
                    .1
                    .peer_certificates()
                {
                    Some(certs) if !certs.is_empty() => {
                        match extract_client_identity_with_role(certs[0].as_ref()) {
                            Ok((cn, serial, role)) => (Some(cn), Some(serial), role),
                            Err(err) => {
                                warn!(%remote_addr, error = %err, "failed to parse client certificate identity");
                                if require_client_cert {
                                    return;
                                }
                                (None, None, None)
                            }
                        }
                    }
                    _ => {
                        if require_client_cert {
                            warn!(%remote_addr, "mTLS connection missing peer certificate");
                            return;
                        }
                        (None, None, None)
                    }
                };

                let wrapper = TlsStreamWrapper {
                    inner: tls_stream,
                    connect_info: TlsConnectInfo {
                        remote_addr: Some(remote_addr),
                        peer_cn,
                        peer_serial,
                        peer_role,
                    },
                };

                let _ = tx.send(Ok(wrapper)).await;
            });
        }
    });

    ReceiverStream::new(rx)
}
