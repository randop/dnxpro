//! Network socket helpers for the reactor (plan section 7.4).

pub mod sockopt;
pub mod tcp;
pub mod udp;

pub use tcp::{TcpAcceptPost, TcpRecvPost, TcpSendPost};
pub use udp::{UdpSendPost, UdpSocket, DEFAULT_RECV_SLOTS};
