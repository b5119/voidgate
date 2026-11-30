#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Upstream resolver deadline tests. Loopback only.

mod common;

use std::time::Duration;

use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::time::timeout;
use voidgate::resolver::error::ResolverError;
use voidgate::resolver::{Resolver, Transport};

/// A full accept queue makes Linux ignore further connection attempts, so a
/// connect to it hangs the way it would to an unresponsive host.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn tcp_retry_connect_is_bounded_by_the_timeout() {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(1).unwrap();
    let upstream = listener.local_addr().unwrap();
    let mut queued = Vec::new();
    while let Ok(Ok(stream)) =
        timeout(Duration::from_millis(200), TcpStream::connect(upstream)).await
    {
        queued.push(stream);
        assert!(queued.len() < 16, "the accept queue never filled");
    }

    // UDP on the same port answers "truncated", forcing the TCP retry.
    let udp = UdpSocket::bind(upstream).await.unwrap();
    tokio::spawn(async move {
        let mut buffer = [0u8; 4096];
        let (len, from) = udp.recv_from(&mut buffer).await.unwrap();
        let query = Message::from_vec(&buffer[..len]).unwrap();
        let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
        reply.queries = query.queries.clone();
        reply.metadata.truncation = true;
        udp.send_to(&reply.to_vec().unwrap(), from).await.unwrap();
    });

    let resolver = Resolver::new(upstream, Duration::from_millis(300));
    let query = Message::from_vec(&common::build_query(1, "example.com.", RecordType::A)).unwrap();
    let result = timeout(
        Duration::from_secs(3),
        resolver.forward(&query, Transport::Tcp),
    )
    .await
    .expect("the resolver must give up at its own timeout");

    assert!(matches!(result, Err(ResolverError::Timeout)), "{result:?}");
}
