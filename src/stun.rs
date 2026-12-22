// SPDX-License-Identifier: MPL-2.0
// Answers STUN Binding requests (RFC 8489) with the sender's public address.
// It stores nothing, carries no traffic and allocates no relay addresses.
use std::net::{IpAddr, SocketAddr};
use tokio::net::UdpSocket;

const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

fn reply(request: &[u8], from: SocketAddr) -> Option<Vec<u8>> {
    let length = usize::from(u16::from_be_bytes(request.get(2..4)?.try_into().ok()?));
    if request[..2] != [0, 1]
        || request.get(4..8)? != COOKIE
        || length % 4 != 0
        || request.len() != 20 + length
    {
        return None;
    }
    // The address is masked with the cookie and the 12-byte transaction ID.
    let mask = &request[4..20];
    let (family, address) = match from.ip().to_canonical() {
        IpAddr::V4(ip) => (1, ip.octets().to_vec()),
        IpAddr::V6(ip) => (2, ip.octets().to_vec()),
    };
    let port = from.port() ^ 0x2112;
    let size = 4 + address.len() as u16;
    let mut out = vec![0x01, 0x01];
    out.extend((4 + size).to_be_bytes());
    out.extend(mask);
    out.extend([0x00, 0x20]);
    out.extend(size.to_be_bytes());
    out.extend([0, family]);
    out.extend(port.to_be_bytes());
    out.extend(address.iter().zip(mask).map(|(a, b)| a ^ b));
    Some(out)
}

pub async fn serve(socket: UdpSocket) {
    let mut buffer = [0; 1500];
    loop {
        let Ok((size, from)) = socket.recv_from(&mut buffer).await else {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            continue;
        };
        if let Some(answer) = reply(&buffer[..size], from) {
            // Drop the answer under load. The client asks again.
            let _ = socket.try_send_to(&answer, from);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The transaction ID and addresses of the RFC 5769 sample responses.
    const ID: [u8; 12] = *b"\xb7\xe7\xa7\x01\xbc\x34\xd6\x86\xfa\x87\xdf\xae";

    fn request() -> Vec<u8> {
        [&[0, 1, 0, 0][..], &COOKIE, &ID].concat()
    }

    #[test]
    fn answers_with_the_masked_public_address() {
        let v4 = reply(&request(), "192.0.2.1:32853".parse().unwrap()).unwrap();
        assert_eq!(v4[..4], [1, 1, 0, 12]);
        assert_eq!(v4[4..20], request()[4..20]);
        let expected = b"\x00\x20\x00\x08\x00\x01\xa1\x47\xe1\x12\xa6\x43";
        assert_eq!(v4[20..], expected[..]);
        let v6 = "[2001:db8:1234:5678:11:2233:4455:6677]:32853";
        let v6 = reply(&request(), v6.parse().unwrap()).unwrap();
        let expected = b"\x00\x20\x00\x14\x00\x02\xa1\x47\x01\x13\xa9\xfa\xa5\xd3\xf1\x79\xbc\x25\xf4\xb5\xbe\xd2\xb9\xd9";
        assert_eq!(v6[20..], expected[..]);
    }

    #[test]
    fn ignores_everything_except_binding_requests() {
        let from = "192.0.2.1:1".parse().unwrap();
        let mut allocate = request();
        allocate[1] = 3;
        let mut padded = request();
        padded.push(0);
        let mut cookie = request();
        cookie[4] = 0;
        for packet in [vec![], vec![0; 20], allocate, padded, cookie] {
            assert_eq!(reply(&packet, from), None);
        }
    }
}
