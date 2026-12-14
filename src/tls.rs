//! Reads what a TLS server, or a box in the middle, presents, with no TLS library.
//!
//! The hello offers TLS 1.2 only. In TLS 1.2 the server's certificate chain and
//! its protocol choice (ALPN: HTTP/2 or HTTP/1.1) travel in the clear, before
//! anything is encrypted, so plain parsing is enough. We hang up once we have
//! them: no keys are made and nothing is sent after the hello.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io::{ErrorKind, Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Default)]
pub struct ServerHello {
    pub version: u16,
    pub cipher: u16,
    /// The protocol the server picked from our list, if it picked one.
    pub alpn: Option<String>,
    /// Certificates as sent, leaf first, DER.
    pub chain: Vec<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub enum Outcome {
    Hello(ServerHello),
    /// The other side refused with a TLS alert.
    Alert(u8),
    /// The connection closed or was reset right after our hello.
    Cut(String),
    /// Something answered, but not in TLS (a proxy page, for example).
    NotTls(String),
    TimedOut,
}

pub const ALERT_HANDSHAKE_FAILURE: u8 = 40;
pub const ALERT_PROTOCOL_VERSION: u8 = 70;
pub const ALERT_UNRECOGNIZED_NAME: u8 = 112;

pub fn alert_name(code: u8) -> &'static str {
    match code {
        0 => "close_notify",
        10 => "unexpected_message",
        40 => "handshake_failure",
        42 => "bad_certificate",
        47 => "illegal_parameter",
        50 => "decode_error",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        86 => "inappropriate_fallback",
        90 => "user_canceled",
        112 => "unrecognized_name",
        120 => "no_application_protocol",
        _ => "alert",
    }
}

/// Sends a TLS 1.2 hello for `server_name` and reads until the certificate
/// chain arrives. The stream's read timeout decides how long we wait.
pub fn probe<S: Read + Write>(stream: &mut S, server_name: &str) -> Outcome {
    let hello = client_hello(server_name, &random32());
    if let Err(e) = stream.write_all(&hello).and_then(|_| stream.flush()) {
        return Outcome::Cut(crate::net::describe(&e));
    }
    read_server(stream)
}

/// Reads records until ServerHello and Certificate have arrived.
pub fn read_server<S: Read>(stream: &mut S) -> Outcome {
    let mut hello = ServerHello::default();
    let mut got_hello = false;
    let mut handshake: Vec<u8> = Vec::new();
    let mut total = 0usize;
    loop {
        let mut header = [0u8; 5];
        if let Err(e) = read_exact_or_partial(stream, &mut header) {
            return match e {
                ReadErr::Timeout => Outcome::TimedOut,
                ReadErr::Closed(0, why) => Outcome::Cut(why),
                ReadErr::Closed(n, _) => Outcome::NotTls(printable(&header[..n])),
                ReadErr::Other(why) => Outcome::Cut(why),
            };
        }
        let kind = header[0];
        if !(20..=23).contains(&kind) || header[1] != 3 {
            // Not a TLS record: read a little more so the report can quote it.
            let mut more = [0u8; 120];
            let n = stream.read(&mut more).unwrap_or(0);
            let mut seen = header.to_vec();
            seen.extend_from_slice(&more[..n]);
            return Outcome::NotTls(printable(&seen));
        }
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        total += len;
        if len > 18_432 || total > 256 * 1024 {
            return Outcome::NotTls("oversized TLS record".into());
        }
        let mut body = vec![0u8; len];
        if let Err(e) = read_exact_or_partial(stream, &mut body) {
            return match e {
                ReadErr::Timeout => Outcome::TimedOut,
                ReadErr::Closed(_, why) | ReadErr::Other(why) => Outcome::Cut(why),
            };
        }
        match kind {
            21 => return Outcome::Alert(*body.get(1).unwrap_or(&0)),
            22 => handshake.extend_from_slice(&body),
            _ => continue, // change_cipher_spec or application data: not expected yet
        }
        // Take whole handshake messages off the front of the buffer.
        while handshake.len() >= 4 {
            let mlen = ((handshake[1] as usize) << 16) | ((handshake[2] as usize) << 8) | handshake[3] as usize;
            if handshake.len() < 4 + mlen {
                break;
            }
            let msg: Vec<u8> = handshake.drain(..4 + mlen).collect();
            let (mtype, mbody) = (msg[0], &msg[4..]);
            match mtype {
                2 => match parse_server_hello(mbody) {
                    Some(h) => {
                        hello.version = h.version;
                        hello.cipher = h.cipher;
                        hello.alpn = h.alpn;
                        got_hello = true;
                    }
                    None => return Outcome::NotTls("unreadable ServerHello".into()),
                },
                11 => {
                    hello.chain = parse_certificates(mbody).unwrap_or_default();
                    if got_hello {
                        return Outcome::Hello(hello);
                    }
                }
                // ServerKeyExchange, CertificateRequest, ServerHelloDone: the
                // certificate would have come before these.
                12 | 13 | 14 if got_hello => return Outcome::Hello(hello),
                _ => {}
            }
        }
    }
}

enum ReadErr {
    Timeout,
    /// Closed after this many bytes.
    Closed(usize, String),
    Other(String),
}

fn read_exact_or_partial<S: Read>(stream: &mut S, buf: &mut [u8]) -> Result<(), ReadErr> {
    let mut filled = 0;
    while filled < buf.len() {
        match stream.read(&mut buf[filled..]) {
            Ok(0) => return Err(ReadErr::Closed(filled, "closed without a word".into())),
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => return Err(ReadErr::Timeout),
            Err(e) if matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted) => {
                return Err(ReadErr::Closed(filled, crate::net::describe(&e)))
            }
            Err(e) => return Err(ReadErr::Other(crate::net::describe(&e))),
        }
    }
    Ok(())
}

fn parse_server_hello(b: &[u8]) -> Option<ServerHello> {
    let mut r = Reader::new(b);
    let version = r.u16()?;
    r.skip(32)?;
    let sid = r.u8()? as usize;
    r.skip(sid)?;
    let cipher = r.u16()?;
    r.u8()?; // compression
    let mut alpn = None;
    if r.left() >= 2 {
        let ext_len = r.u16()? as usize;
        let mut exts = Reader::new(r.take(ext_len)?);
        while exts.left() >= 4 {
            let typ = exts.u16()?;
            let len = exts.u16()? as usize;
            let data = exts.take(len)?;
            if typ == 0x0010 {
                let mut a = Reader::new(data);
                a.u16()?;
                let n = a.u8()? as usize;
                alpn = Some(String::from_utf8_lossy(a.take(n)?).into_owned());
            }
        }
    }
    Some(ServerHello { version, cipher, alpn, chain: Vec::new() })
}

fn parse_certificates(b: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut r = Reader::new(b);
    let total = r.u24()? as usize;
    let mut list = Reader::new(r.take(total)?);
    let mut out = Vec::new();
    while list.left() >= 3 {
        let n = list.u24()? as usize;
        out.push(list.take(n)?.to_vec());
    }
    Some(out)
}

/// A TLS 1.2 ClientHello naming `server_name` and offering h2 and http/1.1.
pub fn client_hello(server_name: &str, random: &[u8; 32]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    body.extend_from_slice(random);
    body.push(0); // no session id
    let suites: [u16; 14] = [
        0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, // ECDHE with AES-GCM / ChaCha20
        0xc009, 0xc013, 0xc00a, 0xc014, // ECDHE with AES-CBC
        0x009c, 0x009d, 0x002f, 0x0035, // plain RSA, for old boxes
    ];
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for s in suites {
        body.extend_from_slice(&s.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]); // compression: none

    let mut ext = Vec::new();
    // server_name: skipped for IP addresses, as TLS requires.
    if server_name.parse::<std::net::IpAddr>().is_err() {
        let name = server_name.as_bytes();
        let mut sni = Vec::new();
        sni.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name);
        push_ext(&mut ext, 0x0000, &sni);
    }
    push_ext(&mut ext, 0x000a, &[0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18]); // x25519, P-256, P-384
    push_ext(&mut ext, 0x000b, &[0x01, 0x00]); // uncompressed points
    let sigs: [u16; 9] = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201];
    let mut s = ((sigs.len() * 2) as u16).to_be_bytes().to_vec();
    for v in sigs {
        s.extend_from_slice(&v.to_be_bytes());
    }
    push_ext(&mut ext, 0x000d, &s);
    push_ext(&mut ext, 0x0010, &[0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1']);
    push_ext(&mut ext, 0x0017, &[]); // extended master secret
    push_ext(&mut ext, 0xff01, &[0x00]); // renegotiation info
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let mut handshake = vec![1u8];
    handshake.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);

    let mut record = vec![22u8, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

fn push_ext(out: &mut Vec<u8>, typ: u16, data: &[u8]) {
    out.extend_from_slice(&typ.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

/// 32 unpredictable bytes from the standard library's randomly keyed hasher.
pub fn random32() -> [u8; 32] {
    let mut out = [0u8; 32];
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    for (i, chunk) in out.chunks_mut(8).enumerate() {
        let mut h = RandomState::new().build_hasher();
        h.write_u128(nanos);
        h.write_usize(i);
        chunk.copy_from_slice(&h.finish().to_le_bytes());
    }
    out
}

/// The first line of whatever answered, safe to print.
fn printable(bytes: &[u8]) -> String {
    let text: String = bytes
        .iter()
        .take_while(|&&b| b != b'\r' && b != b'\n')
        .map(|&b| if (32..127).contains(&b) { b as char } else { '.' })
        .collect();
    if text.is_empty() {
        "unreadable bytes".into()
    } else {
        text
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Reader { data, pos: 0 }
    }
    fn left(&self) -> usize {
        self.data.len() - self.pos
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.left() < n {
            return None;
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Some(s)
    }
    fn skip(&mut self, n: usize) -> Option<()> {
        self.take(n).map(|_| ())
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    fn u24(&mut self) -> Option<u32> {
        self.take(3).map(|b| ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32)
    }
}

/// Builds the server side of a TLS 1.2 handshake up to the certificate, for
/// the lab's stand-in servers and the tests. Nothing in it is encrypted.
pub fn server_flight(alpn: Option<&str>, chain: &[Vec<u8>]) -> Vec<u8> {
    let mut sh = vec![0x03, 0x03];
    sh.extend_from_slice(&[7u8; 32]);
    sh.push(0);
    sh.extend_from_slice(&0xc02fu16.to_be_bytes());
    sh.push(0);
    let mut ext = Vec::new();
    if let Some(p) = alpn {
        let mut a = ((p.len() + 1) as u16).to_be_bytes().to_vec();
        a.push(p.len() as u8);
        a.extend_from_slice(p.as_bytes());
        push_ext(&mut ext, 0x0010, &a);
    }
    sh.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    sh.extend_from_slice(&ext);

    let mut certs = Vec::new();
    for c in chain {
        certs.extend_from_slice(&(c.len() as u32).to_be_bytes()[1..]);
        certs.extend_from_slice(c);
    }
    let mut cm = (certs.len() as u32).to_be_bytes()[1..].to_vec();
    cm.extend_from_slice(&certs);

    let mut hs = Vec::new();
    for (t, b) in [(2u8, &sh), (11u8, &cm)] {
        hs.push(t);
        hs.extend_from_slice(&(b.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(b);
    }
    hs.extend_from_slice(&[14, 0, 0, 0]); // ServerHelloDone
    // Split across records of at most 16 KiB, as real servers do.
    let mut out = Vec::new();
    for chunk in hs.chunks(16_384) {
        out.extend_from_slice(&[22, 3, 3]);
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

/// Reads one TLS record's worth of ClientHello and returns the name it asks for.
pub fn read_client_hello_name<S: Read>(stream: &mut S) -> Option<String> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).ok()?;
    if header[0] != 22 {
        return None;
    }
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).ok()?;
    let mut r = Reader::new(&body);
    if r.u8()? != 1 {
        return None;
    }
    r.u24()?;
    r.skip(2 + 32)?;
    let sid = r.u8()? as usize;
    r.skip(sid)?;
    let suites = r.u16()? as usize;
    r.skip(suites)?;
    let comp = r.u8()? as usize;
    r.skip(comp)?;
    let ext_len = r.u16()? as usize;
    let mut exts = Reader::new(r.take(ext_len)?);
    while exts.left() >= 4 {
        let typ = exts.u16()?;
        let len = exts.u16()? as usize;
        let data = exts.take(len)?;
        if typ == 0 {
            let mut s = Reader::new(data);
            s.u16()?;
            s.u8()?;
            let n = s.u16()? as usize;
            return Some(String::from_utf8_lossy(s.take(n)?).into_owned());
        }
    }
    Some(String::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn hello_names_the_host_and_offers_h2() {
        let hello = client_hello("api.example.test", &[1; 32]);
        assert_eq!(&hello[..3], &[22, 3, 1]);
        let name = read_client_hello_name(&mut Cursor::new(hello.clone())).unwrap();
        assert_eq!(name, "api.example.test");
        assert!(hello.windows(2).any(|w| w == b"h2"));
    }

    #[test]
    fn reads_alpn_and_chain_across_records() {
        let big = vec![0x30u8; 20_000]; // forces the certificate across two records
        let flight = server_flight(Some("h2"), &[big.clone(), vec![0x30, 0x00]]);
        match read_server(&mut Cursor::new(flight)) {
            Outcome::Hello(h) => {
                assert_eq!(h.alpn.as_deref(), Some("h2"));
                assert_eq!(h.chain.len(), 2);
                assert_eq!(h.chain[0], big);
            }
            other => panic!("expected a hello, got {other:?}"),
        }
    }

    #[test]
    fn reports_alerts_and_plain_http() {
        let alert = vec![21, 3, 3, 0, 2, 2, ALERT_PROTOCOL_VERSION];
        assert!(matches!(read_server(&mut Cursor::new(alert)), Outcome::Alert(ALERT_PROTOCOL_VERSION)));
        let http = b"HTTP/1.1 403 Forbidden\r\nServer: box\r\n\r\n".to_vec();
        match read_server(&mut Cursor::new(http)) {
            Outcome::NotTls(t) => assert_eq!(t, "HTTP/1.1 403 Forbidden"),
            other => panic!("expected plain HTTP, got {other:?}"),
        }
        assert!(matches!(read_server(&mut Cursor::new(Vec::new())), Outcome::Cut(_)));
    }
}
