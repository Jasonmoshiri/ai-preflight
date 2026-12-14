//! Just enough X.509 to say who issued a certificate, for which names, until when.
//! Signatures are not checked: the question here is who is answering, not
//! whether to trust them.

use crate::time;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Name {
    pub cn: Option<String>,
    pub org: Option<String>,
    /// The encoded name, for comparing subject and issuer exactly.
    pub raw: Vec<u8>,
}

impl Name {
    /// "WE1 (Google Trust Services)"
    pub fn show(&self) -> String {
        match (&self.cn, &self.org) {
            (Some(cn), Some(o)) if cn != o => format!("{cn} ({o})"),
            (Some(cn), _) => cn.clone(),
            (None, Some(o)) => o.clone(),
            (None, None) => "an unnamed issuer".into(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Cert {
    pub subject: Name,
    pub issuer: Name,
    /// UNIX seconds.
    pub not_before: Option<i64>,
    pub not_after: Option<i64>,
    pub dns_names: Vec<String>,
}

impl Cert {
    pub fn self_signed(&self) -> bool {
        !self.subject.raw.is_empty() && self.subject.raw == self.issuer.raw
    }

    /// Whether the certificate is for `host` (wildcards allowed one level deep).
    pub fn covers(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        let names: Vec<String> = if self.dns_names.is_empty() {
            self.subject.cn.iter().cloned().collect()
        } else {
            self.dns_names.clone()
        };
        names.iter().any(|n| name_matches(&n.to_ascii_lowercase(), &host))
    }
}

pub fn name_matches(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(rest) => match host.find('.') {
            Some(i) => &host[i + 1..] == rest,
            None => false,
        },
        None => pattern == host,
    }
}

const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_ORG: &[u8] = &[0x55, 0x04, 0x0a];
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];

pub fn parse(der: &[u8]) -> Result<Cert, String> {
    let mut outer = Der::new(der);
    let (_, cert) = outer.expect(0x30, "certificate")?;
    let mut cert = Der::new(cert);
    let (_, tbs) = cert.expect(0x30, "tbsCertificate")?;
    let mut tbs = Der::new(tbs);
    if tbs.peek() == Some(0xa0) {
        tbs.next()?; // version
    }
    tbs.expect(0x02, "serial number")?;
    tbs.expect(0x30, "signature algorithm")?;
    let (issuer_raw, issuer) = tbs.expect(0x30, "issuer")?;
    let (_, validity) = tbs.expect(0x30, "validity")?;
    let (subject_raw, subject) = tbs.expect(0x30, "subject")?;
    tbs.expect(0x30, "public key")?;

    let mut out = Cert {
        issuer: parse_name(issuer, issuer_raw)?,
        subject: parse_name(subject, subject_raw)?,
        ..Cert::default()
    };
    let mut v = Der::new(validity);
    out.not_before = v.next().ok().and_then(|(t, _, c)| parse_time(t, c));
    out.not_after = v.next().ok().and_then(|(t, _, c)| parse_time(t, c));

    while let Ok((tag, _, content)) = tbs.next() {
        if tag != 0xa3 {
            continue; // issuer/subject unique ids
        }
        let mut wrapper = Der::new(content);
        let (_, list) = wrapper.expect(0x30, "extensions")?;
        let mut list = Der::new(list);
        while let Ok((_, _, ext)) = list.next() {
            let mut e = Der::new(ext);
            let (_, oid) = e.expect(0x06, "extension id")?;
            let (mut tag, _, mut value) = e.next()?;
            if tag == 0x01 {
                (tag, _, value) = e.next()?; // critical flag
            }
            if oid == OID_SAN && tag == 0x04 {
                let mut san = Der::new(value);
                let (_, names) = san.expect(0x30, "subject alternative names")?;
                let mut names = Der::new(names);
                while let Ok((t, _, c)) = names.next() {
                    if t == 0x82 {
                        out.dns_names.push(String::from_utf8_lossy(c).into_owned());
                    }
                }
            }
        }
    }
    Ok(out)
}

fn parse_name(content: &[u8], raw: &[u8]) -> Result<Name, String> {
    let mut name = Name { raw: raw.to_vec(), ..Name::default() };
    let mut rdns = Der::new(content);
    while let Ok((_, _, set)) = rdns.next() {
        let mut set = Der::new(set);
        while let Ok((_, _, atv)) = set.next() {
            let mut atv = Der::new(atv);
            let (_, oid) = atv.expect(0x06, "attribute id")?;
            let (tag, _, value) = atv.next()?;
            let text = decode_string(tag, value);
            if oid == OID_CN {
                name.cn = Some(text);
            } else if oid == OID_ORG {
                name.org = Some(text);
            }
        }
    }
    Ok(name)
}

fn decode_string(tag: u8, b: &[u8]) -> String {
    match tag {
        // BMPString: UTF-16 big-endian
        0x1e => {
            let units: Vec<u16> = b.chunks(2).filter(|c| c.len() == 2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
            String::from_utf16_lossy(&units)
        }
        // T61String: treat as Latin-1
        0x14 => b.iter().map(|&c| c as char).collect(),
        _ => String::from_utf8_lossy(b).into_owned(),
    }
}

fn parse_time(tag: u8, c: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(c).ok()?;
    let digits = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (year, rest) = match tag {
        0x17 => {
            let yy = digits(0..2)?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, 2)
        }
        0x18 => (digits(0..4)?, 4),
        _ => return None,
    };
    let month = digits(rest..rest + 2)? as u32;
    let day = digits(rest + 2..rest + 4)? as u32;
    let hour = digits(rest + 4..rest + 6)?;
    let minute = digits(rest + 6..rest + 8)?;
    let second = digits(rest + 8..rest + 10).unwrap_or(0);
    Some(time::days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

/// One DER element at a time.
struct Der<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Der<'a> {
    fn new(data: &'a [u8]) -> Self {
        Der { data, pos: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    /// (tag, whole element, content)
    fn next(&mut self) -> Result<(u8, &'a [u8], &'a [u8]), String> {
        let start = self.pos;
        let tag = *self.data.get(self.pos).ok_or("end of data")?;
        let mut p = self.pos + 1;
        let first = *self.data.get(p).ok_or("truncated length")? as usize;
        p += 1;
        let len = if first < 0x80 {
            first
        } else {
            let n = first & 0x7f;
            if n == 0 || n > 4 {
                return Err("unsupported length".into());
            }
            let mut len = 0usize;
            for _ in 0..n {
                len = (len << 8) | *self.data.get(p).ok_or("truncated length")? as usize;
                p += 1;
            }
            len
        };
        let end = p.checked_add(len).filter(|&e| e <= self.data.len()).ok_or("truncated element")?;
        self.pos = end;
        Ok((tag, &self.data[start..end], &self.data[p..end]))
    }

    /// Next element, which must carry `tag`: (whole element, content)
    fn expect(&mut self, tag: u8, what: &str) -> Result<(&'a [u8], &'a [u8]), String> {
        let (t, whole, content) = self.next().map_err(|e| format!("{what}: {e}"))?;
        if t != tag {
            return Err(format!("{what}: unexpected tag {t:#04x}"));
        }
        Ok((whole, content))
    }
}

pub fn base64(bytes: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((bytes.len() + 2) / 3 * 4);
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ABC[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// PEM text for a DER certificate.
pub fn pem(der: &[u8]) -> String {
    let b64 = base64(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or(""));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// Builds a structurally valid certificate with made-up names and no real
/// signature, for the lab's stand-in servers and the tests.
pub fn fake_cert(subject_cn: &str, issuer_cn: &str, issuer_org: &str, dns_names: &[&str]) -> Vec<u8> {
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let n = content.len();
        if n < 0x80 {
            out.push(n as u8);
        } else if n < 0x100 {
            out.extend_from_slice(&[0x81, n as u8]);
        } else {
            out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
        }
        out.extend_from_slice(content);
        out
    }
    fn name(cn: &str, org: &str) -> Vec<u8> {
        let mut rdns = Vec::new();
        if !org.is_empty() {
            let atv = [tlv(0x06, OID_ORG), tlv(0x0c, org.as_bytes())].concat();
            rdns.extend(tlv(0x31, &tlv(0x30, &atv)));
        }
        let atv = [tlv(0x06, OID_CN), tlv(0x0c, cn.as_bytes())].concat();
        rdns.extend(tlv(0x31, &tlv(0x30, &atv)));
        tlv(0x30, &rdns)
    }
    let alg = tlv(0x30, &[tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]), vec![]].concat());
    let validity = tlv(0x30, &[tlv(0x17, b"260101000000Z"), tlv(0x18, b"20991231235959Z")].concat());
    let spki = tlv(0x30, &[tlv(0x30, &tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01])), tlv(0x03, &[0, 4, 1, 2, 3])].concat());
    let sans: Vec<u8> = dns_names.iter().flat_map(|n| tlv(0x82, n.as_bytes())).collect();
    let san_ext = tlv(0x30, &[tlv(0x06, OID_SAN), tlv(0x04, &tlv(0x30, &sans))].concat());
    let exts = tlv(0xa3, &tlv(0x30, &san_ext));
    let tbs = tlv(
        0x30,
        &[
            tlv(0xa0, &tlv(0x02, &[2])),
            tlv(0x02, &[0x01, 0x23]),
            alg.clone(),
            name(issuer_cn, issuer_org),
            validity,
            name(subject_cn, ""),
            spki,
            exts,
        ]
        .concat(),
    );
    tlv(0x30, &[tbs, alg, tlv(0x03, &[0, 0xde, 0xad])].concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_made_up_certificate() {
        let der = fake_cert("api.example.test", "Example Inspection CA", "Example Corp", &["api.example.test", "*.example.test"]);
        let c = parse(&der).unwrap();
        assert_eq!(c.issuer.show(), "Example Inspection CA (Example Corp)");
        assert_eq!(c.subject.cn.as_deref(), Some("api.example.test"));
        assert_eq!(c.dns_names, vec!["api.example.test", "*.example.test"]);
        assert!(c.covers("api.example.test") && c.covers("x.example.test") && !c.covers("a.b.example.test"));
        assert!(!c.self_signed());
        assert_eq!(c.not_before, Some(time::days_from_civil(2026, 1, 1) * 86_400));
        assert_eq!(c.not_after, Some(time::days_from_civil(2099, 12, 31) * 86_400 + 86_399));
    }

    #[test]
    fn base64_matches_known_values() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn rejects_truncated_input() {
        let der = fake_cert("a", "b", "c", &[]);
        assert!(parse(&der[..der.len() / 2]).is_err());
    }
}
