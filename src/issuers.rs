//! Who issued the certificate: a public CA, or a box that decrypts traffic?
//!
//! An inspection box makes up a certificate for every site and signs it with
//! its own CA, which the company installs on its computers. So the issuer's
//! name gives it away. The lists below are plain data: the report quotes the
//! issuer either way, and --trust-issuer adds names to the public list.

use crate::x509::Name;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Issued by a public certificate authority.
    Public,
    /// Made by a known inspection product (named).
    Inspection(&'static str),
    /// Not on either list: most likely the company's own inspection CA.
    Unknown,
}

/// Substrings of issuer names (lowercase) that belong to inspection products,
/// checked before the public list so that, for example, Cloudflare's gateway
/// is not mistaken for Cloudflare's public CA.
const INSPECTION: &[(&str, &str)] = &[
    ("zscaler", "Zscaler"),
    ("netskope", "Netskope"),
    ("goskope", "Netskope"),
    ("prisma access", "Palo Alto Prisma Access"),
    ("palo alto", "Palo Alto Networks"),
    ("paloalto", "Palo Alto Networks"),
    ("forward-trust", "Palo Alto Networks (forward trust CA)"),
    ("forward-untrust", "Palo Alto Networks (forward untrust CA)"),
    ("fortinet", "Fortinet FortiGate"),
    ("fortigate", "Fortinet FortiGate"),
    ("cisco umbrella", "Cisco Umbrella"),
    ("opendns", "Cisco Umbrella"),
    ("forcepoint", "Forcepoint"),
    ("websense", "Forcepoint (Websense)"),
    ("blue coat", "Broadcom Edge SWG (Blue Coat)"),
    ("bluecoat", "Broadcom Edge SWG (Blue Coat)"),
    ("edge swg", "Broadcom Edge SWG"),
    ("symantec web", "Broadcom Edge SWG"),
    ("sophos", "Sophos"),
    ("check point", "Check Point"),
    ("checkpoint", "Check Point"),
    ("skyhigh", "Skyhigh Secure Web Gateway"),
    ("mcafee web gateway", "Skyhigh (McAfee) Web Gateway"),
    ("iboss", "iboss"),
    ("menlo security", "Menlo Security"),
    ("cato networks", "Cato Networks"),
    ("barracuda", "Barracuda"),
    ("watchguard", "WatchGuard"),
    ("sonicwall", "SonicWall"),
    ("versa networks", "Versa Networks"),
    ("cloudflare for teams", "Cloudflare Zero Trust gateway"),
    ("gateway ca - cloudflare", "Cloudflare Zero Trust gateway"),
    ("trend micro", "Trend Micro"),
    ("kaspersky", "Kaspersky web scanning"),
    ("eset ssl filter", "ESET web scanning"),
    ("avast", "Avast web shield"),
    ("avg web", "AVG web shield"),
    ("bitdefender", "Bitdefender web scanning"),
    ("untangle", "Untangle"),
    ("smoothwall", "Smoothwall"),
    ("lightspeed", "Lightspeed"),
    ("securly", "Securly"),
    ("goguardian", "GoGuardian"),
    ("contentkeeper", "ContentKeeper"),
    ("mitmproxy", "mitmproxy"),
    ("charles proxy", "Charles Proxy"),
    ("fiddler", "Fiddler"),
    ("portswigger", "Burp Suite"),
    ("ssl inspection", "TLS inspection"),
    ("tls inspection", "TLS inspection"),
    ("ssl decrypt", "TLS inspection"),
    ("decryption", "TLS inspection"),
    ("intercept", "TLS inspection"),
];

/// Organizations that run public certificate authorities (lowercase substrings).
const PUBLIC: &[&str] = &[
    "google trust services",
    "let's encrypt",
    "internet security research group",
    "digicert",
    "amazon",
    "microsoft corporation",
    "microsoft azure",
    "sectigo",
    "comodo",
    "usertrust",
    "globalsign",
    "entrust",
    "godaddy",
    "go daddy",
    "starfield",
    "identrust",
    "cloudflare, inc",
    "ssl corporation",
    "ssl.com",
    "certum",
    "asseco",
    "unizeto",
    "buypass",
    "quovadis",
    "harica",
    "hellenic academic",
    "actalis",
    "telia",
    "swisssign",
    "thawte",
    "geotrust",
    "rapidssl",
    "baltimore",
    "cybertrust",
    "apple inc",
    "zerossl",
    "securetrust",
    "trustwave",
    "certainly",
    "d-trust",
    "t-systems",
    "telesec",
    "certigna",
    "dhimyotis",
    "secom trust",
    "network solutions",
    "trustasia",
    "emsign",
    "e-tugra",
    "naver",
];

/// Judges the issuer of the first certificate in the chain. Names given with
/// --trust-issuer count as public, even if a list says otherwise.
pub fn judge(issuer: &Name, trusted: &[String]) -> Verdict {
    let cn = issuer.cn.clone().unwrap_or_default().to_lowercase();
    let org = issuer.org.clone().unwrap_or_default().to_lowercase();
    let both = format!("{cn} {org}");
    // What the person running the check says wins over the built-in lists.
    if named_by_user(issuer, trusted) {
        return Verdict::Public;
    }
    for (needle, vendor) in INSPECTION {
        if both.contains(needle) {
            return Verdict::Inspection(vendor);
        }
    }
    // The organization says who runs the CA; fall back to the common name.
    let key = if org.is_empty() { &cn } else { &org };
    if PUBLIC.iter().any(|p| key.contains(p)) {
        return Verdict::Public;
    }
    Verdict::Unknown
}

/// Whether the issuer matches a name given with --trust-issuer.
pub fn named_by_user(issuer: &Name, trusted: &[String]) -> bool {
    let both = format!(
        "{} {}",
        issuer.cn.clone().unwrap_or_default().to_lowercase(),
        issuer.org.clone().unwrap_or_default().to_lowercase()
    );
    trusted.iter().any(|t| !t.trim().is_empty() && both.contains(&t.trim().to_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(cn: &str, org: &str) -> Name {
        Name {
            cn: (!cn.is_empty()).then(|| cn.to_string()),
            org: (!org.is_empty()).then(|| org.to_string()),
            raw: Vec::new(),
        }
    }

    #[test]
    fn names_given_by_the_user_are_matched_on_either_field() {
        let n = name("Example Corp Root CA", "Example Corp");
        assert!(named_by_user(&n, &["example corp root".into()]));
        assert!(named_by_user(&n, &["  Example Corp ".into()]));
        assert!(!named_by_user(&n, &["".into(), "Contoso".into()]));
        assert!(!named_by_user(&n, &[]));
    }

    #[test]
    fn public_cas_pass() {
        assert_eq!(judge(&name("WE1", "Google Trust Services"), &[]), Verdict::Public);
        assert_eq!(judge(&name("E7", "Let's Encrypt"), &[]), Verdict::Public);
        assert_eq!(judge(&name("Cloudflare TLS Issuing ECC CA 1", "Cloudflare, Inc."), &[]), Verdict::Public);
    }

    #[test]
    fn inspection_products_are_named() {
        assert_eq!(judge(&name("Zscaler Intermediate Root CA", "Zscaler Inc."), &[]), Verdict::Inspection("Zscaler"));
        assert_eq!(
            judge(&name("Gateway CA - Cloudflare Managed G1", "Cloudflare, Inc."), &[]),
            Verdict::Inspection("Cloudflare Zero Trust gateway")
        );
        assert_eq!(judge(&name("Forward-Untrust-CA", ""), &[]), Verdict::Inspection("Palo Alto Networks (forward untrust CA)"));
    }

    #[test]
    fn company_cas_are_unknown_until_trusted() {
        let n = name("Example Corp Issuing CA 2", "Example Corp");
        assert_eq!(judge(&n, &[]), Verdict::Unknown);
        assert_eq!(judge(&n, &["example corp issuing".into()]), Verdict::Public);
    }
}
