use once_cell::sync::Lazy;
use regex::Regex;

pub struct Patterns {
    pub inline: Vec<(Regex, &'static str)>,
    pub pem_begin: Regex,
    pub pem_end: Regex,
}

pub static PATTERNS: Lazy<Patterns> = Lazy::new(|| {
    let inline = vec![
        // JWT
        (
            Regex::new(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+").unwrap(),
            "<BLITZ>",
        ),
        // Bearer token
        (
            Regex::new(r"(?i)bearer\s+[A-Za-z0-9\-._~+/]+=*").unwrap(),
            "Bearer <BLITZ>",
        ),
        // AWS Access Key
        (
            Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(),
            "<BLITZ>",
        ),
        // GitHub PAT (new format)
        (
            Regex::new(r"github_pat_[A-Za-z0-9_]{82}").unwrap(),
            "<BLITZ>",
        ),
        // GitHub token (legacy)
        (
            Regex::new(r"gh[pousr]_[A-Za-z0-9]{36}").unwrap(),
            "<BLITZ>",
        ),
        // Kong Konnect personal access token
        (
            Regex::new(r"kpat_[A-Za-z0-9]+").unwrap(),
            "<BLITZ>",
        ),
        // Kong Konnect system account access token
        (
            Regex::new(r"spat_[A-Za-z0-9]+").unwrap(),
            "<BLITZ>",
        ),
        // Slack token
        (
            Regex::new(r"xox[baprs]-[0-9A-Za-z\-]+").unwrap(),
            "<BLITZ>",
        ),
        // Google API key
        (
            Regex::new(r"AIza[0-9A-Za-z\-_]{35}").unwrap(),
            "<BLITZ>",
        ),
        // Stripe secret/pub key
        (
            Regex::new(r"[rp]k_live_[0-9a-zA-Z]{24}").unwrap(),
            "<BLITZ>",
        ),
        // HTTP Authorization header (must come before generic Bearer to catch Basic/Digest/Token)
        (
            Regex::new(r"(?i)(authorization\s*:\s*)(basic|bearer|digest|token)\s+\S+").unwrap(),
            "${1}${2} <BLITZ>",
        ),
        // HTTP Cookie header
        (
            Regex::new(r"(?i)(cookie\s*:\s*)\S+").unwrap(),
            "${1}<BLITZ>",
        ),
        // HTTP Set-Cookie header (preserve name, redact value)
        (
            Regex::new(r"(?i)(set-cookie\s*:\s*[^=]+=)\S+").unwrap(),
            "${1}<BLITZ>",
        ),
        // HTTP X-Api-Key / X-Auth-Token / X-Secret-Key / X-Access-Token
        (
            Regex::new(r"(?i)(x-api-key|x-auth-token|x-secret-key|x-access-token)\s*:\s*\S+").unwrap(),
            "${1}: <BLITZ>",
        ),
        // HTTP Proxy-Authorization
        (
            Regex::new(r"(?i)(proxy-authorization\s*:\s*)\S.*").unwrap(),
            "${1}<BLITZ>",
        ),
        // Password assignment
        (
            Regex::new(r"(?i)(password|passwd|pwd)\s*[=:]\s*\S+").unwrap(),
            "${1}=<BLITZ>",
        ),
        // Generic key/token assignment
        (
            Regex::new(r#"(?i)(api[_-]?key|api[_-]?secret|access[_-]?token|auth[_-]?token|secret[_-]?key|client[_-]?secret)\s*[=:]\s*['"]?[A-Za-z0-9\-_.+/]{8,}['"]?"#).unwrap(),
            "${1}=<BLITZ>",
        ),
        // URL credentials (preserve scheme and username, redact password)
        (
            Regex::new(r"([a-zA-Z][a-zA-Z0-9+\-.]*://)([^:@\s]+):([^@\s]+)@").unwrap(),
            "${1}${2}:<BLITZ>@",
        ),
        // SSH public key
        (
            Regex::new(r"(ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp256)\s+AAAA[0-9A-Za-z+/=]+").unwrap(),
            "${1} <BLITZ>",
        ),
    ];

    let pem_begin = Regex::new(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?(?:PRIVATE KEY|CERTIFICATE|PUBLIC KEY)-----",
    )
    .unwrap();

    let pem_end = Regex::new(r"-----END .+-----").unwrap();

    Patterns {
        inline,
        pem_begin,
        pem_end,
    }
});
