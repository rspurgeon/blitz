// Integration tests for blitz redaction patterns.
// Each test calls process_line (or runs through process_line in sequence for multi-line cases).

use std::io::Write;
use std::process::{Command, Stdio};

fn run_blitz(input: &str) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_blitz"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("failed to start blitz");

    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();

    let output = child.wait_with_output().expect("failed to wait on blitz");
    String::from_utf8(output.stdout).expect("non-utf8 output")
}

// ─── JWT ────────────────────────────────────────────────────────────────────

#[test]
fn jwt_fully_redacted() {
    let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    let input = format!("token: {jwt}\n");
    let output = run_blitz(&input);
    assert!(!output.contains("eyJ"), "JWT header should be redacted");
    assert!(output.contains("<BLITZ>"), "should contain placeholder");
    assert!(output.contains("token: "), "surrounding text preserved");
}

// ─── Bearer token ────────────────────────────────────────────────────────────

#[test]
fn bearer_token_redacted() {
    let input = "Authorization: Bearer abc123token\n";
    let output = run_blitz(input);
    assert!(
        output.contains("Bearer <BLITZ>"),
        "bearer placeholder present: {output:?}"
    );
    assert!(!output.contains("abc123token"), "raw token gone");
}

#[test]
fn authorization_bearer_header() {
    let input = "Authorization: Bearer eyJhbGciOiJSUzI1NiJ9\n";
    let output = run_blitz(input);
    assert!(output.contains("<BLITZ>"), "placeholder present");
    assert!(!output.contains("eyJhbGciOiJSUzI1NiJ9"), "raw value gone");
}

#[test]
fn authorization_basic_header() {
    let input = "Authorization: Basic dXNlcjpwYXNz\n";
    let output = run_blitz(input);
    assert!(output.contains("<BLITZ>"), "placeholder present");
    assert!(!output.contains("dXNlcjpwYXNz"), "raw value gone");
}

// ─── AWS ─────────────────────────────────────────────────────────────────────

#[test]
fn aws_access_key_redacted() {
    let input = "key=AKIAIOSFODNN7EXAMPLE\n";
    let output = run_blitz(input);
    assert!(output.contains("<BLITZ>"), "placeholder present");
    assert!(!output.contains("AKIAIOSFODNN7EXAMPLE"), "raw key gone");
}

// ─── Password assignment ─────────────────────────────────────────────────────

#[test]
fn password_assignment_redacted() {
    let input = "password=hunter2\n";
    let output = run_blitz(input);
    assert!(output.contains("password=<BLITZ>"), "got: {output:?}");
    assert!(!output.contains("hunter2"), "raw password gone");
}

#[test]
fn passwd_colon_redacted() {
    let input = "passwd: supersecret\n";
    let output = run_blitz(input);
    assert!(
        output.contains("<BLITZ>"),
        "placeholder present: {output:?}"
    );
    assert!(!output.contains("supersecret"), "raw value gone");
}

// ─── URL credentials ─────────────────────────────────────────────────────────

#[test]
fn url_credentials_redacted() {
    let input = "connecting to https://alice:s3cr3tpw@example.com/path\n";
    let output = run_blitz(input);
    assert!(output.contains("alice"), "username preserved: {output:?}");
    assert!(output.contains("<BLITZ>@"), "password replaced: {output:?}");
    assert!(!output.contains("s3cr3tpw"), "raw password gone");
    assert!(output.contains("https://"), "scheme preserved");
}

// ─── PEM block ───────────────────────────────────────────────────────────────

#[test]
fn pem_private_key_block_redacted() {
    let input = "\
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA2a2rwplBQLzHPZe5usP1o0/M
someMoreBase64HereABCDEFGHIJKLMNOP
-----END RSA PRIVATE KEY-----
after pem
";
    let output = run_blitz(input);
    assert!(output.contains("<BLITZ>"), "placeholder present");
    assert!(!output.contains("MIIEowIBAAKCAQEA"), "key material gone");
    assert!(!output.contains("BEGIN RSA PRIVATE KEY"), "BEGIN line gone");
    assert!(!output.contains("END RSA PRIVATE KEY"), "END line gone");
    assert!(output.contains("after pem"), "text after block preserved");
    // The entire PEM block collapses to a single <BLITZ> line
    let blitz_count = output.matches("<BLITZ>").count();
    assert_eq!(
        blitz_count, 1,
        "exactly one <BLITZ> for the PEM block, got {blitz_count}"
    );
}

#[test]
fn pem_openssh_private_key_redacted() {
    let input = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAA
-----END OPENSSH PRIVATE KEY-----
";
    let output = run_blitz(input);
    assert!(output.contains("<BLITZ>"));
    assert!(!output.contains("b3BlbnNzaC1rZXktdjEAAAAA"));
}

// ─── Clean lines pass through ─────────────────────────────────────────────────

#[test]
fn clean_lines_pass_through() {
    let input = "Hello, world!\nThis is a normal log line.\nNo secrets here.\n";
    let output = run_blitz(input);
    assert_eq!(input, output, "clean lines must be byte-identical");
}

// ─── Line ending preservation ─────────────────────────────────────────────────

#[test]
fn crlf_line_endings_preserved() {
    let input = "password=secret\r\nnormal line\r\n";
    let output = run_blitz(input);
    assert!(output.contains("\r\n"), "CRLF preserved");
    assert!(output.contains("normal line\r\n"), "second line intact");
    assert!(!output.contains("secret"), "password redacted");
}

// ─── Mid-line redaction ───────────────────────────────────────────────────────

#[test]
fn secret_mid_line_preserved_context() {
    let input = "2024-01-01 INFO connecting to https://user:p@ssw0rd@db.internal:5432/mydb\n";
    let output = run_blitz(input);
    assert!(output.contains("2024-01-01 INFO"), "timestamp preserved");
    assert!(output.contains("user"), "username preserved");
    assert!(!output.contains("p@ssw0rd"), "password redacted");
    assert!(output.contains("<BLITZ>@"), "placeholder present");
}

// ─── HTTP header tests ────────────────────────────────────────────────────────

#[test]
fn cookie_header_redacted() {
    let input = "Cookie: session=abc123; path=/\n";
    let output = run_blitz(input);
    assert!(
        output.contains("<BLITZ>"),
        "placeholder present: {output:?}"
    );
    assert!(!output.contains("abc123"), "cookie value gone");
}

#[test]
fn set_cookie_header_redacted() {
    let input = "Set-Cookie: token=s3cr3t; HttpOnly\n";
    let output = run_blitz(input);
    assert!(
        output.contains("<BLITZ>"),
        "placeholder present: {output:?}"
    );
    assert!(!output.contains("s3cr3t"), "cookie value gone");
}

#[test]
fn x_api_key_header_redacted() {
    let input = "X-Api-Key: my-secret-key-value\n";
    let output = run_blitz(input);
    assert!(
        output.contains("<BLITZ>"),
        "placeholder present: {output:?}"
    );
    assert!(!output.contains("my-secret-key-value"), "value gone");
}

#[test]
fn x_auth_token_header_redacted() {
    let input = "X-Auth-Token: tok_abcdef123456\n";
    let output = run_blitz(input);
    assert!(
        output.contains("<BLITZ>"),
        "placeholder present: {output:?}"
    );
    assert!(!output.contains("tok_abcdef123456"), "value gone");
}

// ─── Generic API key assignment ───────────────────────────────────────────────

#[test]
fn api_key_assignment_redacted() {
    let input = "api_key=ABCDEFGH12345678\n";
    let output = run_blitz(input);
    assert!(
        output.contains("<BLITZ>"),
        "placeholder present: {output:?}"
    );
    assert!(!output.contains("ABCDEFGH12345678"), "value gone");
}

#[test]
fn client_secret_assignment_redacted() {
    let input = "client_secret=MySecretValue123\n";
    let output = run_blitz(input);
    assert!(
        output.contains("<BLITZ>"),
        "placeholder present: {output:?}"
    );
    assert!(!output.contains("MySecretValue123"), "value gone");
}

// ─── Kong Konnect tokens ──────────────────────────────────────────────────────

#[test]
fn kong_kpat_redacted() {
    let input = "token: kpat_jdfkjf\n";
    let output = run_blitz(input);
    assert!(output.contains("<BLITZ>"), "placeholder present: {output:?}");
    assert!(!output.contains("kpat_"), "raw token gone");
    assert!(output.contains("token: "), "surrounding text preserved");
}

#[test]
fn kong_spat_redacted() {
    let input = "token: spat_4Juwjj3n27CECDR0bXYZ123\n";
    let output = run_blitz(input);
    assert!(output.contains("<BLITZ>"), "placeholder present: {output:?}");
    assert!(!output.contains("spat_"), "raw token gone");
    assert!(output.contains("token: "), "surrounding text preserved");
}
