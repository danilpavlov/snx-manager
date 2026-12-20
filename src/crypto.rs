use crate::{atomic, wire::id};
use anyhow::{Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    aead::*,
    digest,
    rand::{SecureRandom, SystemRandom},
};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer},
};
use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
};

pub fn random() -> [u8; 32] {
    let mut b = [0u8; 32];
    SystemRandom::new().fill(&mut b).expect("OS entropy");
    b
}
pub fn token() -> String {
    URL_SAFE_NO_PAD.encode(random())
}
pub fn hash(data: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, data).as_ref().into()
}
fn key(raw: &[u8]) -> Result<LessSafeKey> {
    Ok(LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, raw).map_err(|_| anyhow!("invalid vault key"))?,
    ))
}
pub fn seal(raw: &[u8], pass: &str) -> Result<Vec<u8>> {
    let n: [u8; 12] = random()[..12].try_into()?;
    let mut v = pass.as_bytes().to_vec();
    key(raw)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(n),
            Aad::from(b"snx-shared-v1"),
            &mut v,
        )
        .map_err(|_| anyhow!("vault encryption failed"))?;
    Ok([&n[..], &v].concat())
}
pub fn open(raw: &[u8], mut blob: Vec<u8>) -> Result<String> {
    ensure!(blob.len() >= 28, "invalid vault record");
    let n = Nonce::assume_unique_for_key(blob[..12].try_into()?);
    let s = key(raw)?
        .open_in_place(n, Aad::from(b"snx-shared-v1"), &mut blob[12..])
        .map_err(|_| anyhow!("vault authentication failed"))?;
    Ok(String::from_utf8(s.to_vec())?)
}

fn ssl(args: &[&str], input: &[u8]) -> Result<Vec<u8>> {
    let mut c = Command::new("openssl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    c.stdin.take().unwrap().write_all(input)?;
    let out = c.wait_with_output()?;
    ensure!(out.status.success(), "OpenSSL {} failed", args[0]);
    Ok(out.stdout)
}
pub fn init(host: &str) -> Result<()> {
    let addr: std::net::Ipv4Addr = host.parse()?;
    for p in [
        "ca.key",
        "ca.pem",
        "vault.key",
        "server.key",
        "manager.sqlite",
    ] {
        ensure!(!std::path::Path::new(p).exists(), "already initialized");
    }
    atomic("vault.key", random())?;
    ssl(
        &[
            "req",
            "-new",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "3650",
            "-subj",
            "/CN=SNX Manager CA",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        &[],
    )?;
    let csr = csr("server.key")?;
    atomic(
        "server.ext",
        format!(
            "subjectAltName=IP:{addr}\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n"
        ),
    )?;
    atomic(
        "agent.ext",
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n",
    )?;
    atomic("server.pem", sign(&csr, "server", "server.ext")?)?;
    Ok(())
}
pub fn csr(path: &str) -> Result<Vec<u8>> {
    ssl(
        &[
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            path,
            "-subj",
            "/CN=snx",
        ],
        &[],
    )
}
pub fn sign(csr: &[u8], name: &str, ext: &str) -> Result<Vec<u8>> {
    ssl(
        &[
            "x509",
            "-req",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-days",
            "365",
            "-set_serial",
            &format!("0x{}", id().replace('-', "")),
            "-subj",
            &format!("/CN={name}"),
            "-extfile",
            ext,
        ],
        csr,
    )
}
pub fn cert(pem: &[u8]) -> Result<CertificateDer<'static>> {
    Ok(rustls_pemfile::certs(&mut &pem[..])
        .next()
        .ok_or_else(|| anyhow!("missing certificate"))??)
}
pub fn roots() -> Result<RootCertStore> {
    let mut r = RootCertStore::empty();
    r.add(cert(&fs::read("ca.pem")?)?)?;
    Ok(r)
}
pub fn pair(name: &str) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let key = fs::read(format!("{name}.key"))?;
    Ok((
        vec![cert(&fs::read(format!("{name}.pem"))?)?],
        rustls_pemfile::private_key(&mut &key[..])?.ok_or_else(|| anyhow!("missing key"))?,
    ))
}
#[test]
fn vault_authentication() {
    let k = random();
    let mut b = seal(&k, "test-password").unwrap();
    assert_eq!(open(&k, b.clone()).unwrap(), "test-password");
    assert!(open(&random(), b.clone()).is_err());
    b[14] ^= 1;
    assert!(open(&k, b).is_err());
}

// Both reqwest and the WebSocket client use the ring provider on ARM and x86.
#[allow(deprecated)]
pub fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}
