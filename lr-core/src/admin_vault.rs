//! 本文件核心作用：管理员加盐 SHA-256 密码校验及自定义系统镜像与软件总目录加密持久化工具。

use anyhow::{bail, Result};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// 默认管理员密码加盐值（编译期可通过 `LR_ADMIN_PASSWORD_SALT` 覆盖）。
pub const DEFAULT_ADMIN_SALT: &str = "lr_admin_v3_9f4b2c8e1d7a6035";

/// 默认管理员密码的加盐 SHA-256 摘要（编译期可通过 `LR_ADMIN_PASSWORD_SHA256` 覆盖）。
pub const DEFAULT_ADMIN_PASSWORD_SHA256: &str =
    "45e6f03e996e0d2710d87c750bef4413cfde23232123ce50fc36c1aa5f151ebd";

/// 加密容器文件头魔数。
pub const VAULT_MAGIC: &[u8; 8] = b"LRCAT01\0";
/// 随机 Nonce 长度（128 位）。
pub const VAULT_NONCE_LEN: usize = 16;
/// 完整性认证标签长度（256 位）。
pub const VAULT_TAG_LEN: usize = 32;

/// 内部封装密钥材料（用于保护 `bin\custom_catalog.dat` 明文配置不被直接改写或外泄）。
const CATALOG_VAULT_KEY: &[u8; 32] = b"LetRecovery::CustomCatalog::v3!\0";

/// 返回当前构建生效的管理员默认盐值。
pub fn compile_time_admin_salt() -> &'static str {
    option_env!("LR_ADMIN_PASSWORD_SALT")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(DEFAULT_ADMIN_SALT)
}

/// 返回当前构建生效的管理员默认加盐密码哈希。
pub fn compile_time_admin_password_sha256() -> &'static str {
    option_env!("LR_ADMIN_PASSWORD_SHA256")
        .map(str::trim)
        .filter(|value| value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap_or(DEFAULT_ADMIN_PASSWORD_SHA256)
}

/// 按 `{salt}:{password}` 计算小写 64 位十六进制 SHA-256 摘要。
pub fn compute_salted_password_sha256(salt: &str, password: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update(b":");
    hasher.update(password.as_bytes());
    bytes_to_lower_hex(&hasher.finalize())
}

/// 以常量时间校验候选密码是否与期望的加盐 SHA-256 摘要一致。
pub fn verify_salted_password(salt: &str, expected_sha256_hex: &str, candidate: &str) -> bool {
    if salt.is_empty() || candidate.is_empty() {
        return false;
    }
    let normalized = expected_sha256_hex.trim().to_ascii_lowercase();
    if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let actual = compute_salted_password_sha256(salt, candidate);
    bool::from(actual.as_bytes().ct_eq(normalized.as_bytes()))
}

/// 使用默认封装密钥加密并认证目录 JSON 载荷，返回完整容器字节。
pub fn encrypt_catalog_payload(plaintext: &[u8], nonce: [u8; VAULT_NONCE_LEN]) -> Vec<u8> {
    encrypt_catalog_payload_with_key(plaintext, CATALOG_VAULT_KEY, nonce)
}

/// 使用默认封装密钥校验并解密目录容器字节。
pub fn decrypt_catalog_payload(blob: &[u8]) -> Result<Vec<u8>> {
    decrypt_catalog_payload_with_key(blob, CATALOG_VAULT_KEY)
}

/// 使用指定密钥加密并认证目录载荷：`[MAGIC 8B][NONCE 16B][CIPHERTEXT][TAG 32B]`。
pub fn encrypt_catalog_payload_with_key(
    plaintext: &[u8],
    key_seed: &[u8],
    nonce: [u8; VAULT_NONCE_LEN],
) -> Vec<u8> {
    let (enc_key, mac_key) = derive_vault_keys(key_seed, &nonce);
    let mut ciphertext = vec![0u8; plaintext.len()];
    apply_keystream(&enc_key, &nonce, plaintext, &mut ciphertext);
    let tag = compute_mac_tag(&mac_key, &nonce, &ciphertext);

    let mut out =
        Vec::with_capacity(VAULT_MAGIC.len() + VAULT_NONCE_LEN + ciphertext.len() + VAULT_TAG_LEN);
    out.extend_from_slice(VAULT_MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    out.extend_from_slice(&tag);
    out
}

/// 使用指定密钥校验完整性并解密目录容器字节。
pub fn decrypt_catalog_payload_with_key(blob: &[u8], key_seed: &[u8]) -> Result<Vec<u8>> {
    let min_len = VAULT_MAGIC.len() + VAULT_NONCE_LEN + VAULT_TAG_LEN;
    if blob.len() < min_len {
        bail!("加密目录文件长度无效（{} 字节）", blob.len());
    }
    if &blob[..VAULT_MAGIC.len()] != VAULT_MAGIC {
        bail!("加密目录文件头魔数不匹配");
    }
    let nonce_start = VAULT_MAGIC.len();
    let ciphertext_start = nonce_start + VAULT_NONCE_LEN;
    let tag_start = blob.len() - VAULT_TAG_LEN;

    let mut nonce = [0u8; VAULT_NONCE_LEN];
    nonce.copy_from_slice(&blob[nonce_start..ciphertext_start]);
    let ciphertext = &blob[ciphertext_start..tag_start];
    let expected_tag = &blob[tag_start..];

    let (enc_key, mac_key) = derive_vault_keys(key_seed, &nonce);
    let actual_tag = compute_mac_tag(&mac_key, &nonce, ciphertext);
    if !bool::from(actual_tag.ct_eq(expected_tag)) {
        bail!("加密目录完整性校验失败，文件可能已损坏或被篡改");
    }

    let mut plaintext = vec![0u8; ciphertext.len()];
    apply_keystream(&enc_key, &nonce, ciphertext, &mut plaintext);
    Ok(plaintext)
}

fn derive_vault_keys(key_seed: &[u8], nonce: &[u8; VAULT_NONCE_LEN]) -> ([u8; 32], [u8; 32]) {
    let mut enc = Sha256::new();
    enc.update(b"LRCAT01-ENC\0");
    enc.update(nonce);
    enc.update(key_seed);
    let enc_key: [u8; 32] = enc.finalize().into();

    let mut mac = Sha256::new();
    mac.update(b"LRCAT01-MAC\0");
    mac.update(nonce);
    mac.update(key_seed);
    let mac_key: [u8; 32] = mac.finalize().into();

    (enc_key, mac_key)
}

fn apply_keystream(
    enc_key: &[u8; 32],
    nonce: &[u8; VAULT_NONCE_LEN],
    input: &[u8],
    output: &mut [u8],
) {
    let mut offset = 0usize;
    let mut block_index = 0u64;
    while offset < input.len() {
        let mut hasher = Sha256::new();
        hasher.update(enc_key);
        hasher.update(nonce);
        hasher.update(block_index.to_le_bytes());
        let stream: [u8; 32] = hasher.finalize().into();
        let take = (input.len() - offset).min(stream.len());
        for i in 0..take {
            output[offset + i] = input[offset + i] ^ stream[i];
        }
        offset += take;
        block_index = block_index.wrapping_add(1);
    }
}

fn compute_mac_tag(
    mac_key: &[u8; 32],
    nonce: &[u8; VAULT_NONCE_LEN],
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(mac_key);
    hasher.update(VAULT_MAGIC);
    hasher.update(nonce);
    hasher.update((ciphertext.len() as u64).to_le_bytes());
    hasher.update(ciphertext);
    hasher.finalize().into()
}

fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn salted_password_hash_and_constant_time_verify_work() {
        let salt = "test_salt_unit";
        let secret = "synth_unit_pass_01";
        let digest = compute_salted_password_sha256(salt, secret);
        assert_eq!(digest.len(), 64);
        assert!(verify_salted_password(salt, &digest, secret));
        assert!(verify_salted_password(
            salt,
            &digest.to_ascii_uppercase(),
            secret
        ));
        assert!(!verify_salted_password(salt, &digest, "wrong_pass"));
        assert!(!verify_salted_password(salt, &digest, ""));
        assert!(!verify_salted_password(salt, "not_hex", secret));
    }

    #[test]
    fn default_admin_constants_are_well_formed() {
        assert!(!compile_time_admin_salt().is_empty());
        let expected = compile_time_admin_password_sha256();
        assert_eq!(expected.len(), 64);
        assert!(expected.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn catalog_vault_roundtrip_and_tamper_detection() {
        let payload = br#"{"schema_version":3,"custom_systems":[]}"#;
        let nonce = [7u8; VAULT_NONCE_LEN];
        let blob = encrypt_catalog_payload(payload, nonce);
        assert_ne!(&blob[..], payload);

        let restored = decrypt_catalog_payload(&blob).expect("valid vault decrypts");
        assert_eq!(restored, payload);

        let mut flipped = blob.clone();
        let mid = VAULT_MAGIC.len() + VAULT_NONCE_LEN + 4;
        flipped[mid] ^= 0x01;
        assert!(decrypt_catalog_payload(&flipped).is_err());

        let wrong_key = decrypt_catalog_payload_with_key(&blob, b"other-key");
        assert!(wrong_key.is_err());

        assert!(decrypt_catalog_payload(&blob[..12]).is_err());
    }
}
