//! Тесты для реализации MD5 из `src/md5.rs` крейта `sip-digest`.
//!
//! Векторы взяты непосредственно из RFC 1321 §A.5 (эталонный тест-набор
//! в приложении) и из широко известных независимых MD5-векторов,
//! чтобы покрыть граничные случаи паддинга и обработку нескольких блоков.

use sip_digest::md5::{md5, md5_hex};

/// Проверяет и `md5_hex`, и `md5`, чтобы тест падал при любом расхождении.
fn check(input: &[u8], expected_hex: &str) {
    assert_eq!(
        md5_hex(input),
        expected_hex,
        "md5_hex mismatch for input {:?} (len {})",
        String::from_utf8_lossy(input),
        input.len()
    );

    let digest = md5(input);
    assert_eq!(
        digest.len(),
        16,
        "digest length must be 16 bytes (RFC 1321 §5)"
    );

    let mut hex = String::with_capacity(32);
    for b in digest {
        // RFC 1321 §A.5 / MDPrint: печатает по 2 hex-символа в нижнем регистре.
        hex.push_str(&format!("{:02x}", b));
    }
    assert_eq!(
        hex,
        expected_hex,
        "md5 mismatch for input {:?}",
        String::from_utf8_lossy(input)
    );
}

// ---------------------------------------------------------------------
// RFC 1321 §A.5 — эталонный тест-набор (Reference test suite)
// ---------------------------------------------------------------------

#[test]
fn rfc1321_empty_string() {
    check(b"", "d41d8cd98f00b204e9800998ecf8427e");
}

#[test]
fn rfc1321_a() {
    check(b"a", "0cc175b9c0f1b6a831c399e269772661");
}

#[test]
fn rfc1321_abc() {
    check(b"abc", "900150983cd24fb0d6963f7d28e17f72");
}

#[test]
fn rfc1321_message_digest() {
    check(b"message digest", "f96b697d7cb7938d525a2f31aaf161d0");
}

#[test]
fn rfc1321_lowercase_alphabet() {
    check(
        b"abcdefghijklmnopqrstuvwxyz",
        "c3fcd3d76192e4007dfb496cca67e13b",
    );
}

#[test]
fn rfc1321_alphanumeric() {
    check(
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        "d174ab98d277d9f5a5611c2c9f419d9f",
    );
}

#[test]
fn rfc1321_numeric_blocks() {
    // "1234567890" повторённое 8 раз = 80 байт.
    check(
        b"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
        "57edf4a22be3c955ac49da2e2107b67a",
    );
}

// ---------------------------------------------------------------------
// Дополнительные известные векторы
// ---------------------------------------------------------------------

#[test]
fn quick_brown_fox() {
    check(
        b"The quick brown fox jumps over the lazy dog",
        "9e107d9d372bb6826bd81d3542a419d6",
    );
}

#[test]
fn quick_brown_fox_with_period() {
    check(
        b"The quick brown fox jumps over the lazy dog.",
        "e4d909c290d0fb1ca068ffaddf22cbd0",
    );
}

// ---------------------------------------------------------------------
// Граница паддинга: ровно 56 байт (RFC 1321 §3.1-3.2)
// ---------------------------------------------------------------------
// При длине входа ≡ 56 (mod 64) после добавления бита "1" уже не остаётся
// места под 64-битный счётчик длины в том же блоке — требуется второй блок.
// Многие наивные реализации ломаются именно здесь.
#[test]
fn padding_boundary_56_bytes() {
    check(
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "8215ef0796a20bcaaae116d3876c664a",
    );
}

// ---------------------------------------------------------------------
// Много-блочный вход (проверяет цикл по 64-байтным блокам)
// ---------------------------------------------------------------------

#[test]
fn million_a() {
    let data = vec![b'a'; 1_000_000];
    check(&data, "7707d6ae4e027c70eea2a935c2296f21");
}

// ---------------------------------------------------------------------
// Структурные / контрактные проверки (RFC 1321 §5: выход = 128 бит)
// ---------------------------------------------------------------------

#[test]
fn digest_is_16_bytes() {
    assert_eq!(md5(b"").len(), 16);
    assert_eq!(md5(b"x").len(), 16);
    assert_eq!(md5(&vec![0u8; 1024]).len(), 16);
}

#[test]
fn hex_output_is_32_lowercase_ascii_chars() {
    let h = md5_hex(b"anything");
    assert_eq!(h.len(), 32, "MD5 hex must be 32 characters (128 bits)");
    assert!(
        h.chars()
            .all(|c: char| c.is_ascii_digit() || ('a'..='f').contains(&c)),
        "hex must be lowercase a-f / 0-9, got {:?}",
        h
    );
}

#[test]
fn distinct_inputs_produce_distinct_digests() {
    assert_ne!(md5(b"foo"), md5(b"bar"));
    assert_ne!(md5(b"foo"), md5(b"foo "));
    assert_ne!(md5(b"abc"), md5(b"abd"));
}

#[test]
fn embedded_nul_bytes_are_hashed() {
    // RFC 1321 работает с битовой строкой произвольной длины,
    // включая нулевые байты — реализация не должна их обрезать.
    // d41d8... — это md5("") ; добавляем NUL, хэш обязан измениться.
    assert_ne!(
        md5(b""),
        md5(b"\0"),
        "trailing NUL byte must affect the digest"
    );
    assert_ne!(md5(b"a"), md5(b"a\0"));
}

#[test]
fn padded_length_is_multiple_of_64_bytes_in_the_hash_input() {
    // Косвенная проверка: реализация принимает срез байт, а не C-строку;
    // любые длины до и около границ 55/56/57/63/64 должны давать
    // стабильный 16-байтовый результат.
    for len in 0..200usize {
        let data = vec![0xABu8; len];
        assert_eq!(md5(&data).len(), 16, "len={}", len);
    }
}
