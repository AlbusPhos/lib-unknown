// SPDX-License-Identifier: MPL-2.0

#[allow(unused_imports)]
use lib_unknown_polymorphism::poly;

use super::core::{Key, volatile_wipe_u8, volatile_wipe_u32};
use crate::core::xor::f_xor_u8;
use lib_unknown_errors::*;
use lib_unknown_hide::hide_array_lazy;
use lib_unknown_hide::lazy::LazyLock;

static CONSTANTS: LazyLock<[u32; 4]> =
    hide_array_lazy!(u32, [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);

/// 四分之一轮运算 - ChaCha20的核心操作单元
#[poly(inline = 0.6)]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

/// ChaCha20 块函数 - 生成一个512bit(64字节)的密钥流块
///
/// # 参数
/// - key: 256位密钥,表示为8个u32
/// - counter: 32位块计数器
/// - nonce: 96位随机数,表示为3个u32
#[poly(inline = 0.6)]
fn chacha20_block(key: &[u32; 8], counter: u32, nonce: &[u32; 3]) -> [u32; 16] {
    let mut state: [u32; 16] = [
        CONSTANTS[0],
        CONSTANTS[1],
        CONSTANTS[2],
        CONSTANTS[3],
        key[0],
        key[1],
        key[2],
        key[3],
        key[4],
        key[5],
        key[6],
        key[7],
        counter,
        nonce[0],
        nonce[1],
        nonce[2],
    ];

    let initial_state = state;

    for _ in 0..10 {
        quarter_round(&mut state, 0, 4, 8, 12);
        quarter_round(&mut state, 1, 5, 9, 13);
        quarter_round(&mut state, 2, 6, 10, 14);
        quarter_round(&mut state, 3, 7, 11, 15);

        quarter_round(&mut state, 0, 5, 10, 15);
        quarter_round(&mut state, 1, 6, 11, 12);
        quarter_round(&mut state, 2, 7, 8, 13);
        quarter_round(&mut state, 3, 4, 9, 14);
    }

    for i in 0..16 {
        state[i] = state[i].wrapping_add(initial_state[i]);
    }

    state
}

#[poly(inline = 0.85)]
fn serialize_block(state: &[u32; 16]) -> [u8; 64] {
    let mut output = [0u8; 64];
    let n: usize = lib_unknown_polymorphism::poly_select!(core::hint::black_box(16), 16);

    for i in 0..n {
        output[i * 4..i * 4 + 4].copy_from_slice(&state[i].to_le_bytes());
    }
    output
}

#[poly(inline = 0.85)]
fn bytes_to_u32_array_8(bytes: &[u8; 32]) -> [u32; 8] {
    let mut result = [0u32; 8];
    for i in 0..8 {
        result[i] = u32::from_le_bytes([
            bytes[i * 4],
            bytes[i * 4 + 1],
            bytes[i * 4 + 2],
            bytes[i * 4 + 3],
        ]);
    }
    result
}

#[poly(inline = 0.85)]
fn bytes_to_u32_array_3(bytes: &[u8; 12]) -> [u32; 3] {
    let mut result = [0u32; 3];
    for i in 0..3 {
        result[i] = u32::from_le_bytes([
            bytes[i * 4],
            bytes[i * 4 + 1],
            bytes[i * 4 + 2],
            bytes[i * 4 + 3],
        ]);
    }
    result
}

/// 通用 ChaCha20：对 `input` 中的数据以 `initial_counter` 为起始块计数做流加密/解密，
/// 由调用方传入具体异或实现 `cipher`（用于编译期多态轮转选择）。
///
/// # Errors
///
/// - `key` / `nonce` 字节长度与 `Key<32>` / `Key<12>` 不匹配时返回
///   [`ErrType::InvalidKeyLength`]（严格模式，不再补零或截断）；
/// - 输入所需块数加上 `initial_counter` 超过 `u32::MAX` 时返回
///   [`ErrType::CounterOverflow`]（防止块计数器回绕导致密钥流重用）。
#[poly(inline = 0.6)]
pub fn chacha20<K: Key<32>, N: Key<12>>(
    input: &mut [u8],
    key: K,
    nonce: N,
    initial_counter: u32,
    cipher: fn(&mut [u8], &[u8; 64]),
) -> Result<()> {
    let mut k = key.into_key(false)?;
    let mut n = nonce.into_key(false)?;
    let mut key_words = bytes_to_u32_array_8(&k);
    let mut nonce_words = bytes_to_u32_array_3(&n);

    let blocks = (input.len() / 64 + usize::from(input.len() % 64 != 0)) as u64;
    ensure!(
        blocks == 0 || u64::from(initial_counter) + (blocks - 1) <= u64::from(u32::MAX),
        ErrType::CounterOverflow {
            initial: initial_counter,
            blocks,
        }
    );

    for (index, chunk) in input.chunks_mut(64).enumerate() {
        // 已在上方校验总块数不会溢出；`index < blocks <= u32::MAX`。
        let block_counter = initial_counter + index as u32;
        let block_state = chacha20_block(&key_words, block_counter, &nonce_words);
        let mut key_stream = serialize_block(&block_state);
        cipher(chunk, &key_stream);
        volatile_wipe_u8(&mut key_stream);
    }

    volatile_wipe_u8(&mut k);
    volatile_wipe_u8(&mut n);
    volatile_wipe_u32(&mut key_words);
    volatile_wipe_u32(&mut nonce_words);
    Ok(())
}

/// 标准异或实现的 ChaCha20（counter=0 起）。
///
/// # Errors
///
/// - 仅当 `key`/`nonce` 转换失败时返回
///   [`ErrType::InvalidKeyLength`]；宽松模式下不会触发。
#[poly(inline = 0.85)]
pub fn chacha20_0<K: Key<32>, N: Key<12>>(input: &mut [u8], key: K, nonce: N) -> Result<()> {
    chacha20(input, key, nonce, 0, |c, k| {
        for (byte, k) in c.iter_mut().zip(k.iter()) {
            *byte ^= k;
        }
    })
}

/// 等价于 [`chacha20_0`]，异或以替身实现 `f_xor_u8` 完成以规避典型 `xor` 指令模式。
///
/// # Errors
///
/// - 仅当 `key`/`nonce` 转换失败时返回
///   [`ErrType::InvalidKeyLength`]；宽松模式下不会触发。
#[poly(inline = 0.85)]
pub fn chacha20_1<K: Key<32>, N: Key<12>>(input: &mut [u8], key: K, nonce: N) -> Result<()> {
    chacha20(input, key, nonce, 0, |c, k| {
        for (byte, k) in c.iter_mut().zip(k.iter()) {
            *byte = f_xor_u8(*byte, *k);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc8439_block_function() {
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];

        let nonce: [u8; 12] = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];

        let counter: u32 = 1;

        let key_words = bytes_to_u32_array_8(&key);
        let nonce_words = bytes_to_u32_array_3(&nonce);
        let block = chacha20_block(&key_words, counter, &nonce_words);
        let output = serialize_block(&block);

        let expected: [u8; 64] = [
            0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20,
            0x71, 0xc4, 0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03, 0x04, 0x22, 0xaa, 0x9a,
            0xc3, 0xd4, 0x6c, 0x4e, 0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09, 0x14, 0xc2,
            0xd7, 0x05, 0xd9, 0x8b, 0x02, 0xa2, 0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9,
            0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50, 0x3c, 0x4e,
        ];

        assert_eq!(output, expected, "ChaCha20 block function 测试失败!");
    }

    #[test]
    fn test_chacha20_strict_key_and_nonce_length() {
        let mut buf = [0u8; 16];

        let bad_key = chacha20_0(&mut buf, [0u8; 16], [0u8; 12]).unwrap_err();
        assert!(matches!(
            bad_key.err_type(),
            ErrType::InvalidKeyLength {
                expected: 32,
                actual: 16
            }
        ));

        let bad_nonce = chacha20_0(&mut buf, [0u8; 32], [0u8; 8]).unwrap_err();
        assert!(matches!(
            bad_nonce.err_type(),
            ErrType::InvalidKeyLength {
                expected: 12,
                actual: 8
            }
        ));
    }

    #[test]
    fn test_chacha20_counter_overflow_is_rejected() {
        let mut buf = [0u8; 65];
        let err = chacha20(&mut buf, [0u8; 32], [0u8; 12], u32::MAX, |c, k| {
            for (byte, k) in c.iter_mut().zip(k.iter()) {
                *byte ^= k;
            }
        })
        .unwrap_err();
        assert!(matches!(
            err.err_type(),
            ErrType::CounterOverflow {
                initial: u32::MAX,
                blocks: 2
            }
        ));

        // 恰好 1 块仍处于上限内。
        let mut one = [0u8; 64];
        assert!(chacha20_0(&mut one, [0u8; 32], [0u8; 12]).is_ok());
    }

    #[test]
    fn test_chacha20_xor_roundtrip() {
        let key = [0x5au8; 32];
        let nonce = [0xa5u8; 12];
        let original_text = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";

        let mut buffer = original_text.to_vec();

        chacha20_0(&mut buffer, key, nonce).unwrap();
        assert_ne!(&buffer[..], &original_text[..]);

        chacha20_1(&mut buffer, key, nonce).unwrap();
        assert_eq!(&buffer[..], &original_text[..]);
    }

    #[test]
    #[ignore = "performance benchmark"]
    fn test_bench() {
        use core::hint::black_box;
        const SIZE: usize = 1024 * 111;
        const I: u64 = 30;
        let mb = SIZE as f64 / 1024.0 / 1024.0 * I as f64;
        let mut buf = std::vec![0u8; SIZE];
        let mut key = [0u8; 32];
        lib_unknown_rand::core::fill_bytes(buf.as_mut_slice());
        lib_unknown_rand::core::fill_bytes(key.as_mut_slice());

        let mut buf2 = buf.clone();

        let s = std::time::Instant::now();

        for _ in 0..black_box(I) {
            chacha20_1(&mut buf2, key, [0u8; 12]).unwrap();
        }

        println!("chacha20_1: {:.3} mb/s", mb / s.elapsed().as_secs_f64());
        let s = std::time::Instant::now();

        for _ in (0..black_box(I)).rev() {
            chacha20_1(&mut buf2, key, [0u8; 12]).unwrap();
        }

        println!("chacha20_1: {:.3} mb/s", mb / s.elapsed().as_secs_f64());

        assert_eq!(buf, buf2);
    }
}
