use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditHunk {
    pub old_text: String,
    pub new_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditRequest {
    pub expected_sha256: Option<String>,
    pub edits: Vec<EditHunk>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LineEnding {
    Lf,
    Crlf,
    Mixed,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchResult {
    pub content: String,
    pub sha256: String,
    pub line_ending: LineEnding,
    pub hunks_applied: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PatchError {
    EmptyEdits,
    EmptyOldText {
        hunk_index: usize,
    },
    Sha256Mismatch {
        expected: String,
        actual: String,
    },
    NoOpEdit {
        hunk_index: usize,
    },
    MatchNotFound {
        hunk_index: usize,
        nearest_line_hint: Option<usize>,
    },
    AmbiguousMatch {
        hunk_index: usize,
        count: usize,
        line_numbers: Vec<usize>,
    },
}

impl PatchError {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::EmptyEdits => "empty_edits",
            Self::EmptyOldText { .. } => "empty_old_text",
            Self::Sha256Mismatch { .. } => "sha256_mismatch",
            Self::NoOpEdit { .. } => "no_op_edit",
            Self::MatchNotFound { .. } => "match_not_found",
            Self::AmbiguousMatch { .. } => "ambiguous_match",
        }
    }
}

impl fmt::Display for PatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyEdits => write!(f, "edit request contains no hunks"),
            Self::EmptyOldText { hunk_index } => {
                write!(f, "hunk {hunk_index} has empty old_text")
            }
            Self::Sha256Mismatch { expected, actual } => {
                write!(
                    f,
                    "file sha256 mismatch: expected {expected}, actual {actual}"
                )
            }
            Self::NoOpEdit { hunk_index } => {
                write!(f, "hunk {hunk_index} old_text equals new_text (no-op)")
            }
            Self::MatchNotFound {
                hunk_index,
                nearest_line_hint,
            } => match nearest_line_hint {
                Some(line) => write!(
                    f,
                    "hunk {hunk_index} old_text not found (nearest match near line {line})"
                ),
                None => write!(f, "hunk {hunk_index} old_text not found"),
            },
            Self::AmbiguousMatch {
                hunk_index,
                count,
                line_numbers,
            } => write!(
                f,
                "hunk {hunk_index} old_text matched {count} times (lines {line_numbers:?})"
            ),
        }
    }
}

impl core::error::Error for PatchError {}

#[must_use]
pub fn detect_line_ending(text: &str) -> LineEnding {
    let bytes = text.as_bytes();
    let mut crlf = 0usize;
    let mut lf = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            crlf += 1;
            i += 2;
        } else if bytes[i] == b'\n' {
            lf += 1;
            i += 1;
        } else {
            i += 1;
        }
    }
    match (crlf, lf) {
        (0, 0) => LineEnding::None,
        (_, 0) => LineEnding::Crlf,
        (0, _) => LineEnding::Lf,
        _ => LineEnding::Mixed,
    }
}

/// Apply all edit hunks atomically to `original`.
///
/// When `original` uses uniform CRLF line endings, matching and replacement normalize CRLF -> LF
/// internally and restore CRLF on output so LF-formatted LLM edits preserve CRLF cleanly.
pub fn apply_edits(original: &str, request: &EditRequest) -> Result<PatchResult, PatchError> {
    if request.edits.is_empty() {
        return Err(PatchError::EmptyEdits);
    }

    let original_sha = sha256_hex(original.as_bytes());
    if let Some(expected) = &request.expected_sha256 {
        let trimmed = expected.trim();
        if !trimmed.eq_ignore_ascii_case(&original_sha) {
            return Err(PatchError::Sha256Mismatch {
                expected: trimmed.to_string(),
                actual: original_sha,
            });
        }
    }

    let line_ending = detect_line_ending(original);
    let uniform_crlf = line_ending == LineEnding::Crlf;

    let mut working = if uniform_crlf {
        original.replace("\r\n", "\n")
    } else {
        original.to_string()
    };

    for (hunk_index, hunk) in request.edits.iter().enumerate() {
        let (old_text, new_text) = if uniform_crlf {
            (
                hunk.old_text.replace("\r\n", "\n"),
                hunk.new_text.replace("\r\n", "\n"),
            )
        } else {
            (hunk.old_text.clone(), hunk.new_text.clone())
        };

        if old_text.is_empty() {
            return Err(PatchError::EmptyOldText { hunk_index });
        }
        if old_text == new_text {
            return Err(PatchError::NoOpEdit { hunk_index });
        }

        let match_offsets = find_all_match_offsets(&working, &old_text);
        match match_offsets.len() {
            0 => {
                let nearest_line_hint = find_nearest_line_hint(&working, &old_text);
                return Err(PatchError::MatchNotFound {
                    hunk_index,
                    nearest_line_hint,
                });
            }
            1 => {
                let start = match_offsets[0];
                let end = start + old_text.len();
                let mut next =
                    String::with_capacity(working.len() - old_text.len() + new_text.len());
                next.push_str(&working[..start]);
                next.push_str(&new_text);
                next.push_str(&working[end..]);
                working = next;
            }
            count => {
                let line_numbers = match_offsets
                    .into_iter()
                    .map(|off| line_number_at_offset(&working, off))
                    .collect();
                return Err(PatchError::AmbiguousMatch {
                    hunk_index,
                    count,
                    line_numbers,
                });
            }
        }
    }

    let final_content = if uniform_crlf {
        working.replace('\n', "\r\n")
    } else {
        working
    };
    let final_sha = sha256_hex(final_content.as_bytes());

    Ok(PatchResult {
        content: final_content,
        sha256: final_sha,
        line_ending,
        hunks_applied: request.edits.len(),
    })
}

fn find_all_match_offsets(haystack: &str, needle: &str) -> Vec<usize> {
    let mut offsets = Vec::new();
    if needle.is_empty() || haystack.len() < needle.len() {
        return offsets;
    }
    let mut pos = 0usize;
    while pos <= haystack.len() - needle.len() {
        if let Some(rel) = haystack[pos..].find(needle) {
            let abs = pos + rel;
            offsets.push(abs);
            let step = haystack[abs..].chars().next().map_or(1, char::len_utf8);
            pos = abs + step;
        } else {
            break;
        }
    }
    offsets
}

fn line_number_at_offset(text: &str, offset: usize) -> usize {
    let clamped = offset.min(text.len());
    text.as_bytes()[..clamped]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
        + 1
}

fn find_nearest_line_hint(haystack: &str, needle: &str) -> Option<usize> {
    if haystack.is_empty() {
        return None;
    }
    let haystack_lines: Vec<&str> = haystack.lines().collect();

    let needle_lines: Vec<&str> = needle
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let target = needle_lines
        .first()
        .copied()
        .unwrap_or_else(|| needle.trim());
    if target.is_empty() {
        return Some(1);
    }

    let mut best_line = 1usize;
    let mut best_score = 0usize;
    let target_tokens: Vec<&str> = target
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .collect();

    for (idx, line) in haystack_lines.iter().enumerate() {
        let trimmed = line.trim();
        let mut score = 0usize;
        if trimmed == target {
            score += 10_000;
            for (offset, extra_needle) in needle_lines.iter().enumerate().skip(1) {
                if let Some(next_line) = haystack_lines.get(idx + offset)
                    && next_line.trim() == *extra_needle
                {
                    score += 1_000;
                }
            }
        } else {
            if trimmed.contains(target) || (!trimmed.is_empty() && target.contains(trimmed)) {
                score += 500;
            }
            for tok in &target_tokens {
                if trimmed.contains(tok) {
                    score += tok.len().saturating_mul(10);
                }
            }
            score += common_prefix_len(trimmed, target);
        }

        if score > best_score {
            best_score = score;
            best_line = idx + 1;
        }
    }

    Some(best_line)
}

fn common_prefix_len(a: &str, b: &str) -> usize {
    a.chars().zip(b.chars()).take_while(|(x, y)| x == y).count()
}

/// Pure `#![no_std]` FIPS 180-4 SHA-256 digest.
#[must_use]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let rem = data.len() % 64;
    let pad_zeros = if rem < 56 { 55 - rem } else { 119 - rem };

    let mut padded = Vec::with_capacity(data.len() + 1 + pad_zeros + 8);
    padded.extend_from_slice(data);
    padded.push(0x80);
    padded.resize(padded.len() + pad_zeros, 0);
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let base = i * 4;
            *word = u32::from_be_bytes([
                chunk[base],
                chunk[base + 1],
                chunk[base + 2],
                chunk[base + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256_bytes(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn crlf_file_preserves_crlf_across_lf_multi_hunk_edits() {
        let original =
            "fn alpha() -> u32 {\r\n    1\r\n}\r\n\r\nfn beta() -> u32 {\r\n    2\r\n}\r\n";
        let sha = sha256_hex(original.as_bytes());
        let req = EditRequest {
            expected_sha256: Some(sha),
            edits: vec![
                EditHunk {
                    old_text: "fn alpha() -> u32 {\n    1\n}".to_string(),
                    new_text: "fn alpha() -> u32 {\n    10\n}".to_string(),
                },
                EditHunk {
                    old_text: "fn beta() -> u32 {\n    2\n}".to_string(),
                    new_text: "fn beta() -> u32 {\n    20\n}".to_string(),
                },
            ],
        };
        let res = apply_edits(original, &req).expect("multi-hunk edit should succeed");
        assert_eq!(res.line_ending, LineEnding::Crlf);
        assert_eq!(res.hunks_applied, 2);
        assert_eq!(
            res.content,
            "fn alpha() -> u32 {\r\n    10\r\n}\r\n\r\nfn beta() -> u32 {\r\n    20\r\n}\r\n"
        );
        assert_eq!(res.sha256, sha256_hex(res.content.as_bytes()));
    }

    #[test]
    fn error_paths_match_not_found_ambiguous_noop_sha_mismatch_and_atomic_rollback() {
        let original =
            "line one\nrepeat\nline three\nrepeat\nfn target_fn(x: i32) -> i32 {\n    x + 1\n}\n";

        // MatchNotFound with nearest line hint
        let missing = apply_edits(
            original,
            &EditRequest {
                expected_sha256: None,
                edits: vec![EditHunk {
                    old_text: "fn target_fn(x: u32) -> u32 {\n    x + 1\n}".to_string(),
                    new_text: "fn target_fn(x: u32) -> u32 {\n    x + 2\n}".to_string(),
                }],
            },
        )
        .unwrap_err();
        assert_eq!(
            missing,
            PatchError::MatchNotFound {
                hunk_index: 0,
                nearest_line_hint: Some(5),
            }
        );

        // AmbiguousMatch with exact 1-based line numbers
        let amb = apply_edits(
            original,
            &EditRequest {
                expected_sha256: None,
                edits: vec![EditHunk {
                    old_text: "repeat".to_string(),
                    new_text: "unique".to_string(),
                }],
            },
        )
        .unwrap_err();
        assert_eq!(
            amb,
            PatchError::AmbiguousMatch {
                hunk_index: 0,
                count: 2,
                line_numbers: vec![2, 4],
            }
        );

        // Overlapping ambiguity ("aa" inside "aaa")
        let overlap_amb = apply_edits(
            "aaa",
            &EditRequest {
                expected_sha256: None,
                edits: vec![EditHunk {
                    old_text: "aa".to_string(),
                    new_text: "bb".to_string(),
                }],
            },
        )
        .unwrap_err();
        assert_eq!(
            overlap_amb,
            PatchError::AmbiguousMatch {
                hunk_index: 0,
                count: 2,
                line_numbers: vec![1, 1],
            }
        );

        // NoOpEdit
        let noop = apply_edits(
            original,
            &EditRequest {
                expected_sha256: None,
                edits: vec![EditHunk {
                    old_text: "line one".to_string(),
                    new_text: "line one".to_string(),
                }],
            },
        )
        .unwrap_err();
        assert_eq!(noop, PatchError::NoOpEdit { hunk_index: 0 });

        // Sha256Mismatch
        let mismatch = apply_edits(
            original,
            &EditRequest {
                expected_sha256: Some("0".repeat(64)),
                edits: vec![EditHunk {
                    old_text: "line one".to_string(),
                    new_text: "line 1".to_string(),
                }],
            },
        )
        .unwrap_err();
        assert!(matches!(mismatch, PatchError::Sha256Mismatch { .. }));

        // Atomic all-or-nothing when hunk 1 succeeds on scratch and hunk 2 fails
        let mut owned = original.to_string();
        let atomic_err = apply_edits(
            &owned,
            &EditRequest {
                expected_sha256: None,
                edits: vec![
                    EditHunk {
                        old_text: "line one".to_string(),
                        new_text: "LINE ONE".to_string(),
                    },
                    EditHunk {
                        old_text: "nonexistent".to_string(),
                        new_text: "something".to_string(),
                    },
                ],
            },
        )
        .unwrap_err();
        assert!(matches!(
            atomic_err,
            PatchError::MatchNotFound { hunk_index: 1, .. }
        ));
        assert_eq!(owned, original);
        owned.clear();

        // Empty edits and empty old_text errors
        assert_eq!(
            apply_edits(
                "abc",
                &EditRequest {
                    expected_sha256: None,
                    edits: vec![],
                }
            )
            .unwrap_err(),
            PatchError::EmptyEdits
        );
        assert_eq!(
            apply_edits(
                "abc",
                &EditRequest {
                    expected_sha256: None,
                    edits: vec![EditHunk {
                        old_text: String::new(),
                        new_text: "x".to_string(),
                    }],
                }
            )
            .unwrap_err(),
            PatchError::EmptyOldText { hunk_index: 0 }
        );

        // Mixed line endings remain untouched without CRLF normalization
        let mixed = "a\r\nb\nc\r\n";
        let mixed_res = apply_edits(
            mixed,
            &EditRequest {
                expected_sha256: None,
                edits: vec![EditHunk {
                    old_text: "b\nc".to_string(),
                    new_text: "B\nc".to_string(),
                }],
            },
        )
        .unwrap();
        assert_eq!(mixed_res.line_ending, LineEnding::Mixed);
        assert_eq!(mixed_res.content, "a\r\nB\nc\r\n");
    }
}
