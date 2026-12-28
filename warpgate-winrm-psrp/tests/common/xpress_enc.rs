//! Test-only MS-XCA "LZ77 + Huffman" compressor and WinRM block framing. It mirrors the decoder's
//! lazy 16 bit refill so that the extra match-length bytes land where a real decoder reads them.
#![allow(dead_code)]

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};

#[derive(Clone, Copy, Debug)]
enum Tok {
    Lit(u8),
    Match { len: usize, off: usize },
}

fn lz77(data: &[u8], max_match: usize) -> Vec<Tok> {
    let mut toks = Vec::new();
    let mut table: HashMap<[u8; 3], Vec<usize>> = HashMap::new();
    let mut i = 0;
    while i < data.len() {
        let mut best = (0usize, 0usize);
        if i + 3 <= data.len() {
            let key = [data[i], data[i + 1], data[i + 2]];
            if let Some(cands) = table.get(&key) {
                for &p in cands.iter().rev().take(16) {
                    let off = i - p;
                    if off > 65535 {
                        break;
                    }
                    let mut l = 0;
                    while i + l < data.len() && l < max_match && data[p + l] == data[i + l] {
                        l += 1;
                    }
                    if l > best.0 {
                        best = (l, off);
                    }
                }
            }
        }
        let step = if best.0 >= 3 {
            toks.push(Tok::Match {
                len: best.0,
                off: best.1,
            });
            best.0
        } else {
            toks.push(Tok::Lit(data[i]));
            1
        };
        for k in 0..step {
            if i + k + 3 <= data.len() {
                table
                    .entry([data[i + k], data[i + k + 1], data[i + k + 2]])
                    .or_default()
                    .push(i + k);
            }
        }
        i += step;
    }
    toks
}

fn sym_of(t: &Tok) -> (usize, Option<(u32, usize)>) {
    // (symbol, Some((offset_bits, len_minus_3)) for matches)
    match *t {
        Tok::Lit(b) => (usize::from(b), None),
        Tok::Match { len, off } => {
            let ob = 31 - (off as u32).leading_zeros();
            let l3 = len - 3;
            (256 + ((ob as usize) << 4 | l3.min(15)), Some((ob, l3)))
        }
    }
}

fn code_lengths(freq: &[u64; 512]) -> [u8; 512] {
    let used: Vec<usize> = (0..512).filter(|&s| freq[s] > 0).collect();
    let mut lens = [0u8; 512];
    if used.len() == 1 {
        lens[used[0]] = 1;
        return lens;
    }
    // classic Huffman over (freq, id)
    let mut heap = BinaryHeap::new();
    let mut parent: Vec<usize> = Vec::new();
    for &s in &used {
        parent.push(usize::MAX);
        heap.push(Reverse((freq[s], parent.len() - 1)));
    }
    let leaf_count = used.len();
    while heap.len() > 1 {
        let Reverse((f1, a)) = heap.pop().unwrap();
        let Reverse((f2, b)) = heap.pop().unwrap();
        parent.push(usize::MAX);
        let id = parent.len() - 1;
        parent[a] = id;
        parent[b] = id;
        heap.push(Reverse((f1 + f2, id)));
    }
    let mut ok = true;
    for (k, &s) in used.iter().enumerate().take(leaf_count) {
        let mut d = 0u8;
        let mut n = k;
        while parent[n] != usize::MAX {
            n = parent[n];
            d += 1;
        }
        if d > 15 {
            ok = false;
        }
        lens[s] = d;
    }
    if !ok {
        lens = [9u8; 512];
    }
    lens
}

struct Writer {
    out: Vec<u8>,
    words: Vec<usize>,
    bits: Vec<bool>,
}

impl Writer {
    fn ensure_words(&mut self) {
        let need = std::cmp::max(2, 1 + self.bits.len().div_ceil(16));
        while self.words.len() < need {
            self.words.push(self.out.len());
            self.out.extend_from_slice(&[0, 0]);
        }
    }
    fn put_bits(&mut self, value: u32, n: u32) {
        for k in (0..n).rev() {
            self.bits.push((value >> k) & 1 == 1);
        }
        self.ensure_words();
    }
    fn finish(mut self) -> Vec<u8> {
        self.ensure_words();
        for (k, &pos) in self.words.iter().enumerate() {
            let mut w = 0u16;
            for b in 0..16 {
                let bit = self.bits.get(k * 16 + b).copied().unwrap_or(false);
                w = (w << 1) | u16::from(bit);
            }
            self.out[pos..pos + 2].copy_from_slice(&w.to_le_bytes());
        }
        self.out
    }
}

/// Compresses one chunk (at most 65536 bytes) into table + bit stream. `max_match` bounds match
/// lengths so tests can force or avoid the extended length encodings.
pub fn compress_chunk(data: &[u8], max_match: usize) -> Vec<u8> {
    assert!(!data.is_empty() && data.len() <= 65536);
    let toks = lz77(data, max_match);
    let mut freq = [0u64; 512];
    for t in &toks {
        freq[sym_of(t).0] += 1;
    }
    let lens = code_lengths(&freq);
    // canonical codes
    let mut order: Vec<(u8, usize)> = (0..512)
        .filter(|&s| lens[s] > 0)
        .map(|s| (lens[s], s))
        .collect();
    order.sort();
    let mut codes = [0u32; 512];
    let mut code = 0u32;
    let mut prev = 0u8;
    for &(l, s) in &order {
        code <<= l - prev;
        prev = l;
        codes[s] = code;
        code += 1;
    }
    let mut out = Vec::new();
    for i in 0..256 {
        out.push(lens[2 * i] | (lens[2 * i + 1] << 4));
    }
    let mut w = Writer {
        out,
        words: Vec::new(),
        bits: Vec::new(),
    };
    w.ensure_words();
    for t in &toks {
        let (sym, m) = sym_of(t);
        w.put_bits(codes[sym], u32::from(lens[sym]));
        if let Some((ob, l3)) = m {
            if l3 >= 15 {
                let e = l3 - 15;
                if e < 255 {
                    w.out.push(e as u8);
                } else {
                    w.out.push(255);
                    if l3 < 65536 {
                        w.out.extend_from_slice(&(l3 as u16).to_le_bytes());
                    } else {
                        w.out.extend_from_slice(&0u16.to_le_bytes());
                        w.out.extend_from_slice(&(l3 as u32).to_le_bytes());
                    }
                }
            }
            if let Tok::Match { off, .. } = t {
                w.put_bits((*off as u32) & ((1 << ob) - 1), ob);
            }
        }
    }
    w.finish()
}

/// Frames data into WinRM blocks: compressed when smaller, stored otherwise.
pub fn compress_stream(data: &[u8], max_match: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in data.chunks(65536) {
        let comp = compress_chunk(chunk, max_match);
        let (body, stored) = if comp.len() < chunk.len() {
            (comp, false)
        } else {
            (chunk.to_vec(), true)
        };
        let _ = stored;
        out.extend_from_slice(&((chunk.len() - 1) as u16).to_le_bytes());
        out.extend_from_slice(&((body.len() - 1) as u16).to_le_bytes());
        out.extend_from_slice(&body);
    }
    out
}
