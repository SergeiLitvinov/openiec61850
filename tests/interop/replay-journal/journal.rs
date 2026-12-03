//! Runs the firmware journal against byte-addressable, one-way NOR programming.
use openiec61850_r_session::{HmacSha256Key, Protection, Signature};

#[path = "../../../examples/stm32f746-multicast/src/native_replay.rs"]
mod journal;

fn mac(key: &[u8; 32], bytes: &[u8]) -> [u8; 32] {
    let mut tag = [0; 32];
    HmacSha256Key::new(1, Signature::HmacSha256_256, key)
        .unwrap()
        .sign(bytes, &mut tag)
        .unwrap();
    tag
}

mod metrics {
    pub fn now() -> u32 {
        0
    }
}

mod replay_nor {
    pub const FIRST: usize = 0xfe0000;
    pub const SIZE: usize = 65536;

    #[derive(Clone)]
    pub struct Nor {
        bytes: Vec<u8>,
        pub writes: usize,
        pub cut: Option<usize>,
        pub lost_ack: bool,
    }
    impl Nor {
        pub fn blank() -> Self {
            Self {
                bytes: vec![255; 2 * SIZE],
                writes: 0,
                cut: None,
                lost_ack: false,
            }
        }
        pub fn read<const N: usize>(&self, addr: usize) -> Option<[u8; N]> {
            self.bytes
                .get(addr - FIRST..addr - FIRST + N)?
                .try_into()
                .ok()
        }
        pub fn write(&mut self, addr: usize, data: &[u8]) -> Option<()> {
            let torn = self.cut == Some(self.writes);
            self.writes += 1;
            let count = if torn && !self.lost_ack {
                data.len() / 2
            } else {
                data.len()
            };
            for (dst, src) in self.bytes[addr - FIRST..][..count].iter_mut().zip(data) {
                assert_eq!(*dst & src, *src);
                *dst &= src;
            }
            (!torn).then_some(())
        }
        pub fn erase(&mut self, addr: usize) -> Option<()> {
            assert!(addr == FIRST || addr == FIRST + SIZE);
            self.bytes[addr - FIRST..addr - FIRST + SIZE].fill(255);
            Some(())
        }
        pub fn pause(&mut self, _: usize) -> Option<bool> {
            Some(false)
        }
        pub fn resume(&mut self) -> Option<()> {
            Some(())
        }
        pub fn settle_boot(&mut self) -> Option<()> {
            Some(())
        }
    }
}

#[test]
fn full_bank_preserves_all_64_floors_across_interrupted_compaction() {
    let key = [7; 32];
    let mut state = journal::Journal::load(replay_nor::Nor::blank(), &key).unwrap();
    let mut floors = [0; 64];
    // Exactly fill the active sector with interleaved stripes.
    for stripe in 0..(replay_nor::SIZE - 40) / 296 {
        let i = stripe % floors.len();
        floors[i] += 256;
        assert!(state.admit(&key, [i as u8; 16], floors[i]));
    }
    let writes = state.nor.writes;
    assert!(!state.admit(&key, [64; 16], 1));
    for (i, seq) in floors.iter().enumerate() {
        assert!(!state.admit(&key, [i as u8; 16], *seq));
    }
    assert_eq!(state.nor.writes, writes);
    let next = floors[0] + 256;
    let baseline = state.nor.clone();
    assert!(state.admit(&key, [0; 16], next));
    let end = state.nor.writes;
    assert_eq!(state.generation, 2);
    // Cut each write, including the new bank header and the incoming stripe.
    for (cut, lost_ack) in (writes..=end).flat_map(|at| [(at, false), (at, true)]) {
        let mut nor = baseline.clone();
        nor.cut = Some(cut);
        nor.lost_ack = lost_ack;
        let mut attempt = journal::Journal::load(nor, &key).unwrap();
        let admitted = attempt.admit(&key, [0; 16], next);
        assert_eq!(admitted, cut == end);
        attempt.nor.cut = None;
        let mut recovered = journal::Journal::load(attempt.nor, &key).unwrap();
        for (i, &seq) in floors.iter().enumerate() {
            assert!(!recovered.admit(&key, [i as u8; 16], seq));
        }
        // The final stripe commit can persist before its acknowledgement is lost.
        let persisted = admitted || (lost_ack && cut + 1 == end);
        assert_eq!(recovered.admit(&key, [0; 16], next), !persisted);
        for (i, &seq) in floors.iter().enumerate() {
            let floor = if i == 0 { next } else { seq };
            assert!(recovered.admit(&key, [i as u8; 16], floor + 1));
        }
    }
}
