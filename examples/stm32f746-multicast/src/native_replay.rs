//! Two alternating erase sectors. Commit the new bank only after copying every key floor.
use super::mac;
use heapless::Vec;

use crate::replay_nor::{FIRST as BANK0, Nor, SIZE as SECTOR};
const HEADER: usize = 40;
const STRIDE: usize = 40 + 256;
#[derive(Clone, Copy)]
struct Entry {
    id: [u8; 16],
    base: u32,
    highest: u32,
    addr: usize,
}

pub(super) struct Journal {
    bank: usize,
    pub generation: u32,
    pub nor: Nor,

    pub max_switch_cycles: u32,
    next: usize,
    keys: Vec<Entry, 64>,
    failed: bool,
}

fn header(key: &[u8; 32], generation: u32) -> [u8; HEADER] {
    let mut h = [0; HEADER];
    h[..4].copy_from_slice(&generation.to_be_bytes());
    h[4..8].copy_from_slice(b"RJB2");
    let tag = mac(key, &h[..8]);
    h[8..].copy_from_slice(&tag);
    h
}

impl Journal {
    pub(super) fn load(mut nor: Nor, key: &[u8; 32]) -> Option<Self> {
        nor.settle_boot()?;
        let mut chosen = None;
        for bank in [BANK0, BANK0 + SECTOR] {
            let h = nor.read::<HEADER>(bank)?;
            let generation = u32::from_be_bytes(h[..4].try_into().ok()?);
            if generation != 0
                && h == header(key, generation)
                && chosen.is_none_or(|(_, g)| generation > g)
            {
                chosen = Some((bank, generation));
            }
        }
        let (bank, generation) = match chosen {
            Some(state) => state,
            None => {
                if nor.read::<HEADER>(BANK0)? != [255; HEADER]
                    || nor.read::<HEADER>(BANK0 + SECTOR)? != [255; HEADER]
                {
                    return None;
                }
                nor.write(BANK0, &header(key, 1))?;
                (BANK0, 1)
            }
        };
        let mut journal = Self {
            bank,
            generation,
            nor,
            max_switch_cycles: 0,
            next: bank + HEADER,
            keys: Vec::new(),
            failed: false,
        };
        while journal.next + STRIDE <= bank + SECTOR {
            let addr = journal.next;
            let h = journal.nor.read::<40>(addr)?;
            if h == [255; 40] {
                break;
            }
            journal.next += STRIDE;
            // An incomplete new stripe has never admitted data.
            if h[39] != 0 {
                continue;
            }
            if mac(key, &h[..20])[..19] != h[20..39] {
                return None;
            }
            let base = u32::from_be_bytes(h[16..20].try_into().ok()?);
            let Some(last) = journal
                .nor
                .read::<256>(addr + 40)?
                .iter()
                .rposition(|v| *v != 255)
            else {
                continue;
            };
            let entry = Entry {
                id: h[..16].try_into().ok()?,
                base,
                highest: base.checked_add(last as u32)?,
                addr,
            };
            journal.remember(entry)?;
        }
        // At boot the inactive sector may contain the old bank or a torn copy.
        let spare = if bank == BANK0 { BANK0 + SECTOR } else { BANK0 };
        let mut blank = true;
        for addr in (spare..spare + SECTOR).step_by(128) {
            if journal.nor.read::<128>(addr)? != [255; 128] {
                blank = false;
                break;
            }
        }
        if !blank {
            journal.nor.erase(spare)?;
        }

        Some(journal)
    }
    fn remember(&mut self, e: Entry) -> Option<()> {
        if let Some(prev) = self.keys.iter_mut().find(|k| k.id == e.id) {
            if prev.highest >= e.highest {
                return None;
            }
            *prev = e;
        } else {
            self.keys.push(e).ok()?;
        }
        Some(())
    }
    fn stripe(nor: &mut Nor, key: &[u8; 32], addr: usize, id: [u8; 16], seq: u32) -> Option<Entry> {
        let mut h = [0; 39];
        h[..16].copy_from_slice(&id);
        h[16..20].copy_from_slice(&seq.to_be_bytes());
        let tag = mac(key, &h[..20]);
        h[20..].copy_from_slice(&tag[..19]);
        nor.write(addr, &h)?;
        nor.write(addr + 39, &[0, 0])?;
        Some(Entry {
            id,
            base: seq,
            highest: seq,
            addr,
        })
    }
    fn compact(&mut self, key: &[u8; 32]) -> Option<()> {
        let bank = if self.bank == BANK0 {
            BANK0 + SECTOR
        } else {
            BANK0
        };
        let generation = self.generation.checked_add(1)?;
        let start = crate::metrics::now();
        if self.nor.pause(self.bank)? {
            return None;
        }
        let mut next = bank + HEADER;
        for e in &mut self.keys {
            *e = Self::stripe(&mut self.nor, key, next, e.id, e.highest)?;
            next += STRIDE;
        }
        self.nor.write(bank, &header(key, generation))?;
        let retired = self.bank;
        self.bank = bank;
        self.next = next;
        self.generation = generation;
        self.nor.erase(retired)?;
        self.max_switch_cycles = self
            .max_switch_cycles
            .max(crate::metrics::now().wrapping_sub(start));
        Some(())
    }
    pub(super) fn admit(&mut self, key: &[u8; 32], id: [u8; 16], seq: u32) -> bool {
        if self.failed {
            return false;
        }
        let new_stripe = match self.keys.iter().find(|e| e.id == id) {
            Some(e) if seq <= e.highest => return false,
            Some(e) => seq - e.base >= 256,
            None if self.keys.is_full() => return false,
            None => true,
        };
        if new_stripe && self.next + STRIDE > self.bank + SECTOR && self.compact(key).is_none() {
            self.failed = true;
            return false;
        }
        let Some(paused) = self.nor.pause(self.bank) else {
            self.failed = true;
            return false;
        };
        let accepted = self.record(key, id, seq);
        if paused && self.nor.resume().is_none() {
            self.failed = true;
            return false;
        }
        accepted
    }
    fn record(&mut self, key: &[u8; 32], id: [u8; 16], seq: u32) -> bool {
        if let Some(e) = self.keys.iter_mut().find(|e| e.id == id) {
            let delta = seq - e.base;
            if delta < 256 {
                if self.nor.write(e.addr + 40 + delta as usize, &[0]).is_none() {
                    self.failed = true;
                    return false;
                }
                e.highest = seq;
                return true;
            }
        }
        if let Some(e) = Self::stripe(&mut self.nor, key, self.next, id, seq) {
            self.next += STRIDE;
            if self.remember(e).is_some() {
                return true;
            }
        }
        self.failed = true;
        false
    }
}
