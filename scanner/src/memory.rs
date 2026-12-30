// Copyright 2026 by Nedim Sabic Sabic
// https://www.fibratus.io
// All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//  http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Walks the memory of a process in blocks.

/// Bytes that are read at once.
pub const BLOCK_SIZE: usize = 4 << 20;

/// Bytes of the previous block that are scanned again, so strings at the edge
/// of two blocks are found.
const OVERLAP: usize = 4 << 10;

/// Range of readable memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    pub base: usize,
    pub size: usize,
}

/// Memory of a process.
pub trait Memory {
    /// Returns the first readable region that ends after the address.
    fn region(&self, address: usize) -> Option<Region>;

    /// Reads into the buffer and returns the number of bytes, which is less than
    /// requested if the memory isn't readable anymore.
    fn read(&self, address: usize, buf: &mut [u8]) -> usize;
}

/// Passes all memory to the function, along with its address and the number of
/// bytes that are new in this block. Blocks without a gap in between overlap.
/// The overlap is copied, since the engine needs the same content in both blocks
/// and the process can change it in the meantime.
pub fn for_each_block<E>(
    memory: &impl Memory,
    mut f: impl FnMut(usize, &[u8], usize) -> Result<(), E>,
) -> Result<(), E> {
    let mut buf = vec![0u8; OVERLAP + BLOCK_SIZE];
    // bytes at the start of the buffer that belong in front of `next`
    let mut kept = 0;
    let mut next = 0;

    let mut address = 0;
    while let Some(region) = memory.region(address) {
        let end = region.base.saturating_add(region.size);
        // the end has to move on, or a wrong answer would never let us finish
        if end <= address {
            break;
        }
        address = address.max(region.base);
        while address < end {
            let size = BLOCK_SIZE.min(end - address);
            if address != next {
                kept = 0;
            }
            let read = memory.read(address, &mut buf[kept..kept + size]).min(size);
            if read > 0 {
                let len = kept + read;
                f(address - kept, &buf[..len], read)?;
                kept = len.min(OVERLAP);
                buf.copy_within(len - kept..len, 0);
                next = address + read;
            }
            address += size;
        }
    }
    Ok(())
}

#[cfg(test)]
pub mod fixture {
    use super::{Memory, Region};

    pub struct FakeMemory {
        regions: Vec<(usize, Vec<u8>)>,
        /// Addresses from here on can't be read, although a region has them.
        pub unreadable: Option<std::ops::Range<usize>>,
    }

    impl FakeMemory {
        pub fn new(regions: &[(usize, &[u8])]) -> Self {
            FakeMemory {
                regions: regions.iter().map(|(a, d)| (*a, d.to_vec())).collect(),
                unreadable: None,
            }
        }
    }

    impl Memory for FakeMemory {
        fn region(&self, address: usize) -> Option<Region> {
            self.regions
                .iter()
                .find(|(base, data)| base + data.len() > address)
                .map(|(base, data)| Region {
                    base: *base,
                    size: data.len(),
                })
        }

        fn read(&self, address: usize, buf: &mut [u8]) -> usize {
            let Some((base, data)) = self
                .regions
                .iter()
                .find(|(base, data)| (*base..base + data.len()).contains(&address))
            else {
                return 0;
            };
            let mut data = &data[address - base..];
            if let Some(range) = &self.unreadable {
                if range.contains(&address) {
                    return 0;
                }
                if range.start > address {
                    data = &data[..data.len().min(range.start - address)];
                }
            }
            let n = data.len().min(buf.len());
            buf[..n].copy_from_slice(&data[..n]);
            n
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fixture::FakeMemory;
    use super::*;

    /// Returns the address, length and new bytes of each block, and checks that
    /// the content is the one at that address.
    fn blocks(memory: &FakeMemory) -> Vec<(usize, usize, usize)> {
        let mut blocks = Vec::new();
        for_each_block::<()>(memory, |address, block, fresh| {
            blocks.push((address, block.len(), fresh));
            for (i, b) in block.iter().enumerate() {
                assert_eq!(*b, content(address + i), "{:#x}", address + i);
            }
            Ok(())
        })
        .unwrap();
        blocks
    }

    fn content(address: usize) -> u8 {
        (address % 251) as u8
    }

    fn data(base: usize, size: usize) -> Vec<u8> {
        (base..base + size).map(content).collect()
    }

    #[test]
    fn overlaps_blocks_without_a_gap() {
        // address and size of the regions, and what `blocks` returns for them
        type Case = (
            &'static str,
            Vec<(usize, usize)>,
            Vec<(usize, usize, usize)>,
        );
        let size = BLOCK_SIZE + 100;
        let cases: [Case; 5] = [
            ("nothing", vec![], vec![]),
            ("small", vec![(0x1000, 16)], vec![(0x1000, 16, 16)]),
            (
                "two blocks",
                vec![(0x1000, size)],
                vec![
                    (0x1000, BLOCK_SIZE, BLOCK_SIZE),
                    (0x1000 + BLOCK_SIZE - OVERLAP, OVERLAP + 100, 100),
                ],
            ),
            (
                "neighbours",
                vec![(0x1000, 16), (0x1010, 16)],
                vec![(0x1000, 16, 16), (0x1000, 32, 16)],
            ),
            (
                "gap",
                vec![(0x1000, 16), (0x2000, 16)],
                vec![(0x1000, 16, 16), (0x2000, 16, 16)],
            ),
        ];
        for (name, regions, want) in cases {
            let regions: Vec<_> = regions.iter().map(|(b, s)| (*b, data(*b, *s))).collect();
            let regions: Vec<_> = regions.iter().map(|(b, d)| (*b, d.as_slice())).collect();
            assert_eq!(blocks(&FakeMemory::new(&regions)), want, "{name}");
        }
    }

    #[test]
    fn goes_on_after_memory_that_disappeared() {
        let base = 0x1000;
        let data = data(base, 3 * BLOCK_SIZE);
        let mut memory = FakeMemory::new(&[(base, &data)]);
        memory.unreadable = Some(base + 100..base + 2 * BLOCK_SIZE);
        let third = base + 2 * BLOCK_SIZE;
        assert_eq!(
            blocks(&memory),
            [(base, 100, 100), (third, BLOCK_SIZE, BLOCK_SIZE)]
        );
    }

    #[test]
    fn ends_if_the_regions_dont_move_on() {
        struct Stuck;
        impl Memory for Stuck {
            fn region(&self, _: usize) -> Option<Region> {
                Some(Region {
                    base: 0x1000,
                    size: 1,
                })
            }
            fn read(&self, _: usize, _: &mut [u8]) -> usize {
                1
            }
        }
        let mut calls = 0;
        for_each_block::<()>(&Stuck, |_, _, _| {
            calls += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, 1);
    }
}
