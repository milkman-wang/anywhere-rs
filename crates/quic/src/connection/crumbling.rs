use std::ops::Range;

use super::space::PacketNumberSpace;
use crate::{
    packet::{
        crumbling::{self, CrumbledFrame},
        crypto_data_capacity, crypto_frame_overhead,
    },
    random::Pcg32,
};

pub(super) struct Crumbled {
    pub(super) popped: Range<u64>,
    pub(super) deferred: Option<Range<u64>>,
}

pub(super) fn crumble_initial_crypto(
    space: &PacketNumberSpace,
    left: usize,
    frames: &mut Vec<CrumbledFrame>,
    random: &mut Pcg32,
) -> Option<Crumbled> {
    if left == 0 {
        return None;
    }
    let (run, run_is_followed) = space.crypto_send.first_pending_run()?;
    let crypto_offset = run.start;
    let mut max_additions = crumbling::MAX_ADDED_FRAMES;
    let frame_overhead = crypto_frame_overhead(crypto_offset + left as u64 - 1, left);
    let mut budget = frame_overhead * max_additions;
    if left <= budget {
        return None;
    }
    let max_length = crypto_data_capacity(crypto_offset, left - budget, left - budget)?;
    let end = run.end.min(crypto_offset + max_length as u64);
    let is_followed = end < run.end || run_is_followed;

    frames.clear();
    let mut start = crypto_offset;
    for boundary in space.crypto_chunk_starts() {
        if *boundary > start && *boundary < end {
            frames.push(CrumbledFrame::Crypto {
                offset: start,
                length: (boundary - start) as usize,
            });
            start = *boundary;
        }
    }
    frames.push(CrumbledFrame::Crypto {
        offset: start,
        length: (end - start) as usize,
    });

    let mut deferred = None;
    if frames.len() < crumbling::MAX_FRAME_COUNT
        && let CrumbledFrame::Crypto { offset, length } = frames[0]
        && let Some(name) = crumbling::find_server_name(&space.crypto_send.bytes(offset, length))
        && name.len() > 1
    {
        if is_followed {
            let part = offset + name.start as u64..offset + name.end as u64;
            let removed = crumbling::remove_partially(part, frames, random);
            budget += (removed.end - removed.start) as usize;
            deferred = Some(removed);
        } else {
            crumbling::split_at(frames, name.start + name.len() / 2);
        }
    }
    if frames.len() < max_additions + 1 {
        max_additions -= frames.len() - 1;
        crumbling::split_randomly(frames, max_additions, random);
    }
    for frame in &frames[1..] {
        if let CrumbledFrame::Crypto { offset, length } = frame {
            budget = budget.saturating_sub(crypto_frame_overhead(*offset, *length));
        }
    }
    crumbling::append_ping_and_padding(frames, budget, random);
    crumbling::permute(frames, random);
    Some(Crumbled {
        popped: crypto_offset..end,
        deferred,
    })
}
