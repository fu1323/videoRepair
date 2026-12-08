#!/usr/bin/env python3
"""
FLV Binary Structure Recovery Tool (Streaming O(1)-Memory Edition)
==================================================================
Recovers HTTP-FLV / FLV files (including domestic CodecID=12 HEVC & CodecID=7 AVC)
corrupted by a fixed-size read buffer bug where the full buffer was written on
every read iteration instead of slicing to `bytesRead`:

    byte[] buffer = new byte[4096];
    while ((len = inputStream.read(buffer)) != -1) {
        outputStream.write(buffer);          // BUG: wrote 4096 instead of (buffer, 0, len)
    }

Key capabilities:
- O(1) constant memory (~25 MB RAM even on 10+ GB multi-hour live recordings) via
  16 MB sliding-window block streaming and single-pass direct disk output.
- Handles mid-stream live CDN reconnects & RTMP timestamp resets, linearizing
  multi-segment timestamps into a smooth continuous timeline starting at 0 ms.
- Disambiguates 1..16 byte suffix collisions (including full-block last-byte matches,
  consecutive identical-size AAC `PreviousTagSize` matches, mid-tag TCP/TLS packet
  splits, and overlapping Video Tag headers) using FLV Tag framing, 32-bit
  `PreviousTagSize`, HEVC/AVC NALU length checks, and empirical read-size MAP priors.
"""

import argparse
import collections
import io
import math
import os
import struct
import sys
import time
from typing import Callable, Counter, Dict, List, Optional, Tuple


def detect_block_size(input_path: str) -> int:
    """Auto-detect fixed buffer block size using only the first 2 MB + file size."""
    file_size = os.path.getsize(input_path)
    with open(input_path, "rb") as f:
        sample = f.read(2 * 1024 * 1024)

    if len(sample) < 13 or sample[:3] != b"FLV":
        raise ValueError("Input does not start with a valid FLV header ('FLV').")

    # Walk valid initial tags until first corruption boundary (if within sample)
    pos = 13
    while pos + 15 <= len(sample):
        tt = sample[pos]
        ds = (sample[pos + 1] << 16) | (sample[pos + 2] << 8) | sample[pos + 3]
        sid = (sample[pos + 8] << 16) | (sample[pos + 9] << 8) | sample[pos + 10]
        end_pos = pos + 11 + ds
        if tt not in (8, 9, 18) or sid != 0 or end_pos + 4 > len(sample):
            break
        pts = struct.unpack(">I", sample[end_pos : end_pos + 4])[0]
        if pts != 11 + ds:
            break
        pos = end_pos + 4

    # Case 1: Block 0 itself was a short read, leaving 0x00 padding up to `scan == cand`
    scan = pos
    while scan < len(sample) and sample[scan] == 0:
        scan += 1
    if scan - pos >= 16:
        for cand in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536):
            if scan == cand and file_size % cand == 0:
                return cand

    # Case 2: Block 0 was a full read; detect smallest candidate `cand` where consecutive
    # blocks share identical 32-byte stale suffixes (`B[m][cand-32:cand] == B[m-1][cand-32:cand]`).
    # Any sub-multiple (< true block_size) has 0 matches; true block_size is the smallest with matches.
    for cand in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536):
        if file_size % cand != 0:
            continue
        n_blks = len(sample) // cand
        matches = 0
        for m in range(1, n_blks):
            s_prev = sample[m * cand - 32 : m * cand]
            s_cur = sample[(m + 1) * cand - 32 : (m + 1) * cand]
            if s_cur == s_prev:
                matches += 1
        if matches >= 3:
            return cand

    if file_size % 4096 == 0:
        return 4096
    raise ValueError("Could not auto-detect block size; please specify --block-size explicitly.")


def validate_tag_header(hdr: bytes) -> bool:
    """Validate an 11..13-byte FLV tag header + codec prefix (allowing timestamp resets)."""
    if len(hdr) < 11:
        return False
    tt = hdr[0]
    if tt not in (8, 9, 18):
        return False
    sid = (hdr[8] << 16) | (hdr[9] << 8) | hdr[10]
    if sid != 0:
        return False
    ds = (hdr[1] << 16) | (hdr[2] << 8) | hdr[3]
    if ds == 0 or ds > 16_000_000:
        return False
    if len(hdr) >= 12:
        b0 = hdr[11]
        if tt == 8:
            if (b0 >> 4) not in (10, 2, 7, 8, 11, 14):  # 10 = AAC
                return False
        elif tt == 9:
            if not (b0 & 0x80):
                frame_type = (b0 >> 4) & 0x07
                codec_id = b0 & 0x0F
                if frame_type not in (1, 2, 3, 4, 5) or codec_id not in (7, 12):
                    return False
    if len(hdr) >= 13:
        b0, b1 = hdr[11], hdr[12]
        if tt == 8 and (b0 >> 4) == 10 and b1 not in (0x00, 0x01):
            return False
        if tt == 9 and not (b0 & 0x80) and (b0 & 0x0F) in (7, 12) and b1 not in (0x00, 0x01, 0x02):
            return False
    return True


def check_video_nalus(payload: bytes) -> bool:
    """Verify 4-byte length-prefixed NALU framing inside AVC (7) / HEVC (12) video tags."""
    if len(payload) < 5:
        return False
    b0 = payload[0]
    if b0 & 0x80:  # Enhanced RTMP ExVideoTagHeader
        return True
    codec_id = b0 & 0x0F
    pkt_type = payload[1]
    if pkt_type != 1:
        return pkt_type in (0, 2)
    pos = 5
    end = len(payload)
    while pos < end:
        if pos + 4 > end:
            return False
        nal_len = struct.unpack(">I", payload[pos : pos + 4])[0]
        if nal_len == 0 or pos + 4 + nal_len > end:
            return False
        if codec_id in (7, 12) and (payload[pos + 4] & 0x80):
            return False
        pos += 4 + nal_len
    return pos == end


class SlidingBlockStream:
    """O(1)-memory sliding window over fixed-size blocks with incremental XOR suffix bounds."""

    CHUNK_BLOCKS = 4096  # 16 MB per disk read when bsize=4096

    def __init__(self, path: str, bsize: int) -> None:
        self.f = open(path, "rb")
        self.bsize = bsize
        self.size = os.path.getsize(path)
        self.num_blocks = self.size // bsize
        self.base_k = 0
        self.blocks: List[bytes] = []
        self.min_lens: List[int] = []
        self.prev_int = 0
        self._eof = False
        self.freq: Counter[int] = collections.Counter()

    def close(self) -> None:
        self.f.close()

    def ensure(self, up_to_k: int) -> None:
        bsize = self.bsize
        while not self._eof and (self.base_k + len(self.blocks) <= up_to_k):
            raw = self.f.read(bsize * self.CHUNK_BLOCKS)
            if not raw:
                self._eof = True
                break
            n = len(raw) // bsize
            for i in range(n):
                blk = raw[i * bsize : (i + 1) * bsize]
                cur_int = int.from_bytes(blk, "big")
                diff = cur_int ^ self.prev_int
                if diff == 0:
                    ml = 0
                else:
                    ml = bsize - ((((diff & -diff).bit_length() - 1)) // 8)
                self.prev_int = cur_int
                self.blocks.append(blk)
                self.min_lens.append(ml)
                self.freq[ml] += 1

    def drop_before(self, k: int) -> None:
        drop = k - self.base_k
        if drop > 2048:
            del self.blocks[:drop]
            del self.min_lens[:drop]
            self.base_k = k

    def blk(self, k: int) -> bytes:
        self.ensure(k)
        return self.blocks[k - self.base_k]

    def ml(self, k: int) -> int:
        self.ensure(k)
        return self.min_lens[k - self.base_k]


class TimestampLinearizer:
    """Single-pass FLV timestamp normalizer across non-zero starts and mid-stream resets."""

    def __init__(self) -> None:
        self.seg_start_raw: Optional[int] = None
        self.last_raw_ts: Optional[int] = None
        self.accum_ms: int = 0
        self.max_out_ts: int = 0
        self.resets: int = 0

    def map_tag(self, tt: int, raw_ts: int, second_payload_byte: Optional[int]) -> int:
        # Script tags (onMetaData) and zero-ts mid-stream AAC/HEVC Sequence Headers (pkt_type == 0)
        # sit cleanly at current `max_out_ts` without disturbing the media segment anchor.
        if tt == 18:
            return self.max_out_ts
        is_seq_header = second_payload_byte == 0
        if is_seq_header and raw_ts == 0:
            return self.max_out_ts

        if self.seg_start_raw is None:
            self.seg_start_raw = raw_ts
            self.last_raw_ts = raw_ts
            self.accum_ms = 0
            return 0

        assert self.last_raw_ts is not None
        delta = raw_ts - self.last_raw_ts
        if delta < -5000 or delta > 60000:
            # Mid-stream RTMP timestamp reset / reconnect
            self.resets += 1
            self.accum_ms = self.max_out_ts + 33
            self.seg_start_raw = raw_ts
            self.last_raw_ts = raw_ts
            out_ts = self.accum_ms
        else:
            out_ts = max(0, self.accum_ms + (raw_ts - self.seg_start_raw))
            if raw_ts > self.last_raw_ts:
                self.last_raw_ts = raw_ts

        if out_ts > self.max_out_ts:
            self.max_out_ts = out_ts
        return out_ts


def solve_multi_block_tag(
    win: SlidingBlockStream,
    k: int,
    off: int,
    tt: int,
    ds: int,
    budget_max: int,
    can_start_fn: Callable[[int, int], bool],
) -> Optional[Tuple[bytes, int, int, int]]:
    """
    Polynomial/MAP solver for an FLV tag starting at (k, off) spanning >= 2 blocks.
    Returns (assembled_tag_bytes, next_k, next_off, collision_delta) or None.
    """
    bsize = win.bsize
    needed = 11 + ds + 4
    exp_pts_bytes = struct.pack(">I", 11 + ds)
    num_blocks = win.num_blocks

    win.ensure(min(num_blocks - 1, k + 128))

    prev_sum_min = 0
    base_L: List[int] = []
    j = k

    while j < num_blocks:
        cur_off = off if j == k else 0
        ml_j = win.ml(j)
        blk_j = win.blk(j)

        if prev_sum_min >= needed:
            break

        for delta_prev in range(budget_max + 1):
            rem = needed - (prev_sum_min + delta_prev)
            if rem <= 0:
                continue
            eoff = cur_off + rem
            if not (1 <= eoff <= bsize):
                continue

            span_len = j - k
            if delta_prev > 0 and span_len == 0:
                continue

            # Fast suffix check on PreviousTagSize bytes lying inside blk_j
            tail_chk = min(4, rem)
            if blk_j[eoff - tail_chk : eoff] != exp_pts_bytes[4 - tail_chk :]:
                continue

            # Check next tag header continuation
            if eoff < ml_j:
                if not can_start_fn(j, eoff):
                    continue
                next_pos = (j, eoff)
            elif eoff == bsize:
                if not can_start_fn(j + 1, 0):
                    continue
                next_pos = (j + 1, 0)
            else:
                if not can_start_fn(j + 1, 0):
                    continue
                next_pos = (j + 1, 0)

            # Generate candidate block-length assignments for blocks k .. j-1
            if delta_prev == 0:
                cand_assigns = [base_L]
            elif delta_prev == 1:
                order = [idx for idx in range(span_len) if base_L[idx] + 1 <= bsize]
                order.sort(key=lambda idx: win.freq[base_L[idx] + 1], reverse=True)
                cand_assigns = []
                for idx in order:
                    arr = list(base_L)
                    arr[idx] += 1
                    cand_assigns.append(arr)
            else:
                # Top-K MAP beam search across blocks 0 .. span_len-1
                beam: List[Tuple[int, float, Tuple[int, ...]]] = [(0, 0.0, ())]
                for idx in range(span_len):
                    bL = base_L[idx]
                    max_add = min(delta_prev, bsize - bL)
                    is_header_split = idx == 0 and (bL - off < 18)
                    new_beam: List[Tuple[int, float, Tuple[int, ...]]] = []
                    for used, score, path in beam:
                        lim = min(max_add, delta_prev - used)
                        for add in range(lim + 1):
                            if (
                                add > 3
                                and not is_header_split
                                and (bL + add != bsize)
                                and win.freq[bL + add] == 0
                            ):
                                continue
                            sc2 = score + math.log(win.freq[bL + add] + 1.0)
                            new_beam.append((used + add, sc2, path + (add,)))
                    by_used: Dict[int, List[Tuple[int, float, Tuple[int, ...]]]] = (
                        collections.defaultdict(list)
                    )
                    for item in new_beam:
                        by_used[item[0]].append(item)
                    beam = []
                    for u_val, lst in by_used.items():
                        lst.sort(key=lambda x: x[1], reverse=True)
                        beam.extend(lst[:8])

                matched = [item for item in beam if item[0] == delta_prev]
                matched.sort(key=lambda x: x[1], reverse=True)
                cand_assigns = [
                    [base_L[idx] + item[2][idx] for idx in range(span_len)] for item in matched
                ]

            for arr in cand_assigns:
                parts = []
                for idx in range(span_len):
                    so = off if idx == 0 else 0
                    parts.append(win.blk(k + idx)[so : arr[idx]])
                parts.append(blk_j[cur_off:eoff])
                tb = b"".join(parts)
                if tb[-4:] == exp_pts_bytes and (tt != 9 or check_video_nalus(tb[11:-4])):
                    final_delta = delta_prev + (0 if eoff < ml_j else (eoff - ml_j))
                    return (tb, next_pos[0], next_pos[1], final_delta)

        bL_j = max(ml_j, cur_off + 1)
        if bL_j > bsize:
            break
        base_L.append(bL_j)
        prev_sum_min += bL_j - cur_off
        j += 1

    return None


def recover_flv(
    input_path: str,
    output_path: str,
    block_size: Optional[int] = None,
    rebase_ts: bool = True,
    show_progress: bool = True,
) -> None:
    t0 = time.time()
    bsize = block_size or detect_block_size(input_path)
    win = SlidingBlockStream(input_path, bsize)
    num_blocks = win.num_blocks

    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)

    def candidate_L(j: int, off_j: int = 0, delta_max: int = 16) -> List[int]:
        ml_j = win.ml(j)
        m = max(ml_j, off_j + 1)
        if m > bsize:
            return []
        if ml_j == bsize:
            return [bsize]
        cands: List[int] = []
        if bsize - ml_j <= delta_max and bsize >= m:
            cands.append(bsize)
        for d in range(delta_max + 1):
            v = ml_j + d
            if m <= v <= bsize and v not in cands:
                cands.append(v)
        return cands

    def can_start_tag(k_idx: int, off_idx: int) -> bool:
        if k_idx >= num_blocks:
            return True
        if k_idx == num_blocks - 1 and bsize - off_idx < 15:
            return True
        for Lc in candidate_L(k_idx, off_idx, delta_max=16):
            chunk = win.blk(k_idx)[off_idx:Lc]
            if len(chunk) >= 13:
                if validate_tag_header(chunk[:13]):
                    return True
            else:
                if k_idx + 1 >= num_blocks:
                    return True
                if validate_tag_header(chunk + win.blk(k_idx + 1)[: 13 - len(chunk)]):
                    return True
        return False

    linearizer = TimestampLinearizer()
    amf_duration_key = b"\x00\x08duration\x00"
    duration_patch_offsets: List[int] = []

    stats = {"video": 0, "audio": 0, "script": 0, "collisions": 0}
    out_bytes_written = 0
    k = 0
    off = 13
    last_report = t0

    try:
        with open(output_path, "wb") as raw_out:
            out_f = io.BufferedWriter(raw_out, buffer_size=8 * 1024 * 1024)

            # Write 13-byte FLV file header + PreviousTagSize0
            flv_hdr = win.blk(0)[:13]
            out_f.write(flv_hdr)
            out_bytes_written += len(flv_hdr)

            while k < num_blocks:
                win.drop_before(k)
                now = time.time()
                if show_progress and (now - last_report >= 1.0):
                    pct = (k / num_blocks) * 100.0 if num_blocks else 100.0
                    mb_done = (k * bsize) / (1024 * 1024)
                    speed = mb_done / max(0.001, now - t0)
                    total_t = stats["video"] + stats["audio"] + stats["script"]
                    sys.stderr.write(
                        f"\r  Recovering: {pct:5.1f}% ({k:,}/{num_blocks:,} blocks, "
                        f"{total_t:,} tags, {speed:.1f} MB/s)..."
                    )
                    sys.stderr.flush()
                    last_report = now

                ml_k = win.ml(k)
                hdr_L_opts = (
                    candidate_L(k, off, delta_max=16)
                    if (bsize - off < 16 or ml_k - off < 16)
                    else [None]
                )

                solved: Optional[Tuple[bytes, int, int, int]] = None

                for Lk0 in hdr_L_opts:
                    if Lk0 is None:
                        hdr = win.blk(k)[off : off + 13]
                    else:
                        ch = win.blk(k)[off:Lk0]
                        if len(ch) >= 13:
                            hdr = ch[:13]
                        else:
                            if k + 1 >= num_blocks:
                                continue
                            hdr = ch + win.blk(k + 1)[: 13 - len(ch)]

                    if not validate_tag_header(hdr):
                        continue

                    tt = hdr[0]
                    ds = (hdr[1] << 16) | (hdr[2] << 8) | hdr[3]
                    needed = 11 + ds + 4
                    exp_pts = 11 + ds

                    # 1. Single-block fast path
                    if Lk0 is None and off + needed <= bsize:
                        eoff = off + needed
                        blk_k = win.blk(k)
                        if struct.unpack(">I", blk_k[eoff - 4 : eoff])[0] == exp_pts:
                            if tt != 9 or check_video_nalus(blk_k[off + 11 : eoff - 4]):
                                if eoff < ml_k and can_start_tag(k, eoff):
                                    solved = (blk_k[off:eoff], k, eoff, 0)
                                    break
                                elif eoff == bsize and can_start_tag(k + 1, 0):
                                    solved = (blk_k[off:eoff], k + 1, 0, bsize - ml_k)
                                    break
                                elif eoff >= ml_k and can_start_tag(k + 1, 0):
                                    solved = (blk_k[off:eoff], k + 1, 0, eoff - ml_k)
                                    break

                    # 2. Multi-block / mid-tag short-read solver
                    res = solve_multi_block_tag(win, k, off, tt, ds, 16, can_start_tag)
                    if res is not None:
                        solved = res
                        break

                if solved is None:
                    rem_blocks = num_blocks - k
                    if show_progress:
                        sys.stderr.write("\r" + " " * 88 + "\r")
                    if rem_blocks <= 64:
                        print(
                            f"[info] Reached incomplete trailing tag near EOF at block {k:,}/{num_blocks:,} "
                            f"(offset {off}); truncated cleanly at last complete FLV tag."
                        )
                        break
                    raise RuntimeError(
                        f"Failed to resolve tag at block {k}/{num_blocks}, offset {off} "
                        f"(ml={ml_k}, next bytes: {win.blk(k)[off:off+16].hex()})"
                    )

                tag_bytes, next_k, next_off, col_delta = solved
                tt = tag_bytes[0]
                ds = (tag_bytes[1] << 16) | (tag_bytes[2] << 8) | tag_bytes[3]

                if rebase_ts:
                    raw_ts = (
                        (tag_bytes[4] << 16)
                        | (tag_bytes[5] << 8)
                        | tag_bytes[6]
                        | (tag_bytes[7] << 24)
                    )
                    second_b = tag_bytes[12] if len(tag_bytes) > 12 else None
                    new_ts = linearizer.map_tag(tt, raw_ts, second_b)
                    if new_ts != raw_ts:
                        tb_mut = bytearray(tag_bytes)
                        tb_mut[4] = (new_ts >> 16) & 0xFF
                        tb_mut[5] = (new_ts >> 8) & 0xFF
                        tb_mut[6] = new_ts & 0xFF
                        tb_mut[7] = (new_ts >> 24) & 0xFF
                        tag_bytes = bytes(tb_mut)

                    if tt == 18:
                        idx = tag_bytes.find(amf_duration_key, 11, 11 + ds)
                        if idx != -1 and idx + len(amf_duration_key) + 8 <= 11 + ds:
                            duration_patch_offsets.append(
                                out_bytes_written + idx + len(amf_duration_key)
                            )

                out_f.write(tag_bytes)
                out_bytes_written += len(tag_bytes)

                if col_delta > 0:
                    stats["collisions"] += 1
                if tt == 8:
                    stats["audio"] += 1
                elif tt == 9:
                    stats["video"] += 1
                elif tt == 18:
                    stats["script"] += 1

                k, off = next_k, next_off

            out_f.flush()

            # Patch `duration` in all onMetaData tags in O(1) disk seeks
            if rebase_ts and duration_patch_offsets:
                dur_bytes = struct.pack(">d", linearizer.max_out_ts / 1000.0)
                for patch_pos in duration_patch_offsets:
                    raw_out.seek(patch_pos)
                    raw_out.write(dur_bytes)
                raw_out.flush()
    finally:
        win.close()

    if show_progress:
        sys.stderr.write("\r" + " " * 88 + "\r")
        sys.stderr.flush()

    elapsed = time.time() - t0
    total_tags = stats["video"] + stats["audio"] + stats["script"]
    in_size = os.path.getsize(input_path)
    dur_sec = linearizer.max_out_ts / 1000.0
    print(f"Recovery completed in {elapsed:.2f}s ({in_size / 1024 / 1024 / max(0.001, elapsed):.1f} MB/s):")
    print(f"  Input size       : {in_size:,} bytes ({in_size/1024/1024:.2f} MB) across {num_blocks:,} blocks (block_size={bsize})")
    print(f"  Recovered size   : {out_bytes_written:,} bytes ({out_bytes_written/1024/1024:.2f} MB, {out_bytes_written/in_size*100:.2f}% valid data)")
    print(f"  Recovered tags   : {total_tags:,} (video={stats['video']:,}, audio={stats['audio']:,}, script={stats['script']:,})")
    if rebase_ts:
        print(
            f"  Timeline         : 0.00s -> {dur_sec:.2f}s ({dur_sec/60:.1f} min), "
            f"timestamp resets stitched={linearizer.resets}"
        )
    print(f"  Suffix collisions: {stats['collisions']:,} tags disambiguated via FLV/NALU framing")
    print(f"  Output written to: {output_path}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Streaming O(1)-memory FLV recovery tool for fixed-buffer write(buf) corruption."
    )
    parser.add_argument("input", help="Path to the corrupted .flv file")
    parser.add_argument("output", help="Path to write the recovered .flv file")
    parser.add_argument(
        "--block-size",
        type=int,
        default=None,
        help="Read buffer size in bytes used by the buggy downloader (auto-detected if omitted, e.g. 4096)",
    )
    parser.add_argument(
        "--keep-raw-timestamps",
        action="store_true",
        help="Do not normalize/linearize live-stream timestamps or patch onMetaData duration",
    )
    parser.add_argument(
        "--no-progress",
        action="store_true",
        help="Disable live stderr progress indicator",
    )
    args = parser.parse_args()
    recover_flv(
        input_path=args.input,
        output_path=args.output,
        block_size=args.block_size,
        rebase_ts=not args.keep_raw_timestamps,
        show_progress=not args.no_progress,
    )


if __name__ == "__main__":
    main()
