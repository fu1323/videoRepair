#!/usr/bin/env python3
"""
FLV Binary Structure Recovery Tool
==================================
Recovers HTTP-FLV / FLV files (including domestic CodecID=12 HEVC & CodecID=7 AVC)
corrupted by a fixed-size read buffer bug where the full buffer was written on
every read iteration instead of slicing to `bytesRead`:

    // Buggy pattern (e.g. Java):
    byte[] buffer = new byte[4096];
    while ((len = inputStream.read(buffer)) != -1) {
        outputStream.write(buffer);          // BUG: wrote 4096 instead of (buffer, 0, len)
    }

How recovery works:
1. Each 4096-byte block `B[k]` contains `L_k` newly read bytes (`1 <= L_k <= 4096`)
   followed by `4096 - L_k` stale bytes identical to `B[k-1][L_k : 4096]`
   (with `B[-1]` initialized to all `0x00`).
2. XORing `B[k]` against `B[k-1]` yields a strict lower bound `min_len[k] <= L_k`.
   Simply stripping all matching suffix bytes (`L_k = min_len[k]`) fails whenever
   the last byte(s) of newly read data collide with stale buffer bytes at the same
   offset (e.g. ~1/256 random byte collisions, or 4+ byte collisions when two
   consecutive AAC audio tags have the exact same size and `PreviousTagSize`).
3. This solver combines `min_len[k]` with FLV Tag framing (`DataSize`, `StreamID == 0`,
   32-bit `PreviousTagSize == 11 + DataSize`, codec headers, and HEVC/AVC 4-byte
   length-prefixed NALU framing) to determine the exact `L_k` for every block.
"""

import argparse
import os
import struct
import sys
import time
from typing import Dict, List, Optional, Tuple


def detect_block_size(data: bytes) -> int:
    """Auto-detect fixed buffer block size from initial FLV tags + zero padding."""
    # Parse valid initial tags until padding / corruption hits
    if len(data) < 13 or data[:3] != b"FLV":
        raise ValueError("Input does not start with a valid FLV header ('FLV').")
    pos = 13
    while pos + 15 <= len(data):
        tt = data[pos]
        ds = (data[pos + 1] << 16) | (data[pos + 2] << 8) | data[pos + 3]
        sid = (data[pos + 8] << 16) | (data[pos + 9] << 8) | data[pos + 10]
        end_pos = pos + 11 + ds
        if tt not in (8, 9, 18) or sid != 0 or end_pos + 4 > len(data):
            break
        pts = struct.unpack(">I", data[end_pos : end_pos + 4])[0]
        if pts != 11 + ds:
            break
        pos = end_pos + 4

    # In block 0, trailing untouched bytes are 0x00 up to the buffer size boundary
    scan = pos
    while scan < min(len(data), 1048576) and data[scan] == 0:
        scan += 1
    for candidate in (512, 1024, 2048, 4096, 8192, 16384, 32768, 65536):
        if scan == candidate and len(data) % candidate == 0:
            return candidate
    if len(data) % 4096 == 0:
        return 4096
    raise ValueError(
        f"Could not auto-detect buffer block size (first break at {pos}, resumed at {scan}). "
        "Specify --block-size explicitly."
    )


def compute_min_lengths(blocks: List[bytes], bsize: int) -> List[int]:
    """Compute strict lower bound `min_len[k]` for each block via big-int XOR."""
    min_lens: List[int] = []
    prev_int = 0  # Initial `new byte[bsize]` is zero-filled
    for blk in blocks:
        cur_int = int.from_bytes(blk, "big")
        diff = cur_int ^ prev_int
        if diff == 0:
            min_lens.append(0)
        else:
            trailing_equal_bits = (diff & -diff).bit_length() - 1
            trailing_equal_bytes = trailing_equal_bits // 8
            min_lens.append(bsize - trailing_equal_bytes)
        prev_int = cur_int
    return min_lens


def validate_tag_header(hdr: bytes, prev_ts: Optional[int] = None) -> bool:
    """Validate an 11..13-byte FLV tag header + codec prefix."""
    if len(hdr) < 11:
        return False
    tt = hdr[0]
    if tt not in (8, 9, 18):
        return False
    sid = (hdr[8] << 16) | (hdr[9] << 8) | hdr[10]
    if sid != 0:
        return False
    ds = (hdr[1] << 16) | (hdr[2] << 8) | hdr[3]
    if ds == 0 or ds > 8_000_000:
        return False
    ts = (hdr[4] << 16) | (hdr[5] << 8) | hdr[6] | (hdr[7] << 24)
    if prev_ts is not None and prev_ts > 0 and ts > 0:
        if abs(ts - prev_ts) > 300_000:
            return False
    if len(hdr) >= 12:
        b0 = hdr[11]
        if tt == 8:
            sound_fmt = b0 >> 4
            if sound_fmt not in (10, 2, 7, 8, 11, 14):  # 10 = AAC
                return False
        elif tt == 9:
            is_ex = (b0 & 0x80) != 0
            if not is_ex:
                frame_type = (b0 >> 4) & 0x07
                codec_id = b0 & 0x0F
                # 7 = AVC (H.264), 12 = Domestic FLV HEVC (H.265)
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
    """Verify length-prefixed NALU framing inside AVC (7) / HEVC (12) video tags."""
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
        # Both AVC and HEVC require forbidden_zero_bit (MSB of first NALU byte) == 0
        if codec_id in (7, 12) and (payload[pos + 4] & 0x80):
            return False
        pos += 4 + nal_len
    return pos == end


def rebase_timestamps_and_duration(flv_bytes: bytearray) -> Tuple[int, int, float]:
    """Shift live-stream FLV timestamps to start at 0 ms and patch AMF0 `duration`."""
    pos = 13
    first_ts: Optional[int] = None
    max_ts = 0
    while pos + 15 <= len(flv_bytes):
        tt = flv_bytes[pos]
        ds = (flv_bytes[pos + 1] << 16) | (flv_bytes[pos + 2] << 8) | flv_bytes[pos + 3]
        ts = (
            (flv_bytes[pos + 4] << 16)
            | (flv_bytes[pos + 5] << 8)
            | flv_bytes[pos + 6]
            | (flv_bytes[pos + 7] << 24)
        )
        if tt in (8, 9) and ts > 0:
            if first_ts is None:
                first_ts = ts
            if ts > max_ts:
                max_ts = ts
        pos += 11 + ds + 4

    if first_ts is None:
        return 0, 0, 0.0

    duration_sec = max(0.0, (max_ts - first_ts) / 1000.0)
    amf_duration_key = b"\x00\x08duration\x00"

    pos = 13
    while pos + 15 <= len(flv_bytes):
        tt = flv_bytes[pos]
        ds = (flv_bytes[pos + 1] << 16) | (flv_bytes[pos + 2] << 8) | flv_bytes[pos + 3]
        ts = (
            (flv_bytes[pos + 4] << 16)
            | (flv_bytes[pos + 5] << 8)
            | flv_bytes[pos + 6]
            | (flv_bytes[pos + 7] << 24)
        )
        if tt in (8, 9) and ts >= first_ts:
            new_ts = ts - first_ts
            flv_bytes[pos + 4] = (new_ts >> 16) & 0xFF
            flv_bytes[pos + 5] = (new_ts >> 8) & 0xFF
            flv_bytes[pos + 6] = new_ts & 0xFF
            flv_bytes[pos + 7] = (new_ts >> 24) & 0xFF
        elif tt == 18:
            idx = flv_bytes.find(amf_duration_key, pos + 11, pos + 11 + ds)
            if idx != -1 and idx + len(amf_duration_key) + 8 <= pos + 11 + ds:
                val_off = idx + len(amf_duration_key)
                flv_bytes[val_off : val_off + 8] = struct.pack(">d", duration_sec)
        pos += 11 + ds + 4

    return first_ts, max_ts, duration_sec


def recover_flv(
    input_path: str,
    output_path: str,
    block_size: Optional[int] = None,
    rebase_ts: bool = True,
) -> None:
    t0 = time.time()
    with open(input_path, "rb") as f:
        data = f.read()

    bsize = block_size or detect_block_size(data)
    if len(data) % bsize != 0:
        print(
            f"[warn] File size ({len(data)}) is not an exact multiple of block_size ({bsize}); "
            "trailing partial block will be appended.",
            file=sys.stderr,
        )

    num_blocks = len(data) // bsize
    blocks = [data[k * bsize : (k + 1) * bsize] for k in range(num_blocks)]
    min_lens = compute_min_lengths(blocks, bsize)

    def candidate_L(j: int, off_j: int = 0, delta_max: int = 3) -> List[int]:
        ml = max(min_lens[j], off_j + 1)
        if ml > bsize:
            return []
        if min_lens[j] == bsize:
            return [bsize]
        cands: List[int] = []
        if bsize - min_lens[j] <= delta_max and bsize >= ml:
            cands.append(bsize)
        for d in range(delta_max + 1):
            v = min_lens[j] + d
            if ml <= v <= bsize and v not in cands:
                cands.append(v)
        return cands

    def can_start_tag(k_idx: int, off_idx: int, prev_ts_val: Optional[int]) -> bool:
        if k_idx >= num_blocks:
            return True
        if k_idx == num_blocks - 1 and bsize - off_idx < 15:
            return True
        for L_cand in candidate_L(k_idx, off_idx, delta_max=4):
            chunk = blocks[k_idx][off_idx:L_cand]
            if len(chunk) >= 13:
                if validate_tag_header(chunk[:13], prev_ts_val):
                    return True
            else:
                if k_idx + 1 >= num_blocks:
                    return True
                hdr = chunk + blocks[k_idx + 1][: 13 - len(chunk)]
                if validate_tag_header(hdr, prev_ts_val):
                    return True
        return False

    solved_L: List[Optional[int]] = [None] * num_blocks
    k = 0
    off = 13  # 9-byte FLV header + 4-byte PreviousTagSize0
    prev_ts: Optional[int] = None

    stats = {"video": 0, "audio": 0, "script": 0, "collisions": 0}

    while k < num_blocks:
        solutions: List[Tuple[Dict[int, int], int, int, int, int, int]] = []

        for budget_try in (3, 8):
            hdr_L_options = (
                candidate_L(k, off, delta_max=budget_try)
                if (bsize - off < 13 or min_lens[k] - off < 13)
                else [None]
            )

            for L_k0 in hdr_L_options:
                if L_k0 is None:
                    hdr = blocks[k][off : off + 13]
                    if not validate_tag_header(hdr, prev_ts):
                        continue
                    hdr_cases = [(None, hdr)]
                else:
                    chunk = blocks[k][off:L_k0]
                    if len(chunk) >= 13:
                        hdr = chunk[:13]
                        if not validate_tag_header(hdr, prev_ts):
                            continue
                        hdr_cases = [(None, hdr)]
                    else:
                        if k + 1 >= num_blocks:
                            continue
                        hdr = chunk + blocks[k + 1][: 13 - len(chunk)]
                        if not validate_tag_header(hdr, prev_ts):
                            continue
                        hdr_cases = [(L_k0, hdr)]

                for fixed_Lk, hdr in hdr_cases:
                    tt = hdr[0]
                    ds = (hdr[1] << 16) | (hdr[2] << 8) | hdr[3]
                    ts = (hdr[4] << 16) | (hdr[5] << 8) | hdr[6] | (hdr[7] << 24)
                    needed = 11 + ds + 4
                    expected_pts = 11 + ds

                    # Fast path: single-block tag containment
                    if fixed_Lk is None and off + needed <= bsize:
                        end_off = off + needed
                        pts = struct.unpack(">I", blocks[k][end_off - 4 : end_off])[0]
                        if pts == expected_pts:
                            payload = blocks[k][off + 11 : end_off - 4]
                            if tt != 9 or check_video_nalus(payload):
                                if end_off < min_lens[k]:
                                    if can_start_tag(k, end_off, ts):
                                        solutions.append(({}, k, end_off, tt, ds, ts))
                                elif end_off == bsize:
                                    if can_start_tag(k + 1, 0, ts):
                                        solutions.append(({k: bsize}, k + 1, 0, tt, ds, ts))
                                else:
                                    if can_start_tag(k + 1, 0, ts):
                                        solutions.append(({k: end_off}, k + 1, 0, tt, ds, ts))

                    if solutions:
                        continue

                    # Multi-block / mid-tag short-read DFS solver
                    def dfs(
                        j: int,
                        cur_off: int,
                        rem_needed: int,
                        assigned: Dict[int, int],
                        budget: int,
                    ) -> None:
                        if j >= num_blocks:
                            return
                        end_off = cur_off + rem_needed
                        if end_off <= bsize:
                            parts = []
                            for blk_idx in range(k, j):
                                s_off = off if blk_idx == k else 0
                                parts.append(blocks[blk_idx][s_off : assigned[blk_idx]])
                            s_off_j = off if j == k else 0
                            parts.append(blocks[j][s_off_j:end_off])
                            tag_bytes = b"".join(parts)
                            pts = struct.unpack(">I", tag_bytes[-4:])[0]
                            if pts == expected_pts:
                                payload = tag_bytes[11:-4]
                                if tt != 9 or check_video_nalus(payload):
                                    if end_off < min_lens[j]:
                                        if can_start_tag(j, end_off, ts):
                                            solutions.append((dict(assigned), j, end_off, tt, ds, ts))
                                    elif end_off == bsize:
                                        if can_start_tag(j + 1, 0, ts):
                                            d2 = dict(assigned)
                                            d2[j] = bsize
                                            solutions.append((d2, j + 1, 0, tt, ds, ts))
                                    elif end_off >= min_lens[j]:
                                        if can_start_tag(j + 1, 0, ts):
                                            d2 = dict(assigned)
                                            d2[j] = end_off
                                            solutions.append((d2, j + 1, 0, tt, ds, ts))

                        cands = (
                            [fixed_Lk]
                            if (j == k and fixed_Lk is not None)
                            else candidate_L(j, cur_off, delta_max=min(4, budget))
                        )
                        for L_j in cands:
                            if L_j is None or L_j >= end_off:
                                continue
                            d_cost = 0 if min_lens[j] == bsize else (L_j - min_lens[j])
                            if d_cost < 0 or d_cost > budget:
                                continue
                            assigned[j] = L_j
                            dfs(j + 1, 0, rem_needed - (L_j - cur_off), assigned, budget - d_cost)
                            del assigned[j]

                    dfs(k, off, needed, {}, budget_try)

            if solutions:
                break

        # Deduplicate solutions
        uniq = []
        seen = set()
        for sol in solutions:
            key = (tuple(sorted(sol[0].items())), sol[1], sol[2])
            if key not in seen:
                seen.add(key)
                uniq.append(sol)

        if not uniq:
            if num_blocks - k <= 32:
                print(
                    f"[info] Reached incomplete trailing tag near EOF at block {k}/{num_blocks} "
                    f"(offset {off}); truncating cleanly at last complete FLV tag."
                )
                solved_L[k] = off
                for rem_k in range(k + 1, num_blocks):
                    solved_L[rem_k] = 0
                break
            raise RuntimeError(
                f"Failed to resolve tag at block {k}/{num_blocks}, offset {off} "
                f"(next bytes: {blocks[k][off:off+16].hex()})"
            )

        uniq.sort(key=lambda s: sum(L - min_lens[b] for b, L in s[0].items()))
        assigned, next_k, next_off, tt, ds, ts = uniq[0]
        for b_idx, L_val in assigned.items():
            solved_L[b_idx] = L_val
            if L_val != min_lens[b_idx]:
                stats["collisions"] += 1

        if tt == 8:
            stats["audio"] += 1
        elif tt == 9:
            stats["video"] += 1
        elif tt == 18:
            stats["script"] += 1
        if ts > 0:
            prev_ts = ts
        k, off = next_k, next_off

    # Assemble recovered FLV byte stream
    out_buf = bytearray()
    for idx, blk in enumerate(blocks):
        L = solved_L[idx]
        if L is None:
            raise RuntimeError(f"Internal error: block {idx} length was not assigned.")
        if L > 0:
            out_buf.extend(blk[:L])

    ts_info = ""
    if rebase_ts:
        first_ts, max_ts, dur_sec = rebase_timestamps_and_duration(out_buf)
        ts_info = f", rebased timestamps ({first_ts}..{max_ts} ms -> 0..{max_ts - first_ts} ms, duration={dur_sec:.2f}s)"

    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    with open(output_path, "wb") as f:
        f.write(out_buf)

    elapsed = time.time() - t0
    total_tags = stats["video"] + stats["audio"] + stats["script"]
    print(f"Recovery completed in {elapsed:.2f}s:")
    print(f"  Input size       : {len(data):,} bytes ({len(data)/1024/1024:.2f} MB) across {num_blocks:,} blocks (block_size={bsize})")
    print(f"  Recovered size   : {len(out_buf):,} bytes ({len(out_buf)/1024/1024:.2f} MB, {len(out_buf)/len(data)*100:.2f}% valid data)")
    print(f"  Recovered tags   : {total_tags:,} (video={stats['video']:,}, audio={stats['audio']:,}, script={stats['script']:,})")
    print(f"  Suffix collisions: {stats['collisions']:,} blocks disambiguated via FLV framing{ts_info}")
    print(f"  Output written to: {output_path}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Recover FLV files corrupted by fixed-buffer write(buf) without length truncation."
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
        help="Do not rebase live-stream timestamps to 0 ms or patch onMetaData duration",
    )
    args = parser.parse_args()
    recover_flv(
        input_path=args.input,
        output_path=args.output,
        block_size=args.block_size,
        rebase_ts=not args.keep_raw_timestamps,
    )


if __name__ == "__main__":
    main()
