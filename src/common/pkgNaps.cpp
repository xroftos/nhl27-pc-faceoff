// NAPS streaming layout decoder for the PS5 inner package image. See pkgNaps.h.

#include "common/pkgNaps.h"

#include "common/pkgKraken.h"

#include <algorithm>
#include <cstring>
#include <unordered_map>

namespace Common::PkgNaps {

namespace {

constexpr uint32_t kMod256K     = 0x3FFFF;
constexpr uint32_t kChunk128K   = 0x20000;
constexpr uint32_t kUblock256K = 0x40000;
constexpr size_t   kFidxStride  = 6;
constexpr size_t   kU2cStride  = 10;
constexpr size_t   kCblockStride = 9;

struct Counts {
	uint32_t num_files        = 0;
	uint32_t compression_type = 0;
	uint32_t num_keys         = 0;
	uint32_t num_shuffle      = 0;
	uint32_t num_ublocks      = 0;
	uint32_t num_outer        = 0;
	uint32_t num_cblock_info  = 0;
	uint32_t num_u2c          = 0;
};

struct FileOffset {
	uint8_t  type   = 0;
	uint64_t offset = 0;
};

struct U2c {
	uint32_t base = 0;
	uint8_t  delta[7] = {};
};

struct Cblock {
	bool     is_run = false;
	uint32_t coff_mod = 0;         // STD: start mod 256K; RUN: end mod 256K
	uint32_t uoff = 0;             // STD only
	uint32_t clen_even_minus1 = 0; // STD only
	uint8_t  even = 0;             // STD only
	uint8_t  odd  = 0;             // STD only
	uint8_t  kde  = 0;             // STD only
	uint8_t  shuffle = 0;          // STD only
	uint32_t tweak_start = 0;      // RUN only
	uint8_t  key_table = 0;        // RUN only
	uint32_t coff_start_256k = 0;  // RUN only
	uint8_t  raw8 = 0;            // raw byte 8; bit 3 (bit 67) = stored marker
};

struct Naps {
	Counts              counts;
	std::vector<FileOffset> fidx;
	std::vector<U2c>       u2c;
	std::vector<Cblock>     cblock;
};

uint32_t LoadLE24(const uint8_t* p) {
	return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
	       (static_cast<uint32_t>(p[2]) << 16);
}

uint64_t LoadLE64(const uint8_t* p) {
	uint64_t v = 0;
	for (int i = 0; i < 8; ++i) {
		v |= static_cast<uint64_t>(p[i]) << (8 * i);
	}
	return v;
}

void Fail(std::string* error, std::string message) {
	if (error != nullptr) {
		*error = std::move(message);
	}
}

// Parses the 16-byte header and all sections. Bounds are validated against the
// blob size, mirroring the native reader's checks.
bool ParseNaps(const uint8_t* naps, size_t size, Naps* out, std::string* error) {
	if (size < 16) {
		Fail(error, "NAPS blob is truncated (header)");
		return false;
	}
	const uint64_t word0 = LoadLE64(naps);
	const uint64_t word1 = LoadLE64(naps + 8);

	out->counts.num_files = static_cast<uint32_t>(word0 & 0xFFFFFF) + 1;
	out->counts.compression_type = static_cast<uint32_t>((word0 >> 24) & 0x3);
	out->counts.num_keys = static_cast<uint32_t>((word0 >> 26) & 0x3) + 1;
	out->counts.num_shuffle = static_cast<uint32_t>((word0 >> 28) & 0xF);
	out->counts.num_ublocks = static_cast<uint32_t>((word0 >> 32) & 0xFFFFFF);
	out->counts.num_outer = static_cast<uint32_t>(word1 & 0xFFFFFF);
	out->counts.num_cblock_info = static_cast<uint32_t>((word1 >> 24) & 0xFFFFFF) + 2;
	out->counts.num_u2c = (out->counts.num_ublocks + 8) >> 3;

	// Section placement: header(16) -> outer digests(8·numOuter) -> shuffle
	// (8·numShuffle) -> fidx(6·numFiles) -> u2c(10·numU2c) -> [align8 pad]
	// -> CblockInfo(9·numCblockInfo) at the align8(...) base.
	const uint64_t fidx_offset = 16 + 8ULL * (out->counts.num_outer + out->counts.num_shuffle);
	const uint64_t fidx_end   = fidx_offset + 6ULL * out->counts.num_files;
	const uint64_t u2c_offset = fidx_end;
	const uint64_t u2c_end    = u2c_offset + 10ULL * out->counts.num_u2c;
	const uint64_t cbi_raw    = 8ULL * (out->counts.num_shuffle + out->counts.num_outer) +
	                           10ULL * ((out->counts.num_ublocks + 8) >> 3) +
	                           6ULL * (out->counts.num_files - 1) + 29;
	const uint64_t cbi_offset = cbi_raw & ~7ULL;
	const uint64_t cbi_end    = cbi_offset + 9ULL * out->counts.num_cblock_info;

	if (fidx_end > size || u2c_end > size || cbi_offset > size || cbi_end > size) {
		Fail(error, "NAPS sections exceed the blob size");
		return false;
	}

	out->fidx.resize(out->counts.num_files);
	for (uint32_t i = 0; i < out->counts.num_files; ++i) {
		const uint8_t* entry = naps + fidx_offset + i * kFidxStride;
		uint64_t offset = 0;
		for (int b = 0; b < 5; ++b) {
			offset |= static_cast<uint64_t>(entry[b]) << (8 * b);
		}
		out->fidx[i].type   = entry[5];
		out->fidx[i].offset = offset;
	}

	out->u2c.resize(out->counts.num_u2c);
	for (uint32_t i = 0; i < out->counts.num_u2c; ++i) {
		const uint8_t* entry = naps + u2c_offset + i * kU2cStride;
		out->u2c[i].base = LoadLE24(entry);
		std::memcpy(out->u2c[i].delta, entry + 3, 7);
	}

	out->cblock.resize(out->counts.num_cblock_info);
	for (uint32_t i = 0; i < out->counts.num_cblock_info; ++i) {
		const uint8_t* entry = naps + cbi_offset + i * kCblockStride;
		const uint64_t lo = LoadLE64(entry);
		const uint64_t hi = entry[8];

		Cblock& c = out->cblock[i];
		c.is_run  = ((lo >> 18) & 1) != 0;
		c.coff_mod = static_cast<uint32_t>(lo & kMod256K);
		c.raw8     = entry[8];
		if (!c.is_run) {
			c.uoff             = static_cast<uint32_t>((lo >> 20) & kMod256K);
			c.clen_even_minus1 = static_cast<uint32_t>((lo >> 38) & 0x1FFFF);
			c.even             = static_cast<uint8_t>((lo >> 55) & 0x7);
			c.odd              = static_cast<uint8_t>((lo >> 58) & 0x7);
			c.kde              = static_cast<uint8_t>(((hi & 0x7) << 3) | ((lo >> 61) & 0x7));
			c.shuffle          = static_cast<uint8_t>((hi >> 4) & 0xF);
		} else {
			c.tweak_start      = static_cast<uint32_t>((lo >> 20) & 0xFFFFFFF);
			c.key_table        = static_cast<uint8_t>((lo >> 48) & 0x3);
			c.coff_start_256k  = static_cast<uint32_t>(((hi & 0xFF) << 14) | ((lo >> 50) & 0x3FFF));
		}
	}
	return true;
}

// Trailing fidx sentinel (type 0x40) declaring the exact mount end.
bool ReadMountEnd(const Naps& naps, uint64_t* end) {
	const FileOffset& sentinel = naps.fidx.back();
	if (sentinel.type != 0x40) {
		return false;
	}
	*end = sentinel.offset;
	return true;
}

uint32_t DeriveKrakenFlags(uint8_t even, uint8_t odd, bool multi_chunk) {
	uint32_t flags = 0;
	if ((even & 4) != 0) flags |= 0x02;
	if ((even & 2) != 0) flags |= 0x01;
	if (multi_chunk) {
		if ((odd & 4) != 0) flags |= 0x20;
		if ((odd & 2) != 0) flags |= 0x10;
	}
	return flags;
}

struct StdRef {
	const Cblock* entry = nullptr;
	const Cblock* run   = nullptr;
	int           run_index = -1;
	int           entry_index = 0;
	uint32_t      end_coff_mod = 0;
};

std::vector<StdRef> CollectStds(const Naps& naps) {
	std::vector<StdRef> stds;
	const Cblock* active_run = nullptr;
	int run_index = -1;
	for (int i = 0; i < static_cast<int>(naps.cblock.size()); ++i) {
		const Cblock& c = naps.cblock[static_cast<size_t>(i)];
		if (c.is_run) {
			active_run = &c;
			run_index  = i;
			continue;
		}
		StdRef ref;
		ref.entry       = &c;
		ref.run         = active_run;
		ref.run_index   = run_index;
		ref.entry_index = i;
		// End compressed offset mod: the next record's coff_mod holds it for
		// both shapes (a STD stores its start there, a RUN its end).
		ref.end_coff_mod = static_cast<uint32_t>(i) + 1 < naps.cblock.size()
		                       ? naps.cblock[static_cast<size_t>(i) + 1].coff_mod
		                       : c.coff_mod;
		stds.push_back(ref);
	}
	return stds;
}

// The core CblockInfo walk (dialects 1 and 2; the sparse dialect has its own
// variant). RUN records re-base the absolute compressed cursor; consecutive
// STD records define one block each; the final STD is the terminator.
bool WalkBlocksCore(const Naps& naps, uint64_t image_length, bool native_spans,
                    std::vector<Block>* out, std::string* error) {
	const auto& cb = naps.cblock;

	if (native_spans) {
		bool bad_marker = false;
		for (const Cblock& c: cb) {
			if (!c.is_run && ((c.raw8 & 0x08) != 0 || c.kde != 0)) {
				bad_marker = true;
				break;
			}
		}
		if (bad_marker || cb.size() < 3 || !cb.front().is_run || cb.back().is_run ||
		    cb.back().even != 0 || cb.back().odd != 0) {
			Fail(error, "native span layout requires unmarked records, an initial RUN and a terminator");
			return false;
		}
		for (size_t i = 1; i < cb.size(); ++i) {
			if (cb[i - 1].is_run && cb[i].is_run) {
				Fail(error, "consecutive NAPS RUN records have no STD span");
				return false;
			}
		}
	}

	std::vector<StdRef> stds = CollectStds(naps);
	if (stds.size() < 2) {
		Fail(error, "NAPS CblockInfo does not contain a STD block and terminator");
		return false;
	}

	// The legacy Sony debug fixture predates the clean-room stored marker and
	// keeps every stored offset below 256 KiB (no high RUN page).
	bool legacy_layout = false;
	if (!native_spans && naps.counts.compression_type != 0) {
		bool stored_marker = false;
		bool high_run = false;
		for (const Cblock& c: cb) {
			if (!c.is_run && (c.raw8 & 0x08) != 0) stored_marker = true;
			if (c.is_run && c.coff_start_256k > 0) high_run = true;
		}
		legacy_layout = !stored_marker && !high_run;
	}

	std::vector<Block> blocks(stds.size() - 1);
	uint64_t abs_uoff = 0;
	uint64_t source_cursor = 0;
	int      last_run = -1;
	std::unordered_map<uint64_t, int32_t> source_owners;

	for (size_t i = 0; i + 1 < stds.size(); ++i) {
		const Cblock& curr = *stds[i].entry;
		const Cblock& next = *stds[i + 1].entry;

		if (legacy_layout) {
			source_cursor = curr.coff_mod;
		} else if (stds[i].run != nullptr && stds[i].run_index != last_run) {
			// A RUN records the absolute 256 KiB page; the following STD
			// supplies its low 18 bits.
			source_cursor = (static_cast<uint64_t>(stds[i].run->coff_start_256k) << 18) |
			                curr.coff_mod;
			last_run = stds[i].run_index;
		}

		const uint32_t uncompressed =
		    ((next.uoff - curr.uoff - 1) & kMod256K) + 1;
		const uint32_t total_comp =
		    legacy_layout ? ((next.coff_mod - curr.coff_mod) & kMod256K)
		                  : ((stds[i].end_coff_mod - curr.coff_mod) & kMod256K);
		const uint32_t even_comp = curr.clen_even_minus1 + 1;

		// Zero/dedup holes: the legacy marker form, or the native 8/16-byte
		// dedup form.
		const bool zero_hole =
		    (curr.even == 0 && curr.odd == 0 && curr.kde == 0) ||
		    (curr.even == 1 && curr.kde == 0 && curr.clen_even_minus1 == 7 &&
		     ((curr.odd == 1 && total_comp == 16 && uncompressed > 16) ||
		      (curr.odd == 0 && total_comp == 8 && uncompressed > 8)));
		bool stored = (curr.raw8 & 0x08) != 0 && !zero_hole;
		// A full 256 KiB stored span wraps its 18-bit delta to zero; the raw
		// selectors and full even chunk identify it.
		if (!zero_hole && curr.even == 1 &&
		    curr.odd == (uncompressed > kChunk128K ? 1 : 0) &&
		    even_comp == std::min(uncompressed, kChunk128K) &&
		    total_comp == (uncompressed & kMod256K)) {
			stored = true;
		}
		if (stored) {
			// A stored span's stream size is its logical size.
		}
		const bool is_dedup =
		    legacy_layout
		        ? (!zero_hole &&
		           (total_comp == 0 ||
		            (curr.kde == 0 && curr.even == 1 && curr.odd == 1 && total_comp < uncompressed)))
		        : (!stored && !zero_hole && total_comp == 0);
		const bool kraken = !stored && !is_dedup && !zero_hole && total_comp < uncompressed;

		if (native_spans) {
			if ((source_cursor & kMod256K) != curr.coff_mod) {
				Fail(error, "NAPS source cursor disagrees with a STD record");
				return false;
			}
			if (stds[i].run == nullptr ||
			    (stds[i].entry_index > 0 && cb[static_cast<size_t>(stds[i].entry_index) - 1].is_run &&
			     cb[static_cast<size_t>(stds[i].entry_index) - 1].key_table != 0)) {
				Fail(error, "unsupported NAPS RUN before a STD record");
				return false;
			}
			if (!is_dedup && (source_cursor > image_length ||
			                  total_comp > image_length - source_cursor)) {
				Fail(error, "NAPS source outside the image");
				return false;
			}
			if (!zero_hole && !is_dedup && !stored && !kraken) {
				Fail(error, "invalid native stored span");
				return false;
			}
			if (kraken && (total_comp == 0 || even_comp > total_comp ||
			               (uncompressed > kChunk128K && even_comp == total_comp))) {
				Fail(error, "invalid compressed range");
				return false;
			}
		}

		int32_t owner = -1;
		if (is_dedup) {
			const auto it = source_owners.find(source_cursor);
			if (it != source_owners.end()) {
				owner = it->second;
			}
			// A dedup alias must resolve to an existing source block at the
			// same compressed offset; a mod-256K coincidence must not alias an
			// unrelated block.
			if (!legacy_layout &&
			    (owner < 0 || static_cast<size_t>(owner) >= blocks.size() ||
			     blocks[static_cast<size_t>(owner)].compressed_offset != source_cursor)) {
				Fail(error, "NAPS dedup alias has no matching source block");
				return false;
			}
			if (native_spans && owner >= 0 &&
			    static_cast<size_t>(owner) < blocks.size() &&
			    blocks[static_cast<size_t>(owner)].uncompressed_length < uncompressed) {
				Fail(error, "NAPS alias exceeds its source block");
				return false;
			}
		}

		Block& block = blocks[i];
		block.compressed_offset = source_cursor;
		block.compressed_length = total_comp;
		block.even_compressed_length = even_comp;
		block.uncompressed_offset = abs_uoff;
		block.uncompressed_length = uncompressed;
		block.is_kraken = kraken;
		block.is_zero_hole = zero_hole;
		block.is_alias = is_dedup;
		block.source_block = owner;
		block.kraken_flags = kraken ? DeriveKrakenFlags(curr.even, curr.odd,
		                                                uncompressed > kChunk128K)
		                            : 0;

		if (!zero_hole && !is_dedup) {
			source_owners[source_cursor] = static_cast<int32_t>(i);
		}
		abs_uoff += uncompressed;
		// The stream cursor advances for every payload block. Legacy-form
		// holes (even==0, odd==0, kde==0) occupy no stream bytes; native
		// 8/16-byte holes and everything else advance by their span.
		const bool legacy_hole_encoding =
		    zero_hole && curr.even == 0 && curr.odd == 0 && curr.kde == 0;
		if (!is_dedup && !legacy_hole_encoding) {
			source_cursor += total_comp;
		}
	}

	if (native_spans) {
		const uint64_t lo = (naps.counts.num_ublocks - 1ULL) * kUblock256K;
		const uint64_t hi = static_cast<uint64_t>(naps.counts.num_ublocks) * kUblock256K;
		if (abs_uoff <= lo || abs_uoff > hi) {
			Fail(error, "native span logical coverage disagrees with the NAPS ublock count");
			return false;
		}
	}

	*out = std::move(blocks);
	return true;
}

// Shared sparse-page restoration for the indexed and sparse-fidx dialects.
// u2c anchors give each ublock's STD record; whole missing 256 KiB pages are
// inserted as zero holes until the fidx-declared mount end is reached.
struct SparseRestoreInput {
	bool distinct_holes = false; // sparse-fidx separates payload and hole fidx types
};

bool RestoreSparsePagesImpl(const Naps& naps, std::vector<Block> blocks, uint64_t walked_end,
                             uint64_t declared_end, const SparseRestoreInput& options,
                             std::vector<Block>* out, std::string* error) {
	constexpr uint64_t kPage = kUblock256K;

	std::vector<StdRef> stds;
	{
		const Cblock* active_run = nullptr;
		int run_index = -1;
		for (int i = 0; i < static_cast<int>(naps.cblock.size()); ++i) {
			const Cblock& c = naps.cblock[static_cast<size_t>(i)];
			if (c.is_run) {
				active_run = &c;
				run_index  = i;
				continue;
			}
			StdRef ref;
			ref.entry       = &c;
			ref.run         = active_run;
			ref.run_index   = run_index;
			ref.entry_index = i;
			stds.push_back(ref);
		}
	}
	if (stds.size() != blocks.size() + 1) {
		Fail(error, "NAPS map requires one STD per payload block and a terminator");
		return false;
	}
	if (declared_end <= (naps.counts.num_ublocks - 1ULL) * kPage ||
	    declared_end > static_cast<uint64_t>(naps.counts.num_ublocks) * kPage) {
		Fail(error, "NAPS fidx mount end disagrees with the header ublock count");
		return false;
	}

	// u2c anchors: start_cblockinfo_index of every uncompressed block's STD.
	std::vector<int64_t> page_indices(naps.counts.num_ublocks, -1);
	std::unordered_map<int64_t, uint64_t> anchors;
	int64_t previous_index = -1;
	for (uint64_t page = 0; page < naps.counts.num_ublocks; ++page) {
		const U2c& group = naps.u2c[page / 8];
		const int64_t index = group.base + (page % 8 == 0 ? 0 : group.delta[page % 8 - 1]);
		if (index < previous_index || index >= static_cast<int64_t>(naps.cblock.size()) ||
		    naps.cblock[static_cast<size_t>(index)].is_run) {
			Fail(error, "invalid NAPS u2c STD anchor");
			return false;
		}
		previous_index = index;
		page_indices[page] = index;
		anchors[index] = page * kPage;
	}

	std::vector<Block> restored;
	restored.reserve(blocks.size() + 8);
	std::vector<uint64_t> starts(stds.size(), 0);
	std::vector<int64_t> source_indices(blocks.size(), -1);
	uint64_t shift = 0;
	for (size_t i = 0; i < stds.size(); ++i) {
		const uint64_t original =
		    i < blocks.size() ? blocks[i].uncompressed_offset : walked_end;
		uint64_t logical = original + shift;
		const auto anchor = anchors.find(stds[i].entry_index);
		if (anchor != anchors.end() && logical < anchor->second) {
			uint64_t gap = ((anchor->second - logical + kPage - 1) / kPage) * kPage;
			if (gap > declared_end - walked_end - shift) {
				Fail(error, "NAPS u2c anchors demand more sparse pages than the fidx mount allows");
				return false;
			}
			for (uint64_t added = 0; added < gap; added += kPage) {
				Block hole;
				hole.uncompressed_offset = logical + added;
				hole.uncompressed_length = kPage;
				hole.is_zero_hole = true;
				restored.push_back(hole);
			}
			shift += gap;
			logical += gap;
		}
		if ((logical & (kPage - 1)) != stds[i].entry->uoff) {
			Fail(error, "NAPS sparse logical offset disagrees with a STD record");
			return false;
		}
		starts[i] = logical;
		if (i == blocks.size()) {
			break;
		}
		Block block = blocks[i];
		int64_t owner = block.source_block;
		if (block.is_alias && owner >= 0) {
			if (owner >= static_cast<int64_t>(i)) {
				Fail(error, "NAPS alias must reference an earlier payload block");
				return false;
			}
			owner = source_indices[static_cast<size_t>(owner)];
		}
		source_indices[i] = static_cast<int64_t>(restored.size());
		block.uncompressed_offset = logical;
		block.source_block = static_cast<int32_t>(owner);
		restored.push_back(std::move(block));
	}
	if (starts.back() != declared_end) {
		Fail(error, "NAPS sparse logical coverage does not reach the fidx mount end");
		return false;
	}

	// Check the entire acceleration table, not only the anchors that
	// introduced gaps.
	size_t first_std = 0;
	for (uint64_t page = 0; page < naps.counts.num_ublocks; ++page) {
		while (first_std + 1 < starts.size() && starts[first_std] < page * kPage) {
			++first_std;
		}
		if (stds[first_std].entry_index != page_indices[page]) {
			Fail(error, "NAPS u2c page disagrees with the restored STD boundaries");
			return false;
		}
	}

	// fidx boundaries: payload entries start payload spans; sparse-marked
	// entries start restored holes; the trailing sentinel is the coverage end.
	std::unordered_map<uint64_t, bool> hole_starts;
	for (const Block& b: restored) {
		if (b.is_zero_hole) {
			hole_starts[b.uncompressed_offset] = true;
		}
	}
	uint64_t previous_offset = 0;
	const size_t fidx_count = options.distinct_holes ? naps.fidx.size() - 1 : naps.fidx.size();
	for (size_t i = 0; i < fidx_count; ++i) {
		const FileOffset& file = naps.fidx[i];
		bool is_boundary = false;
		if (options.distinct_holes && file.type == 0x40) {
			is_boundary = hole_starts.count(file.offset) > 0;
		} else {
			is_boundary = std::find(starts.begin(), starts.end(), file.offset) != starts.end();
		}
		if (file.offset < previous_offset || file.offset > declared_end || !is_boundary) {
			Fail(error, "NAPS fidx entry disagrees with the restored logical block boundaries");
			return false;
		}
		previous_offset = file.offset;
	}

	*out = std::move(restored);
	return true;
}

// Dialect 3: compatible walk plus whole-page sparse restoration.
bool IndexedRestore(const Naps& naps, std::vector<Block> blocks, std::vector<Block>* out,
                    std::string* error) {
	uint64_t declared_end = 0;
	if (!ReadMountEnd(naps, &declared_end)) {
		Fail(error, "indexed NAPS map requires an exact fidx mount sentinel");
		return false;
	}
	if (blocks.empty()) {
		Fail(error, "indexed NAPS map has no blocks");
		return false;
	}
	const uint64_t walked_end =
	    blocks.back().uncompressed_offset + blocks.back().uncompressed_length;
	if (declared_end <= walked_end || (declared_end - walked_end) % kUblock256K != 0) {
		Fail(error, "indexed NAPS map requires missing whole logical pages");
		return false;
	}
	SparseRestoreInput options;
	options.distinct_holes = false;
	return RestoreSparsePagesImpl(naps, std::move(blocks), walked_end, declared_end, options, out,
	                              error);
}

// Dialect 4 (last resort): Sony's PS3-emulation writer marks sparse pages with
// non-sentinel type-0x40 fidx entries; full stored spans wrap their compressed
// delta to zero and are identified by their shape, not by the stored marker.
bool SparseFidxWalk(const Naps& naps, uint64_t image_length, std::vector<Block>* out,
                    std::string* error) {
	std::vector<StdRef> stds = CollectStds(naps);
	if (stds.size() < 2) {
		Fail(error, "NAPS CblockInfo does not contain a STD block and terminator");
		return false;
	}

	std::vector<Block> blocks(stds.size() - 1);
	uint64_t abs_uoff = 0;
	uint64_t source_cursor = 0;
	int      last_run = -1;
	std::unordered_map<uint64_t, int32_t> source_owners;

	for (size_t i = 0; i + 1 < stds.size(); ++i) {
		const Cblock& curr = *stds[i].entry;
		const Cblock& next = *stds[i + 1].entry;

		if (stds[i].run != nullptr && stds[i].run_index != last_run) {
			source_cursor = (static_cast<uint64_t>(stds[i].run->coff_start_256k) << 18) |
			                curr.coff_mod;
			last_run = stds[i].run_index;
		}

		const uint32_t uncompressed = ((next.uoff - curr.uoff - 1) & kMod256K) + 1;
		const uint32_t total_comp  = (stds[i].end_coff_mod - curr.coff_mod) & kMod256K;
		const uint32_t even_comp   = curr.clen_even_minus1 + 1;

		const bool zero_hole =
		    (curr.even == 0 && curr.odd == 0 && curr.kde == 0) ||
		    (curr.even == 1 && curr.kde == 0 && curr.clen_even_minus1 == 7 &&
		     ((curr.odd == 1 && total_comp == 16 && uncompressed > 16) ||
		      (curr.odd == 0 && total_comp == 8 && uncompressed > 8)));
		bool stored = (curr.raw8 & 0x08) != 0 && !zero_hole;
		if (!zero_hole && curr.even == 1 &&
		    curr.odd == (uncompressed > kChunk128K ? 1 : 0) &&
		    even_comp == std::min(uncompressed, kChunk128K) &&
		    total_comp == (uncompressed & kMod256K)) {
			stored = true;
		}
		if (stored) {
			// A stored span's stream size is its logical size.
		}
		const bool is_dedup = !stored && !zero_hole && total_comp == 0;
		const bool kraken = !stored && !is_dedup && !zero_hole && total_comp < uncompressed;

		if (!zero_hole && !is_dedup &&
		    (source_cursor > image_length || total_comp > image_length - source_cursor)) {
			Fail(error, "NAPS source outside the image");
			return false;
		}
		if (!zero_hole && !is_dedup && !stored && !kraken) {
			Fail(error, "invalid NAPS span");
			return false;
		}
		if (kraken && (total_comp == 0 || even_comp > total_comp ||
		               (uncompressed > kChunk128K && even_comp == total_comp))) {
			Fail(error, "invalid compressed range");
			return false;
		}

		int32_t owner = -1;
		if (is_dedup) {
			const auto it = source_owners.find(source_cursor);
			owner = it != source_owners.end() ? it->second : -1;
			if (owner < 0 || static_cast<size_t>(owner) >= blocks.size() ||
			    blocks[static_cast<size_t>(owner)].compressed_offset != source_cursor) {
				Fail(error, "NAPS dedup alias has no matching source block");
				return false;
			}
		}

		Block& block = blocks[i];
		block.compressed_offset = source_cursor;
		block.compressed_length = total_comp;
		block.even_compressed_length = even_comp;
		block.uncompressed_offset = abs_uoff;
		block.uncompressed_length = uncompressed;
		block.is_kraken = kraken;
		block.is_zero_hole = zero_hole;
		block.is_alias = is_dedup;
		block.source_block = owner;
		block.kraken_flags = kraken ? DeriveKrakenFlags(curr.even, curr.odd,
		                                                uncompressed > kChunk128K)
		                            : 0;

		if (!zero_hole && !is_dedup) {
			source_owners[source_cursor] = static_cast<int32_t>(i);
		}
		abs_uoff += uncompressed;
		// Same advance rule as the core walk: legacy-form holes occupy no
		// stream bytes, native 8/16-byte holes do.
		const bool legacy_hole_encoding =
		    zero_hole && curr.even == 0 && curr.odd == 0 && curr.kde == 0;
		if (!is_dedup && !legacy_hole_encoding) {
			source_cursor += total_comp;
		}
	}
	*out = std::move(blocks);
	return true;
}

bool SparseFidxDecode(const Naps& naps, uint64_t image_length, std::vector<Block>* out,
                      std::string* error) {
	size_t sparse_markers = 0;
	for (size_t i = 0; i + 1 < naps.fidx.size(); ++i) {
		if (naps.fidx[i].type == 0x40) {
			++sparse_markers;
		}
	}
	if (sparse_markers == 0) {
		Fail(error, "sparse-fidx layout requires non-sentinel 0x40 fidx markers");
		return false;
	}
	uint64_t declared_end = 0;
	if (!ReadMountEnd(naps, &declared_end)) {
		Fail(error, "sparse-fidx layout requires an exact fidx mount sentinel");
		return false;
	}

	std::vector<Block> blocks;
	if (!SparseFidxWalk(naps, image_length, &blocks, error)) {
		return false;
	}
	if (blocks.empty()) {
		Fail(error, "sparse-fidx walk produced no blocks");
		return false;
	}
	const uint64_t walked_end =
	    blocks.back().uncompressed_offset + blocks.back().uncompressed_length;
	if (declared_end <= walked_end || (declared_end - walked_end) % kUblock256K != 0) {
		Fail(error, "sparse-fidx layout requires whole missing logical pages");
		return false;
	}

	SparseRestoreInput options;
	options.distinct_holes = true;
	return RestoreSparsePagesImpl(naps, std::move(blocks), walked_end, declared_end, options, out,
	                              error);
}

// Normalized comparison of two interpretations: RUN bookkeeping, the encoded
// bytes of zero spans and stored-block cursor details do not affect reads.
Block NormalizeBlock(const std::vector<Block>& blocks, size_t index) {
	Block b = blocks[index];
	if (b.is_alias && (b.source_block < 0 || static_cast<size_t>(b.source_block) >= index ||
	                   blocks[static_cast<size_t>(b.source_block)].uncompressed_length <
	                       b.uncompressed_length)) {
		b.is_alias     = false;
		b.is_zero_hole = true;
	}
	if (b.is_zero_hole) {
		b.compressed_offset = 0;
		b.compressed_length = 0;
		b.even_compressed_length = 0;
		b.is_kraken     = false;
		b.is_alias      = false;
		b.source_block  = -1;
		b.kraken_flags  = 0;
	} else if (!b.is_kraken && !b.is_alias) {
		b.compressed_length = b.uncompressed_length; // stored
	}
	if (!b.is_kraken) {
		b.even_compressed_length = 0;
	}
	return b;
}

bool Equivalent(const std::vector<Block>& left, const std::vector<Block>& right) {
	if (left.size() != right.size()) {
		return false;
	}
	for (size_t i = 0; i < left.size(); ++i) {
		const Block a = NormalizeBlock(left, i);
		const Block b = NormalizeBlock(right, i);
		if (a.compressed_offset != b.compressed_offset ||
		    a.compressed_length != b.compressed_length ||
		    a.even_compressed_length != b.even_compressed_length ||
		    a.uncompressed_offset != b.uncompressed_offset ||
		    a.uncompressed_length != b.uncompressed_length || a.is_kraken != b.is_kraken ||
		    a.is_zero_hole != b.is_zero_hole || a.is_alias != b.is_alias ||
		    a.source_block != b.source_block || a.kraken_flags != b.kraken_flags) {
			return false;
		}
	}
	return true;
}

} // namespace

uint64_t MountSize(const std::vector<Block>& blocks) {
	uint64_t size = 0;
	for (const Block& b: blocks) {
		size = std::max(size, b.uncompressed_offset + b.uncompressed_length);
	}
	return (size + 0xFFFF) & ~0xFFFFULL;
}

bool SelectBlockPlan(const uint8_t* naps, size_t naps_size, uint64_t image_length,
                     std::vector<Block>* blocks, std::string* dialect, std::string* error,
                     const std::function<bool(const std::vector<Block>&)>& probe) {
	if (blocks == nullptr) {
		return false;
	}
	Naps parsed;
	std::string parse_error;
	if (!ParseNaps(naps, naps_size, &parsed, &parse_error)) {
		Fail(error, "NAPS parse failed: " + parse_error);
		return false;
	}

	uint64_t declared_end = 0;
	const bool has_declared_end = ReadMountEnd(parsed, &declared_end);

	std::vector<std::pair<const char*, std::vector<Block>>> candidates;
	std::vector<std::string> diagnostics;

	auto try_dialect = [&](const char* id, auto decode) {
		std::vector<Block> candidate;
		std::string        candidate_error;
		if (!decode(parsed, image_length, &candidate, &candidate_error)) {
			diagnostics.emplace_back(std::string(id) + ": " + candidate_error);
			return;
		}
		if (candidate.empty()) {
			diagnostics.emplace_back(std::string(id) + ": no blocks");
			return;
		}
		const uint64_t end = candidate.back().uncompressed_offset +
		                     candidate.back().uncompressed_length;
		if (has_declared_end && end != declared_end) {
			diagnostics.emplace_back(std::string(id) + ": logical coverage disagrees with the "
			                                              "NAPS fidx mount end");
			return;
		}
		candidates.emplace_back(id, std::move(candidate));
	};

	// Established dialects, in order.
	try_dialect("compatible-coffset-v1",
	            [](const Naps& n, uint64_t len, std::vector<Block>* out, std::string* err) {
		            return WalkBlocksCore(n, len, false, out, err);
	            });
	try_dialect("native-span-v1",
	            [](const Naps& n, uint64_t len, std::vector<Block>* out, std::string* err) {
		            return WalkBlocksCore(n, len, true, out, err);
	            });
	try_dialect("indexed-coffset-v1",
	            [](const Naps& n, uint64_t len, std::vector<Block>* out, std::string* err) {
		            std::vector<Block> core;
		            if (!WalkBlocksCore(n, len, false, &core, err)) {
			            return false;
		            }
		            return IndexedRestore(n, std::move(core), out, err);
	            });

	// Last-resort dialects, only when every established dialect declined.
	if (candidates.empty()) {
		try_dialect("sparse-fidx", SparseFidxDecode);
	}

	if (candidates.empty()) {
		std::string joined;
		for (const auto& d: diagnostics) {
			joined += (joined.empty() ? "" : " | ") + d;
		}
		Fail(error, "no supported NAPS interpretation. " + joined);
		return false;
	}

	// Disambiguate differing interpretations with the caller's probe.
	bool ambiguous = false;
	for (size_t i = 1; i < candidates.size(); ++i) {
		if (!Equivalent(candidates[0].second, candidates[i].second)) {
			ambiguous = true;
			break;
		}
	}
	if (ambiguous) {
		if (!probe) {
			Fail(error, "ambiguous NAPS interpretations require a PFS metadata probe");
			return false;
		}
		for (size_t i = candidates.size(); i-- > 0;) {
			if (!probe(candidates[i].second)) {
				diagnostics.emplace_back(std::string(candidates[i].first) +
				                         ": PFS probe rejected the interpretation");
				candidates.erase(candidates.begin() + static_cast<std::ptrdiff_t>(i));
			}
		}
		for (size_t i = 1; i < candidates.size(); ++i) {
			if (!Equivalent(candidates[0].second, candidates[i].second)) {
				Fail(error, "ambiguous NAPS interpretations: incompatible maps both passed "
				             "the PFS metadata probe");
				return false;
			}
		}
		if (candidates.empty()) {
			std::string joined;
			for (const auto& d: diagnostics) {
				joined += (joined.empty() ? "" : " | ") + d;
			}
			Fail(error, "no NAPS interpretation passed the PFS metadata probe. " + joined);
			return false;
		}
	}

	if (dialect != nullptr) {
		*dialect = candidates[0].first;
	}
	*blocks = std::move(candidates[0].second);
	return true;
}

namespace {

bool DecodeBlockImpl(const std::vector<Block>& blocks, size_t index,
                     const InnerImageReader& read, uint64_t image_length, void* dst, int depth,
                     std::string* error) {
	if (index >= blocks.size() || depth > 32) {
		Fail(error, "NAPS dedup alias chain is too deep or invalid");
		return false;
	}
	const Block& b = blocks[index];
	auto*    out   = static_cast<uint8_t*>(dst);
	const uint32_t length = b.uncompressed_length;
	if (length == 0 || b.is_zero_hole) {
		std::memset(out, 0, length);
		return true;
	}

	if (b.is_alias) {
		if (b.source_block < 0 || static_cast<size_t>(b.source_block) >= blocks.size()) {
			std::memset(out, 0, length);
			return true; // legacy sparse alias with no materialized source
		}
		const Block& source = blocks[static_cast<size_t>(b.source_block)];
		const uint32_t copy = std::min(length, source.uncompressed_length);
		if (copy == 0) {
			std::memset(out, 0, length);
			return true;
		}
		std::vector<uint8_t> decoded(copy);
		if (!DecodeBlockImpl(blocks, static_cast<size_t>(b.source_block), read, image_length,
		                     decoded.data(), depth + 1, error)) {
			return false;
		}
		std::memcpy(out, decoded.data(), copy);
		std::memset(out + copy, 0, length - copy);
		return true;
	}

	if (!b.is_kraken) {
		// Stored (raw) block.
		if (b.compressed_length < length || b.compressed_offset + length > image_length) {
			Fail(error, "stored NAPS block reads outside pfs_image.dat");
			return false;
		}
		if (read(b.compressed_offset, length, out) != length) {
			Fail(error, "stored NAPS block short read");
			return false;
		}
		return true;
	}

	if (b.compressed_length == 0 || b.compressed_offset + b.compressed_length > image_length) {
		Fail(error, "Kraken NAPS block has an invalid source range");
		return false;
	}
	std::vector<uint8_t> compressed(b.compressed_length);
	if (read(b.compressed_offset, b.compressed_length, compressed.data()) != b.compressed_length) {
		Fail(error, "Kraken NAPS block short read");
		return false;
	}
	const int32_t first_chunk_comp =
	    length > static_cast<uint32_t>(PkgKraken::kChunkSize)
	        ? static_cast<int32_t>(b.even_compressed_length)
	        : 0;
	const auto status =
	    PkgKraken::DecodeBlock(compressed.data(), compressed.size(), b.kraken_flags,
	                           first_chunk_comp, out, length);
	if (status != PkgKraken::DecodeStatus::Success) {
		Fail(error, "Kraken decode failed for the NAPS block at logical 0x" +
		                std::to_string(b.uncompressed_offset));
		return false;
	}
	return true;
}

} // namespace

bool DecodeBlock(const std::vector<Block>& blocks, size_t index, const InnerImageReader& read,
                 uint64_t image_length, void* dst, std::string* error) {
	return DecodeBlockImpl(blocks, index, read, image_length, dst, 0, error);
}

NapsMountSource::NapsMountSource(std::vector<Block> blocks, InnerImageReader read,
                                 uint64_t image_length)
    : m_blocks(std::move(blocks)), m_read(std::move(read)), m_image_length(image_length) {
	uint64_t covered = 0;
	for (const Block& b: m_blocks) {
		covered = std::max(covered, b.uncompressed_offset + b.uncompressed_length);
	}
	m_covered_end = covered;
	m_size        = (covered + 0xFFFF) & ~0xFFFFULL;
}

uint64_t NapsMountSource::Size() const {
	return m_size;
}

bool NapsMountSource::GetBlock(size_t index, std::vector<uint8_t>* out) const {
	{
		std::lock_guard lock(m_mutex);
		if (m_cache_index >= 0 && static_cast<size_t>(m_cache_index) == index) {
			*out = m_cache; // deliberate copy: the cache stays owned by the source
			return true;
		}
		if (m_decode_budget != 0 && m_decoded_total >= m_decode_budget) {
			return false; // probe budget exhausted: interpretation rejected
		}
	}

	std::vector<uint8_t> decoded(m_blocks[index].uncompressed_length);
	std::string error;
	if (!DecodeBlock(m_blocks, index, m_read, m_image_length, decoded.data(), &error)) {
		return false;
	}

	{
		std::lock_guard lock(m_mutex);
		m_cache_index = static_cast<int64_t>(index);
		m_cache       = decoded;
		m_decoded_total += decoded.size();
	}
	*out = std::move(decoded);
	return true;
}

uint64_t NapsMountSource::Read(uint64_t offset, uint32_t size, void* data) {
	if (offset >= m_size || size == 0) {
		return 0;
	}
	const uint64_t wanted = std::min<uint64_t>(size, m_size - offset);

	// The mount tail between the covered blocks and the 64 KiB-aligned size
	// reads as zeros, as do holes.
	auto*    out    = static_cast<uint8_t*>(data);
	uint64_t done   = 0;
	size_t   index  = 0;
	while (done < wanted && offset + done < m_covered_end) {
		// Find the block covering `position` (blocks are sorted and contiguous).
		const uint64_t position = offset + done;
		size_t lo = 0;
		size_t hi = m_blocks.size();
		bool   found = false;
		while (lo < hi) {
			const size_t mid = lo + (hi - lo) / 2;
			const Block& b   = m_blocks[mid];
			if (position < b.uncompressed_offset) {
				hi = mid;
			} else if (position >= b.uncompressed_offset + b.uncompressed_length) {
				lo = mid + 1;
			} else {
				index  = mid;
				found  = true;
				break;
			}
		}
		if (!found) {
			return done; // not covered: a malformed plan, fail the read
		}

		const Block& b      = m_blocks[index];
		const uint32_t within = static_cast<uint32_t>(position - b.uncompressed_offset);
		const uint32_t take =
		    std::min<uint32_t>(b.uncompressed_length - within,
		                       static_cast<uint32_t>(wanted - done));
		if (b.is_zero_hole) {
			std::memset(out + done, 0, take);
			done += take;
			continue;
		}
		std::vector<uint8_t> decoded;
		if (!GetBlock(index, &decoded)) {
			return done;
		}
		std::memcpy(out + done, decoded.data() + within, take);
		done += take;
	}

	// Zero-fill the aligned tail past the covered region.
	if (done < wanted) {
		std::memset(out + done, 0, static_cast<size_t>(wanted - done));
		done = wanted;
	}
	return wanted;
}

} // namespace Common::PkgNaps
