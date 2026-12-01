-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

local RECORD = 512
local KINDS = { [1] = "exec", [2] = "exit" }
local ENTRY = { [0] = "unknown", [1] = "sshd", [2] = "login", [3] = "init" }

local function header(slot)
	return {
		boot_now_ns = slot:u64(32),
		since_ns = slot:u64(40),
		used = slot:u32(48),
		overflow = slot:u32(52),
		lost = slot:u32(56),
		peek = slot:u32(28) % 2 == 1,
	}
end

local function unix_nano(input, hdr, ts)
	if ts == "0" then
		return nil
	end
	return shirudo.u64_sub(input.timeUnixNano,
		shirudo.u64_sub(hdr.boot_now_ns, ts))
end

local function interval(input, hdr)
	return {
		since_unix_nano = unix_nano(input, hdr, hdr.since_ns),
		used = hdr.used,
		overflow = hdr.overflow,
		lost = hdr.lost,
		peek = hdr.peek,
	}
end

-- Two limits shape this decoder.  A snapshot over map_export.log_record_max_bytes (1 MiB) is refused whole (E2BIG) and its interval
-- is lost; and the decoder sandbox allows 1,000,000 Lua VM instructions per snapshot and raises an error, which also drops the
-- snapshot, past that.  So records omit what is empty or zero (a pruned exec record is ~1.4 KB in OTLP, an exit ~1.1 KB), the
-- decoder stops at a byte budget and at a record count that keeps it inside the instruction limit, and when it must drop
-- records it drops exits first and says how many in interval.dropped.
local BUDGET = 960000		-- bytes of OTLP JSON, a margin under the 1 MiB limit
local MAX_RECORDS = 1100	-- about 650 VM instructions per record (measured with a mock): well under 1,000,000 with the scan of the slots

local function str(v)
	if v == nil or v == "" then
		return nil
	end
	return v
end

local function num(v)
	if v == nil or v == 0 or v == "0" then
		return nil
	end
	return v
end

-- Estimated OTLP size of a pruned record, flat and checked before the record is built (building the ones that will not fit would
-- spend the instructions for nothing).  Measured on real records: an exec is ~1,250 bytes plus its strings (at most ~1,580), an exit ~900.
local EST_EXEC, EST_EXIT = 1500, 980

local function who(pid, start, comm, extra)
	if pid == 0 then
		return nil
	end
	local t = { pid = pid, start_unix_nano = start, comm = str(comm) }
	if extra then
		for k, x in pairs(extra) do
			t[k] = x
		end
	end
	return t
end

local function record(input, hdr, slot)
	local flags = slot:u32(116)
	local kind = KINDS[slot:u32(8)] or slot:u32(8)
	local pid = slot:u32(12)
	local start = unix_nano(input, hdr, slot:u64(24))
	local r = {
		kind = kind,
		pid = pid,
		time_unix_nano = unix_nano(input, hdr, slot:u64(16)),
		start_unix_nano = start,
		parent = who(slot:u32(80), unix_nano(input, hdr, slot:u64(32)), slot:cstring(144, 16)),
		uid = slot:u32(104),
		euid = slot:u32(108),
		gid = num(slot:u32(112)),
		comm = str(slot:cstring(128, 16)),
		session_unknown = flags % 2 == 1 or nil,
		group_unknown = math.floor(flags / 2) % 2 == 1 or nil,
		args_truncated = math.floor(flags / 4) % 2 == 1 or nil,
		walk_cut = math.floor(flags / 8) % 2 == 1 or nil,
	}
	-- a session or group leader that is the process itself is left out: the consumer reads absence as "itself"
	local sid, sstart = slot:u32(84), unix_nano(input, hdr, slot:u64(40))
	if sid ~= pid or sstart ~= start then
		r.session = who(sid, sstart, slot:cstring(160, 16))
	end
	local pgid, gstart = slot:u32(88), unix_nano(input, hdr, slot:u64(48))
	if pgid ~= 0 and (pgid ~= pid or gstart ~= start) then
		r.group = { pid = pgid, start_unix_nano = gstart }
	end
	local epid = slot:u32(92)
	if epid ~= 0 then
		r.entry = { pid = epid, start_unix_nano = unix_nano(input, hdr, slot:u64(56)), type = ENTRY[slot:u32(96)] or "unknown",
			    comm = str(slot:cstring(176, 16)) }
	end
	if kind == "exec" then
		r.tty = num(slot:u32(100))
		r.executable = { dev = slot:u32(124), ino = slot:u64(64) }
		r.cgroup_id = slot:u64(72)
		r.file = str(slot:cstring(192, 96))
		r.args = str(slot:cstring(288, 128))
	else
		r.exit_code = num(slot:u32(120))
	end
	return r
end

function decode(input)
	local execs, exits, summary = {}, {}, nil
	-- pass 1: only the kind of each slot, which is cheap; records are built in priority order below
	for _, page in ipairs(input.data.pages) do
		local slots = shirudo.page_slots(page, RECORD)
		local hdr = slots[1] and header(slots[1])
		if hdr then
			summary = summary or interval(input, hdr)
			for i = 2, #slots do
				local sl = slots[i]
				if sl:u32(4) % 2 == 1 then
					local list = sl:u32(8) == 1 and execs or exits
					list[#list + 1] = sl
					list[#list + 1] = hdr
				end
			end
		end
	end
	local records, spent, dropped = {}, 0, 0
	for _, list in ipairs({ execs, exits }) do
		local est = list == execs and EST_EXEC or EST_EXIT
		for i = 1, #list, 2 do
			if #records >= MAX_RECORDS or spent + est > BUDGET then
				dropped = dropped + 1
			else
				records[#records + 1] = record(input, list[i + 1], list[i])
				spent = spent + est
			end
		end
	end
	if summary and dropped > 0 then
		summary.dropped = dropped
	end
	return {
		schema = 1,
		upatch = input.upatch,
		map = input.map,
		interval = summary,
		records = records,
	}
end
