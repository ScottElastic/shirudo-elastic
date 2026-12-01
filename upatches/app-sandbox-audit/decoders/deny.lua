-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo
--
-- Decodes the deny table of app-sandbox-audit: one record per refused operation, repeats counted.  No string pattern functions: the
-- decoder sandbox removes them.

local RECORD = 256
local OPS = { [1] = "exec", [2] = "connect", [3] = "sendmsg", [4] = "socket", [5] = "create", [6] = "rename", [7] = "write" }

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

local function ipv4(slot, off)
	return string.format("%d.%d.%d.%d", slot:u8(off), slot:u8(off + 1), slot:u8(off + 2), slot:u8(off + 3))
end

local function ipv6(slot, off)
	local g = {}
	for i = 0, 7 do
		g[#g + 1] = string.format("%02x%02x", slot:u8(off + 2 * i), slot:u8(off + 2 * i + 1))
	end
	return table.concat(g, ":")
end

local function record(input, hdr, slot)
	local op = slot:u32(16)
	local family = slot:u32(24)
	local r = {
		sandboxes = slot:u64(8),
		op = OPS[op] or op,
		pid = slot:u32(20),
		count = slot:u64(32),
		first_seen_unix_nano = unix_nano(input, hdr, slot:u64(40)),
		last_seen_unix_nano = unix_nano(input, hdr, slot:u64(48)),
		cgroup_id = slot:u64(56),
		executable = { dev = slot:u32(80), ino = slot:u64(64) },
		uid = slot:u32(72),
		ppid = slot:u32(76),
		comm = slot:cstring(88, 16),
	}
	if op == 1 then
		r.path = slot:cstring(104, 64)
	elseif op == 2 or op == 3 then
		r.family = family
		r.port = slot:u32(28)
		if family == 2 then
			r.address = ipv4(slot, 104)
		elseif family == 10 then
			r.address = ipv6(slot, 104)
		end
	elseif op == 4 then
		r.family = family
		r.socket_type = slot:u32(28)
	else
		r.name = slot:cstring(104, 32)
		r.parent = slot:cstring(136, 32)
	end
	return r
end

function decode(input)
	local records, summary = {}, nil
	for _, page in ipairs(input.data.pages) do
		local slots = shirudo.page_slots(page, RECORD)
		local hdr = slots[1] and header(slots[1])
		if hdr then
			summary = summary or interval(input, hdr)
			for i = 2, #slots do
				if slots[i]:u32(4) % 2 == 1 then
					records[#records + 1] = record(input, hdr, slots[i])
				end
			end
		end
	end
	return {
		schema = 1,
		upatch = input.upatch,
		map = input.map,
		interval = summary,
		records = records,
	}
end
