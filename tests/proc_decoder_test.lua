-- Run the proc decoder against mocked slots, inside the sandbox's restrictions (no string pattern functions), counting VM instructions.
--   lua proc_decoder_test.lua [small|burst]
string.gsub, string.find, string.match, string.gmatch = nil, nil, nil, nil   -- removed by shirudo's decoder sandbox
local mode = arg[1] or "small"
local function slot_from(fields, strings)
	local s = {}
	function s:u32(off) return fields[off] or 0 end
	function s:u64(off) return tostring(fields[off] or 0) end
	function s:cstring(off, len) return strings[off] or "" end
	return s
end
shirudo = {
	u64_sub = function(a, b) return tostring(tonumber(a) - tonumber(b)) end,
	page_slots = function(page, size) return page.slots end,
}
dofile("../upatches/kernel-obs-lineage/decoders/proc.lua")

local hdr = slot_from({ [32] = 1000000, [40] = 500000, [48] = 3, [52] = 0, [56] = 0, [28] = 0 }, {})
local function rec(kind, pid, extra, strs)
	local f = { [4] = 1, [8] = kind, [12] = pid, [16] = 900000, [24] = 800000, [80] = 100, [32] = 700000, [84] = 100, [40] = 700000,
		    [88] = 100, [48] = 700000, [92] = 100, [56] = 700000, [96] = 1, [100] = 34816 * 32, [104] = 1000, [108] = 0, [112] = 1000,
		    [116] = 0, [120] = 0, [124] = 259, [64] = 4242, [72] = 8123 }
	for k, v in pairs(extra or {}) do f[k] = v end
	return slot_from(f, strs or {})
end
local function j(v)
	local t = type(v)
	if t == "string" then
		local o = {}
		for i = 1, #v do
			local b = v:byte(i)
			o[#o + 1] = (b < 32 or b > 126 or b == 34 or b == 92) and string.format("\\u%04x", b) or string.char(b)
		end
		return '"' .. table.concat(o) .. '"'
	elseif t == "table" then
		local p = {}
		for k, x in pairs(v) do p[#p + 1] = '"' .. k .. '":' .. j(x) end
		return "{" .. table.concat(p, ",") .. "}"
	end
	return tostring(v)
end

local slots = { hdr }
local nasty = 'sh\31-c\31echo "q" \\ back\31caf\xc3\xa9\31tab\tend'
if mode == "small" then
	slots[#slots + 1] = rec(1, 4242, {}, { [128] = "bash", [144] = "sshd", [160] = "sshd", [176] = "sshd", [192] = "/usr/bin/bash", [288] = nasty })
	slots[#slots + 1] = rec(1, 4300, { [84] = 4300, [40] = 800000 }, { [128] = "self-session", [192] = "/bin/x", [288] = "x\31y" })
	slots[#slots + 1] = rec(2, 4242, { [120] = 3 * 256 }, { [128] = "bash" })
else
	for i = 1, 800 do
		slots[#slots + 1] = rec(1, 5000 + i, {}, { [128] = "true", [144] = "bash", [160] = "bash", [176] = "sshd", [192] = "/usr/bin/true", [288] = "/bin/true\31loss-test-" .. i })
		slots[#slots + 1] = rec(2, 5000 + i, {}, { [128] = "true" })
	end
end
local count = 0
debug.sethook(function() count = count + 1000 end, "", 1000)
local out = decode({ upatch = "kernel-obs-lineage", map = "proc", timeUnixNano = "1000000", data = { pages = { { slots = slots } } } })
debug.sethook()
print("STATS instr~" .. count .. " records=" .. #out.records .. " dropped=" .. (out.interval.dropped or 0))
for _, r in ipairs(out.records) do print("REC " .. j(r)) end
