-- UL EV1 Validator Sniff — what a reader does to the emulated Ultralight, in plain words.
--
-- Observe only: every chameleon.* call below is read tier; nothing is written to the
-- device, emulator slots, saved cards or GUI settings, and the device mode is never
-- touched. The device must already be in emulator mode with an Ultralight slot active.
-- The plugin hooks the *running* tag emulation (device.hf14aSniff) for N seconds while
-- the validator/phone talks to the Chameleon, decodes the capture (parity, CRC_A,
-- commands), diffs the slot pages before/after and shows a report you copy from a
-- pre-filled text field (plugins cannot write files).

local ui = chameleon.ui
local device = chameleon.device
local slots = chameleon.slots
local ultralight = chameleon.ultralight

-- Run fn(...) under pcall; returns its first result or `fallback`.
local function attempt(fn, fallback, ...)
  local ok, value = pcall(fn, ...)
  if ok and value ~= nil then return value end
  return fallback
end

-- Pre-flight -------------------------------------------------------------------

if not device.connected() then
  ui.warning("Connect a Chameleon Ultra in normal (non-DFU) mode first.")
  return
end

if attempt(device.isReaderDeviceMode, false) then
  ui.warning("Reader mode: the Chameleon is the reader, not the card.\n" ..
    "Switch to emulator mode in the GUI, select an Ultralight slot, then run again.")
  return
end

local slot = slots.getActiveSlot()
local types = attempt(slots.getSlotTagTypes, {})
local hf = (types[slot + 1] and types[slot + 1].hf) or "?"
if hf ~= "ultralight11" and hf ~= "ultralight21" then
  local go = ui.input(string.format("Active slot %d is %s, not Ultralight EV1 (ultralight11/21).\nSniff it anyway?",
    slot, tostring(hf)), { type = "boolean", default = false })
  if not go then return end
end

local config = attempt(ultralight.mf0NtagGetEmulatorConfig, nil)
local function configLine()
  if type(config) ~= "table" then return "Emulator config: unavailable" end
  -- isGen1a / isAntiColl are constants in the GUI bridge, so they are not shown.
  return string.format("Emulator config: write mode %s, password detection %s, UID magic (gen2) %s",
    tostring(config.writeMode), config.isDetectionEnabled and "on" or "off",
    config.isGen2 and "on" or "off")
end

-- Page count comes from the device (active slot type). The emulator page read has no
-- bounds check in the firmware, so never ask for more than the device reported and
-- insist on exactly pageCount*4 bytes back.
local pageCount = attempt(ultralight.mf0EmulatorGetPageCount, nil)
if type(pageCount) ~= "number" or pageCount ~= math.floor(pageCount) or pageCount < 1 or pageCount > 255 then
  pageCount = nil
end

local function snapshot()
  if not pageCount then return nil end
  local ok, bytes = pcall(ultralight.mf0EmulatorReadPages, 0, pageCount)
  if not ok or type(bytes) ~= "table" or #bytes ~= pageCount * 4 then return nil end
  local pages = {}
  for p = 0, pageCount - 1 do
    pages[p] = { bytes[p * 4 + 1] or 0, bytes[p * 4 + 2] or 0, bytes[p * 4 + 3] or 0, bytes[p * 4 + 4] or 0 }
  end
  return pages
end

local before = snapshot()

-- Context (only labels the log) --------------------------------------------------
-- Two menus before the duration prompt: where the validation happens and what kind
-- of trip it is, so the copied report is tagged without editing it on the phone.
local where = ui.input("Where is this validation?", { type = "choice", choices = { "Metro", "Bus" }, default = "Metro" })
if where == nil then return end
local trip = ui.input("What kind of trip is it?", { type = "choice",
  choices = { "Normal", "Correspondance (transfer)" }, default = "Normal" })
if trip == nil then return end

-- Duration ---------------------------------------------------------------------

local answer = ui.input("How long should the sniff run, in seconds (1-30)?\n" ..
  "Start the validator right after pressing OK.", { type = "number", default = 15 })
if answer == nil then return end
local seconds = math.floor(tonumber(answer) or 15)
if seconds < 1 then seconds = 1 elseif seconds > 30 then seconds = 30 end

-- Sniff ------------------------------------------------------------------------

-- Empty capture arrives as an empty table (the GUI maps STATUS_HF_TAG_NO to it);
-- anything else that goes wrong arrives here as a string error.
local ok, capture = pcall(device.hf14aSniff, seconds * 1000)
if not ok then
  ui.info("Sniff failed: " .. tostring(capture))
  return
end
if type(capture) ~= "table" or #capture == 0 then
  ui.info(string.format("No reader activity captured during %d s.\n" ..
    "Hold the validator or phone against the Chameleon and run again.", seconds))
  return
end

-- Decode helpers ---------------------------------------------------------------

local function hex(t, from, to)
  from = from or 1
  to = to or #t
  local parts = {}
  for i = from, to do parts[#parts + 1] = string.format("%02X", t[i] or 0) end
  return table.concat(parts, " ")
end

-- CRC_A the way the firmware computes it (crc_utils.c): poly 0x1021 reflected,
-- init 0x6363, result low byte first. Returns lo, hi over t[1..last].
local function crcA(t, last)
  local crc = 0x6363
  for i = 1, last do
    crc = crc ~ (t[i] or 0)
    for _ = 1, 8 do
      if (crc & 1) == 1 then crc = (crc >> 1) ~ 0x8408 else crc = crc >> 1 end
    end
  end
  return crc & 0xFF, crc >> 8
end

-- Reader->card frames carry an odd parity bit after every byte (9 bits per byte,
-- LSB first). Returns the data bytes and the number of bad parity bits.
local function stripParity(raw, bits)
  local count = bits // 9
  local data, bad = {}, 0
  local acc, n, pos = 0, 0, 1
  local function nextBit()
    if n == 0 then acc = raw[pos] or 0; pos = pos + 1; n = 8 end
    local bit = acc & 1
    acc = acc >> 1
    n = n - 1
    return bit
  end
  for _ = 1, count do
    local value, ones = 0, 0
    for b = 0, 7 do
      if nextBit() == 1 then value = value | (1 << b); ones = ones + 1 end
    end
    local parity = nextBit()
    if (ones + parity) % 2 == 0 then bad = bad + 1 end
    data[#data + 1] = value
  end
  return data, bad
end

-- Parse the stream: [hdr_be16][raw...] ; hdr bit 15 = card->reader, bits 0-14 = bit count.
local frames, truncated, bufferFull, i, n = {}, false, false, 1, #capture
while i + 1 <= n do
  local hdr = capture[i] * 256 + capture[i + 1]
  i = i + 2
  local bits = hdr & 0x7FFF
  if bits == 0 then break end -- stream end marker (GUI parser convention)
  local tx = (hdr & 0x8000) ~= 0
  local len = (bits + 7) // 8
  if i + len - 1 > n then truncated = true; break end
  local raw = {}
  for k = 0, len - 1 do raw[k + 1] = capture[i + k] end
  i = i + len
  local f = { tx = tx, bits = bits, data = raw, badParity = 0 }
  if not tx and bits >= 9 and bits % 9 == 0 then
    f.data, f.badParity = stripParity(raw, bits)
  elseif bits < 8 and raw[1] then
    f.data = { raw[1] & ((1 << bits) - 1) }
  end
  frames[#frames + 1] = f
end
if i <= n then truncated = true end
if #capture >= 3800 then bufferFull = true end -- firmware buffer full: later frames were dropped

if #frames == 0 then
  ui.info(string.format("Captured %d bytes but no decodable frame.", #capture))
  return
end

-- Card->reader CRC: the radio appends the response CRC, so it may be missing from the
-- capture. "not captured" = frame length equals a known response without its 2 CRC bytes.
local CARD_LEN_WITHOUT_CRC = { [1] = true, [2] = true, [3] = true, [5] = true, [8] = true, [16] = true, [32] = true }
local function crcStatus(f)
  local d = f.data
  if f.tx and f.bits == 16 and #d == 2 then return "none" end   -- ATQA never carries a CRC
  if f.tx and f.bits == 40 and #d == 5 then return "none" end   -- UID/BCC in the cascade
  if #d < 3 then
    if f.tx and f.bits >= 8 then return "not captured" end
    return "none"
  end
  local lo, hi = crcA(d, #d - 2)
  if d[#d - 1] == lo and d[#d] == hi then return "ok" end
  if f.tx and CARD_LEN_WITHOUT_CRC[#d] then return "not captured" end
  return "bad"
end

local NAK_WHY = { [0x00] = "invalid operation", [0x01] = "CRC or parity error",
  [0x04] = "invalid counter", [0x05] = "auth or EEPROM error" }

-- Reader command -> kind (for pairing) + text
local function describeReader(f)
  local d = f.data
  local b0 = d[1] or 0
  if f.bits == 7 then
    if b0 == 0x26 then return "REQA", "reqa" end
    if b0 == 0x52 then return "WUPA", "wupa" end
    return "short frame", "other"
  end
  if #d < 2 then return "malformed frame", "malformed" end
  local page = d[2] or 0
  local cascade = { [0x93] = 1, [0x95] = 2, [0x97] = 3 }
  if cascade[b0] then
    local lvl = cascade[b0]
    if d[2] == 0x20 then return string.format("ANTICOLL CL%d", lvl), string.format("ANTICOLL CL%d", lvl) end
    if d[2] == 0x70 then
      return string.format("SELECT CL%d UID %s", lvl, hex(d, 3, #d - 2)), string.format("SELECT CL%d", lvl)
    end
    return string.format("cascade CL%d %s", lvl, hex(d, 2, #d)), "other"
  end
  if b0 == 0x50 then return "HALT", "HALT" end
  if b0 == 0xE0 then return "RATS", "RATS" end
  if b0 == 0x60 then return "GET_VERSION", "version" end
  if b0 == 0x30 then return string.format("READ page %02X", page), "read" end
  if b0 == 0x3A then return string.format("FAST_READ pages %02X-%02X", page, d[3] or 0), "fastread" end
  if b0 == 0xA2 then return string.format("WRITE page %02X <= %s", page, hex(d, 3, #d - 2)), "write" end
  if b0 == 0xA0 then return string.format("COMPAT_WRITE page %02X <= %s", page, hex(d, 3, #d - 2)), "compat" end
  if b0 == 0x39 then return string.format("READ_CNT page %02X", page), "cnt" end
  if b0 == 0xA5 then return string.format("INCR_CNT page %02X", page), "incr" end
  if b0 == 0x1B then return string.format("PWD_AUTH password %s", hex(d, 2, #d - 2)), "auth" end
  if b0 == 0x3C then return "READ_SIG", "sig" end
  if b0 == 0x3E then return string.format("CHECK_TEARING page %02X", page), "tear" end
  if b0 == 0x4B then return "VCSL", "vcsl" end
  if b0 == 0x1A then return "ULC AUTH part 1", "ulcauth" end
  if b0 == 0xAF then return "ULC AUTH part 2", "ulcauth" end
  if b0 == 0x6A then
    -- Apple Enhanced Contactless Polling: proprietary frame a transit reader (e.g. a Conduent
    -- validator) sends between polling frames so Apple devices can pre-select a pass
    -- (6A ver cfg type subtype [TCI 3 B][extra] CRC_A). Not emitted by phones for this type.
    local ver, cfg, ty, sub = d[2], d[3], d[4], d[5]
    if ver == 0x02 and cfg and ty and sub and #d >= 10 then
      local len = cfg & 0x0F
      local typeName = ({ [0x01] = "Transit", [0x02] = "Access", [0x03] = "Identity", [0x05] = "AirDrop" })[ty] or "?"
      local extra = (len > 3 and #d >= 11) and (", data " .. hex(d, 9, math.min(#d - 2, 8 + len))) or ""
      return string.format("Apple ECP v2: type %02X (%s), subtype %02X, TCI %s%s", ty, typeName, sub,
        hex(d, 6, 8), extra), "ecp"
    end
    return "Apple ECP " .. hex(d, 2, #d - 2), "ecp"
  end
  return "unknown command " .. hex(d, 1, #d - 2), "unknown"
end

-- Card response text, paired with the preceding reader command
local function describeCard(f, prev, crc)
  local d = f.data
  if f.bits == 4 then
    local v = d[1] or 0
    if v == 0x0A then return "ACK", "ack" end
    local why = NAK_WHY[v]
    if why then return "NAK (" .. why .. ")", "nak" end
    return string.format("NAK 0x%X", v), "nak"
  end
  local kind = prev and prev.kind or nil
  if f.bits == 16 and #d == 2 and (kind == nil or kind == "reqa" or kind == "wupa") then
    return "ATQA " .. hex(d), "atqa"
  end
  if f.bits == 40 and #d == 5 then return "UID/BCC " .. hex(d), "uid" end
  local body = (crc == "ok" or crc == "bad") and #d - 2 or #d
  if body < 1 then body = #d end
  if kind and kind:match("^SELECT") and #d >= 1 and #d <= 4 then return "SAK " .. hex(d, 1, math.min(body, 2)), "sak" end
  if kind == "version" then return "version info " .. hex(d, 1, math.min(body, 8)), "version" end
  if kind == "read" or kind == "fastread" then
    return string.format("page data (%d B) %s", body, hex(d, 1, body)), "data"
  end
  if kind == "auth" then
    if body <= 2 then return "PACK " .. hex(d, 1, body), "pack" end
    return "auth response " .. hex(d, 1, body), "data"
  end
  if kind == "tear" then return "tearing flag " .. hex(d, 1, math.min(body, 1)), "flag" end
  if kind == "cnt" then return "counter " .. hex(d, 1, math.min(body, 3)), "data" end
  if kind == "sig" then return "signature " .. hex(d, 1, body), "data" end
  if kind == "ulcauth" then return "auth response " .. hex(d, 1, body), "data" end
  if f.bits == 8 and #d == 1 then return string.format("SAK %02X", d[1]), "sak" end
  if f.bits == 16 and #d == 2 then return "ATQA " .. hex(d), "atqa" end
  local shown = hex(d, 1, math.min(#d, 16)) .. (#d > 16 and " ..." or "")
  return string.format("%s (%d B)", shown, #d), "data"
end

-- Transcript + counters ----------------------------------------------------------

local ORDER = { "REQA", "WUPA", "ANTICOLL CL1", "ANTICOLL CL2", "ANTICOLL CL3", "SELECT CL1", "SELECT CL2",
  "SELECT CL3", "HALT", "RATS", "GET_VERSION", "READ", "FAST_READ", "WRITE", "COMPAT_WRITE", "READ_CNT",
  "INCR_CNT", "PWD_AUTH", "READ_SIG", "CHECK_TEARING", "VCSL", "ULC AUTH", "Apple ECP", "unknown", "malformed", "other" }
local counts = {}
for _, name in ipairs(ORDER) do counts[name] = 0 end
-- pairing kind -> summary name
local KIND_LABEL = { ["ANTICOLL CL1"] = "ANTICOLL CL1", ["ANTICOLL CL2"] = "ANTICOLL CL2", ["ANTICOLL CL3"] = "ANTICOLL CL3",
  ["SELECT CL1"] = "SELECT CL1", ["SELECT CL2"] = "SELECT CL2", ["SELECT CL3"] = "SELECT CL3", HALT = "HALT", RATS = "RATS",
  reqa = "REQA", wupa = "WUPA", version = "GET_VERSION", read = "READ", fastread = "FAST_READ", write = "WRITE",
  compat = "COMPAT_WRITE", cnt = "READ_CNT", incr = "INCR_CNT", auth = "PWD_AUTH", sig = "READ_SIG",
  tear = "CHECK_TEARING", vcsl = "VCSL", ulcauth = "ULC AUTH", ecp = "Apple ECP", unknown = "unknown", malformed = "malformed" }
local pagesRead, pagesWritten, auths = {}, {}, {}
local ack, nak, crcOk, crcBad, crcNone, crcNotCaptured, parityBad = 0, 0, 0, 0, 0, 0, 0

local function addOnce(list, v)
  for _, x in ipairs(list) do if x == v then return end end
  list[#list + 1] = v
end

local lines, prev = {}, nil
for idx, f in ipairs(frames) do
  local crc = crcStatus(f)
  if crc == "ok" then crcOk = crcOk + 1 elseif crc == "bad" then crcBad = crcBad + 1
  elseif crc == "not captured" then crcNotCaptured = crcNotCaptured + 1 else crcNone = crcNone + 1 end
  parityBad = parityBad + f.badParity
  local desc, kind
  if f.tx then
    desc, kind = describeCard(f, prev, crc)
    if kind == "ack" then ack = ack + 1 elseif kind == "nak" then nak = nak + 1 end
    if prev and prev.kind == "auth" then
      auths[#auths + 1] = string.format("%s -> %s", prev.label, desc)
    end
  else
    desc, kind = describeReader(f)
    counts[KIND_LABEL[kind] or "other"] = counts[KIND_LABEL[kind] or "other"] + 1
    prev = { kind = kind, label = desc }
    local d = f.data
    if kind == "read" then addOnce(pagesRead, string.format("%02X", d[2] or 0))
    elseif kind == "fastread" then addOnce(pagesRead, string.format("%02X-%02X", d[2] or 0, d[3] or 0))
    elseif kind == "write" or kind == "compat" then
      addOnce(pagesWritten, string.format("page %02X <= %s", d[2] or 0, hex(d, 3, #d - 2)))
    end
  end
  local flags = {}
  if crc ~= "none" then flags[#flags + 1] = "CRC " .. crc end
  if f.badParity > 0 then flags[#flags + 1] = string.format("parity bad x%d", f.badParity) end
  local text = hex(f.data)
  if f.bits < 8 then text = string.format("%s (%d bits)", text, f.bits) end
  lines[#lines + 1] = string.format("#%02d %s %-32s %s| %s", idx, f.tx and "C->R" or "R->C", text,
    #flags > 0 and ("[" .. table.concat(flags, ", ") .. "] ") or "", desc)
end

-- Page diff -----------------------------------------------------------------------

local after = snapshot()
local diff = {}
if before and after then
  for p = 0, pageCount - 1 do
    local b, a = before[p], after[p]
    if b[1] ~= a[1] or b[2] ~= a[2] or b[3] ~= a[3] or b[4] ~= a[4] then
      diff[#diff + 1] = string.format("page %02X: %s -> %s", p, hex(b), hex(a))
    end
  end
  if #diff == 0 then diff[1] = "no page changed" end
else
  diff[1] = pageCount and "unavailable (page snapshot failed)" or "unavailable (device reported no page count)"
end

-- Report --------------------------------------------------------------------------

local L = {}
local function add(s) L[#L + 1] = s end
local fw = attempt(device.getFirmwareVersion, nil)
local note = ""
if bufferFull then note = " (CAPTURE TRUNCATED: the firmware's 3800-byte buffer filled up, later frames were dropped)"
elseif truncated then note = " (CAPTURE MAY BE TRUNCATED: a frame is cut off at the end)" end
add(string.format("UL EV1 Validator Sniff - %d s, %d frames%s", seconds, #frames, note))
add("Order only: the capture carries no timestamps.")
add("Context: " .. tostring(where) .. " / " .. tostring(trip) .. " trip")
if fw and not fw.legacyProtocol then
  add(string.format("Device: firmware %d.%d, git %s", math.floor(fw.version / 256), fw.version % 256,
    tostring(attempt(device.getGitCommitHash, "?"))))
end
add(string.format("Slot: %d (%s), %s", slot, tostring(hf),
  pageCount and string.format("%d pages" .. (before and after and ", diffed before/after" or "") , pageCount)
    or "page count not reported"))
add(configLine())
add("")
add("Reader activity")
for _, name in ipairs(ORDER) do
  if counts[name] > 0 then add(string.format("  %-14s x%d", name, counts[name])) end
end
add("  Pages read:    " .. (#pagesRead > 0 and table.concat(pagesRead, ", ") or "none"))
add("  Pages written: " .. (#pagesWritten > 0 and table.concat(pagesWritten, "; ") or "none"))
add("  Auth attempts: " .. (#auths > 0 and table.concat(auths, "; ") or "none"))
add(string.format("  Responses: ACK x%d, NAK x%d", ack, nak))
add(string.format("  Integrity: CRC ok %d, bad %d, not captured %d (card CRC appended by radio), none %d; parity bad bytes %d",
  crcOk, crcBad, crcNotCaptured, crcNone, parityBad))
add("")
add("Page diff (before -> after)")
for _, d in ipairs(diff) do add("  " .. d) end
add("")
add("Transcript (R->C reader to card, C->R card to reader)")
local shown = #lines
if shown > 400 then shown = 400 end
for k = 1, shown do add("  " .. lines[k]) end
if #lines > shown then add(string.format("  ... %d more frames not shown", #lines - shown)) end

local report = table.concat(L, "\n")
ui.info(report)
ui.input("Log ready: long-press the text, Select all, Copy, then Cancel.",
  { type = "text", default = report })
