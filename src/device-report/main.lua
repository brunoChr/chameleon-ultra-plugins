-- Device Report — read-only summary of the connected Chameleon Ultra.
--
-- Only read-tier chameleon.* calls are used: nothing is written to the
-- device, emulator slots, saved cards or GUI settings.
-- Host calls are serialized; a Lua error stops the plugin, so optional
-- device queries are wrapped in pcall and degrade to "unavailable".

local ui = chameleon.ui
local device = chameleon.device
local slots = chameleon.slots

if not device.connected() then
  ui.warning("Connect a Chameleon Ultra in normal (non-DFU) mode first.")
  return
end

local lines = {}
local function add(text) lines[#lines + 1] = text end

-- Run fn(...) under pcall; returns its first result or `fallback`.
local function attempt(fn, fallback, ...)
  local ok, value = pcall(fn, ...)
  if ok and value ~= nil then return value end
  return fallback
end

-- Identity ------------------------------------------------------------------
local fw = attempt(device.getFirmwareVersion, nil)
if fw == nil then
  add("Firmware: unavailable")
elseif fw.legacyProtocol then
  add("Firmware: legacy protocol")
else
  local major = math.floor(fw.version / 256)
  local minor = fw.version % 256
  add(string.format("Firmware: %d.%d", major, minor))
end
add("Git commit: " .. attempt(device.getGitCommitHash, "unavailable"))
add("Chip ID: " .. attempt(device.getDeviceChipID, "unavailable"))

-- Battery -------------------------------------------------------------------
local battery = attempt(device.getBatteryCharge, nil)
if battery ~= nil then
  local condition = battery.condition or "unknown"
  add(string.format("Battery: %s%% (%s mV, %s)",
    tostring(battery.percent), tostring(battery.voltage), condition))
else
  add("Battery: unavailable")
end

-- Capabilities / T55xx password opt-in ---------------------------------------
local enums = device.enums()
local commands = enums.commands
local wanted = {
  { name = "T55xx write features", id = commands.getT55xxWriteFeatures },
  { name = "Battery extended", id = commands.getBatteryChargeEx },
}
local caps = attempt(device.getDeviceCapabilities, {})
local count = #caps
for _, feature in ipairs(wanted) do
  local present = false
  if feature.id ~= nil then
    for _, id in ipairs(caps) do
      if id == feature.id then present = true end
    end
  end
  add(string.format("Capability %s (cmd %s): %s", feature.name,
    tostring(feature.id), present and "yes" or "no"))
end

-- The GUI drops the T55xx flags byte on firmware without the feature command,
-- so `cards.write(card)` on T55xx sets password 00000000 there.
local optIn = attempt(device.isT55xxPasswordOptIn, false)
if optIn then
  add("T55xx write: password opt-in (newKey = nil writes no password)")
else
  add("T55xx write: legacy behaviour (omitting newKey sets password 00000000)")
end

-- Slots ---------------------------------------------------------------------
add(string.format("Active slot: %d", slots.getActiveSlot()))
local types = attempt(slots.getSlotTagTypes, {})
local enabled = attempt(slots.getEnabledSlots, {})
for slot = 0, 7 do
  local t = types[slot + 1]
  local e = enabled[slot + 1]
  local hf = t and t.hf or "?"
  local lf = t and t.lf or "?"
  local on = e and ((e.hf or e.lf) and "on" or "off") or "?"
  add(string.format("Slot %d: hf=%s lf=%s [%s]", slot, tostring(hf), tostring(lf), on))
end

add("")
add(string.format("Supported capability commands: %d", count))
ui.info(table.concat(lines, "\n"))
