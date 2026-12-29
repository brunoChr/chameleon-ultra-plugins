# chameleon-ultra-plugins

Lua plugin marketplace for the [Chameleon Ultra GUI](https://github.com/GameTec-live/ChameleonUltraGUI)
(GUI 1.4.0 build ≥ 794 — the build that ships the plugin system). Custom plugins by brunoChr.

## Add this marketplace in the GUI

**Plugins → Marketplace → ⚙ (settings) → Add repository** and paste:

```
https://github.com/brunoChr/chameleon-ultra-plugins
```

Then install a plugin from the list; updates are offered automatically whenever a plugin's content changes
(each listing's version is a hash of the plugin file). Installing never runs code — tap the plugin card to run it.

## Plugins

| ID | Name | What it does | Device needed |
|---|---|---|---|
| `device-report` | Device Report | Read-only report: firmware, git hash, chip ID, battery, capability commands (T55xx write features / extended battery), T55xx password behaviour, active slot and per-slot types/state | yes |
| `ul-ev1-validator-sniff` | UL EV1 Validator Sniff | Observe-only: sniffs the running Ultralight emulation while a reader (validator, phone) talks to it — context menus (Metro/Bus, Normal/Correspondance), labelled transcript (UL/NTAG commands, Apple ECP frames, pages read/written with data, PWD_AUTH password), CRC/parity checks, before/after page diff; log copied from a pre-filled text field | yes (emulator mode, Ultralight slot) |

Source for each plugin lives in `src/<id>/` (official template layout: `main.lua`, `plugin.config.json`,
`build-plugin.js`, LuaLS declarations). Built envelopes are committed as `plugins/<id>.plugin.json`.

## Add or update a plugin

```
node src/<id>/build-plugin.js src/<id>           # -> src/<id>/dist/plugin.plugin.json
cp src/<id>/dist/plugin.plugin.json plugins/<id>.plugin.json
node build-marketplace.js                           # regenerate marketplace.json (CI does this on push too)
```

Requirements: Node.js ≥ 22. Plugin API reference: `docs/plugins.md` in the ChameleonUltraGUI repository.
`plugins/<id>.plugin.json` must keep the envelope `format: "chameleon-ultra-gui-plugin"`, `version: 1`.

## Security

Plugins are Lua code executed inside the GUI with the app's full device reach (slots, cards, settings, raw
commands). Only install plugins you have reviewed; nothing here runs automatically on install.

## Layout

```
marketplace.config.json   marketplace name / author / optional per-plugin version overrides
marketplace.json          generated index read by the GUI (do not edit by hand)
build-marketplace.js      generator (from the official template)
plugins/*.plugin.json     built plugin envelopes
src/<id>/                 plugin sources
.github/workflows/marketplace.yml   regenerates marketplace.json on every push to the default branch
```

## License

AGPL-3.0 (same as ChameleonUltraGUI and its default plugin repository); `build-marketplace.js`,
the workflow and the plugin template are taken from those projects.
