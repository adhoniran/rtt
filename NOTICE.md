# RTT — Legal and Third-Party Notices

Copyright (C) 2027 Adhoniran Gomes

This program is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free Software
Foundation, version 3 of the License only (`GPL-3.0-only`).

This program is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
PARTICULAR PURPOSE. See [LICENSE.md](LICENSE.md) for the full license text.

## Trademark and Clean-Room Notice

RTT is an independent cross-platform Rust implementation inspired by common
network monitoring workflows and compatible with PingInfoView-style CLI export
switches and INI configuration keys. It contains no NirSoft source code and is
not affiliated with or endorsed by NirSoft.

## Embedded Fonts and Assets

- Default GUI font assets are provided through `epaint_default_fonts`
  (licensed under `(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0`).
- Sound alerts on Linux (in-memory RIFF/WAV piped to `pw-play`/`paplay`/`aplay`)
  and macOS (in-memory 16-bit mono PCM via native `AudioToolbox` `AudioQueue`) are
  synthesized at runtime; Windows uses Win32 `Beep` (no proprietary audio files
  are bundled).

## Third-Party Rust Dependencies

See [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt) for the complete
inventory of resolved crates and their respective licenses (`MIT`, `Apache-2.0`,
`BSD-2-Clause`, `BSD-3-Clause`, `Zlib`, `Unicode-3.0`, `ISC`, `MPL-2.0`,
`BSL-1.0`, `0BSD`, `Unlicense`, and `OFL-1.1` / `Ubuntu-font-1.0` where applicable).
