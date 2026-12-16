# CVoiceOpus: vendored libopus provenance

- Upstream: Xiph.Org libopus, release 1.6.1 (https://downloads.xiph.org/releases/opus/opus-1.6.1.tar.gz)
- Tarball sha256: 6ffcb593207be92584df15b32466ed64bbec99109f007c82205f0194572411a1 (verified on the build host before extraction)
- Upstream commit recorded in the project vendor record: 22244de5
- License: BSD-3-Clause, copied as `opus/COPYING` (excluded from the target).
- Build: fixed point only (`FIXED_POINT=1`), no DNN, no DRED, no OSCE, no deep PLC, no float API inside the
  codec path. The compile units are the 132 files of the verified fixed-point host build; `opus/config.h`
  holds the one define `PACKAGE_VERSION` and all other defines come from `Package.swift`.
- Local changes to libopus sources: none. The only project code is `AudioShim.c` and `include/AudioShim.h`.
- Known compiler warnings from upstream under the stock flags (`-Wshorten-64-to-32`, optimisation notice in
  `src/opus_decoder.c`) are not suppressed here.
