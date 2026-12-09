# Polaron 60-Second Launch Film — Build & Visual QA Pipeline
# Invoke from repo root via `make -C video <target>` or directly inside `video/`.

PYTHON       ?= python3
VO           ?=
GEMINI_SFX   ?=
CAPTIONS     ?=
POSTER_FRAME ?= 275

OUT_DIR      := out
AUDIO_OUT    := $(OUT_DIR)/audio_mix.wav
VIDEO_OUT    := $(OUT_DIR)/polaron_launch_1080x1080.mp4
VIDEO_VO     := $(OUT_DIR)/polaron_launch_1080x1080_vo.mp4

VO_FLAG         := $(if $(strip $(VO)),--vo "$(VO)",)
GEMINI_SFX_FLAG := $(if $(filter-out 0 false False FALSE no NO,$(strip $(GEMINI_SFX))),--gemini-sfx,)
CAPTIONS_FLAG   := $(if $(strip $(CAPTIONS)),--captions $(CAPTIONS),)

.DEFAULT_GOAL := help
.PHONY: help qa poster audio render mux clean

help:
	@echo "Polaron Launch Film Pipeline (1080x1080 @ 30fps, 60.0s)"
	@echo ""
	@echo "Targets:"
	@echo "  make -C video qa                           Render 28 keyframes + QA contact sheets"
	@echo "  make -C video poster [POSTER_FRAME=275]    Capture 1080x1080 PNG poster frame"
	@echo "  make -C video audio [VO=...] [GEMINI_SFX=1] Build 48kHz audio mix (out/audio_mix.wav)"
	@echo "  make -C video render [CAPTIONS=0|1]        Build audio + render full 1,800-frame MP4"
	@echo "  make -C video mux VO=my_voice.wav          Rebuild audio with VO & stream-copy mux (~1s)"
	@echo "  make -C video clean                        Remove video/out/"

qa:
	$(PYTHON) render_video.py --qa-only $(CAPTIONS_FLAG)

poster:
	$(PYTHON) render_video.py --poster --poster-frame $(POSTER_FRAME) $(CAPTIONS_FLAG)

audio:
	$(PYTHON) build_audio.py $(VO_FLAG) $(GEMINI_SFX_FLAG)

render: audio
	$(PYTHON) render_video.py $(CAPTIONS_FLAG)

mux: audio
	$(PYTHON) render_video.py --mux-only --video-in "$(VIDEO_OUT)" --audio "$(AUDIO_OUT)" --out "$(VIDEO_VO)"

clean:
	rm -rf $(OUT_DIR)
