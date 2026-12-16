/*
 * AudioShim.h — module CVoiceOpus, the only public header.
 * Thin wrapper over libopus 1.6.1 (fixed point). Variadic opus ctl calls stay in
 * AudioShim.c. Handles are opaque; Swift never sees opus.h.
 */
#ifndef AUDIO_SHIM_H
#define AUDIO_SHIM_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CVO_RATE 48000
#define CVO_CHANNELS 1
#define CVO_FRAME_SAMPLES 2880        /* 60 ms @ 48 kHz */
#define CVO_MAX_DATA_BYTES 200        /* encoder max_data_bytes */
#define CVO_MAX_PACKET_BYTES 1275     /* Opus maximum packet size */
#define CVO_MAX_PLC_SAMPLES 5760      /* 120 ms: largest decode frame_size */
#define CVO_BITRATE_MIN 6000
#define CVO_BITRATE_MAX 26000         /* 60 ms CBR must fit in 200 bytes */

#define CVO_OK 0
#define CVO_ERR_ARG (-1)
#define CVO_ERR_ALLOC (-2)
#define CVO_ERR_OPUS_BASE (-1000)     /* libopus error e is returned as -1000 + e */

typedef struct cvo_enc *cvo_enc_t;
typedef struct cvo_dec *cvo_dec_t;

/* Encoder: CBR, complexity 5, inband FEC on, loss 10 %, DTX off, VOIP. */
int32_t cvo_enc_create(int32_t bitrate, cvo_enc_t *out);
void cvo_enc_destroy(cvo_enc_t enc);
/* Returns lookahead in samples, or a negative error. */
int32_t cvo_enc_lookahead(cvo_enc_t enc);
/* samples must be CVO_FRAME_SAMPLES; out_cap >= CVO_MAX_DATA_BYTES.
 * Returns packet bytes (1..200) or a negative error. */
int32_t cvo_enc_encode(cvo_enc_t enc, const int16_t *pcm, int32_t samples,
                       uint8_t *out, int32_t out_cap);

int32_t cvo_dec_create(cvo_dec_t *out);
void cvo_dec_destroy(cvo_dec_t dec);
int32_t cvo_dec_reset(cvo_dec_t dec);
/* data == NULL with len == 0 and fec == 0 runs PLC. fec == 1 decodes the
 * in-band FEC of this packet for the frame before it. Returns samples per
 * channel produced, or a negative error. */
int32_t cvo_dec_decode(cvo_dec_t dec, const uint8_t *data, int32_t len,
                       int16_t *pcm, int32_t samples, int32_t fec);
/* Samples per packet at 48 kHz, or a negative error for an invalid packet. */
int32_t cvo_packet_samples(const uint8_t *data, int32_t len);

#ifdef __cplusplus
}
#endif

#endif /* AUDIO_SHIM_H */
